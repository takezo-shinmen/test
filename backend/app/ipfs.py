"""Content-addressed storage on IPFS (Kubo + IPFS Cluster; no local provider).

CIDs are content hashes.  The server verifies every block it reads, and the
browser independently verifies the CID of every key bundle and message block it
downloads.  A CID proves integrity, not that the content is honest or that the
uploader owns it -- trust comes from ML-DSA signatures and (optionally) the
on-chain registry.

Providers (QMAIL_IPFS_PROVIDER):
  * "kubo"   - your own Kubo node, optionally pinned through IPFS Cluster
               (QMAIL_CLUSTER_API + QMAIL_IPFS_REPLICAS=3).
  * "pinata" - hosted pinning service.
  * "mock"   - in-memory, tests only.
The old "local" disk provider was removed: files are only accepted after they
have been pinned through one of the providers above.  A disk *cache* may exist
purely to speed reads and is deleted when a block is unpinned.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import threading
from collections import OrderedDict
from typing import NamedTuple

import httpx

from .config import Settings

MAX_SINGLE_BLOCK = 256 * 1024
KEM_PUB_LEN, DSA_PUB_LEN = 1184, 1952


class IPFSError(Exception):
    pass


class PublicKeys(NamedTuple):
    kyber: bytes
    dilithium: bytes


# ------------------------------------------------------------ CID maths -----
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58encode(b: bytes) -> str:
    n = int.from_bytes(b, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + out


def _b58decode(s: str) -> bytes:
    n = 0
    for ch in s:
        n = n * 58 + _B58.index(ch)
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\0" * (len(s) - len(s.lstrip("1"))) + body


def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _read_varint(b: bytes, i: int) -> tuple[int, int]:
    n = shift = 0
    while True:
        n |= (b[i] & 0x7F) << shift
        i += 1
        if not b[i - 1] & 0x80:
            return n, i
        shift += 7


def _unixfs_block(content: bytes) -> bytes:
    inner = b"\x08\x02" + b"\x12" + _varint(len(content)) + content + b"\x18" + _varint(len(content))
    return b"\x0a" + _varint(len(inner)) + inner


def compute_cid_v0(content: bytes) -> str:
    if len(content) > MAX_SINGLE_BLOCK:
        raise IPFSError("content too large for single-block CID check")
    return _b58encode(b"\x12\x20" + hashlib.sha256(_unixfs_block(content)).digest())


def _digest_of_cid(cid: str) -> bytes:
    try:
        if cid.startswith("Qm") and len(cid) == 46:
            mh = _b58decode(cid)
        elif cid.startswith("b"):
            raw = base64.b32decode(cid[1:].upper() + "=" * (-len(cid[1:]) % 8))
            if raw[0] != 1:
                raise ValueError
            _, i = _read_varint(raw, 1)
            mh = raw[i:]
        else:
            raise ValueError
        if mh[:2] != b"\x12\x20" or len(mh) != 34:
            raise ValueError
        return mh[2:]
    except Exception:
        raise IPFSError(f"unsupported or malformed CID: {cid[:60]!r}") from None


def verify_cid(cid: str, content: bytes) -> bool:
    """True only if `content` really hashes to `cid` (dag-pb or raw-leaf layout)."""
    want = _digest_of_cid(cid)
    if len(content) > MAX_SINGLE_BLOCK:
        return False
    return (hmac.compare_digest(want, hashlib.sha256(_unixfs_block(content)).digest())
            or hmac.compare_digest(want, hashlib.sha256(content).digest()))


def is_valid_cid(cid: str) -> bool:
    try:
        _digest_of_cid(cid)
        return True
    except IPFSError:
        return False


# ------------------------------------------------------------- providers ----
class IPFSClient:
    def __init__(self, s: Settings):
        if s.ipfs_provider == "local":
            raise IPFSError("The local IPFS provider has been removed; use kubo, pinata or mock")
        self.s = s
        self._mock: dict[str, bytes] = {}
        self._cache: OrderedDict[str, PublicKeys] = OrderedDict()
        self._lock = threading.Lock()
        self.cache_dir = s.ipfs_cache or s.db_path + ".blocks"

    def _path(self, cid: str) -> str:
        return os.path.join(self.cache_dir, cid)

    def _save_cache(self, cid: str, data: bytes) -> None:
        os.makedirs(self.cache_dir, exist_ok=True)
        tmp = self._path(cid) + f".{threading.get_ident()}.tmp"
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, self._path(cid))

    def _drop_cache(self, cid: str) -> None:
        try:
            os.remove(self._path(cid))
        except OSError:
            pass
        with self._lock:
            self._cache.pop(cid, None)

    @property
    def kubo_apis(self) -> list[str]:
        return [x.strip().rstrip("/") for x in self.s.kubo_api.split(",") if x.strip()]

    def _cluster_pin(self, cid: str) -> None:
        if not self.s.cluster_api:
            return
        r = httpx.post(
            f"{self.s.cluster_api.rstrip('/')}/pins/{cid}",
            params={"replication_factor_min": self.s.ipfs_replicas,
                    "replication_factor_max": self.s.ipfs_replicas},
            timeout=self.s.ipfs_timeout)
        r.raise_for_status()

    def add(self, data: bytes) -> str:
        """Pin `data`, return its CID. The CID is also computed locally and must match."""
        local = compute_cid_v0(data)
        p = self.s.ipfs_provider
        try:
            if p == "mock":
                self._mock[local] = data
                return local
            if p == "pinata":
                if not self.s.pinata_jwt:
                    raise IPFSError("QMAIL_PINATA_JWT is not set")
                r = httpx.post(
                    "https://uploads.pinata.cloud/v3/files",
                    headers={"Authorization": f"Bearer {self.s.pinata_jwt}"},
                    data={"network": "public", "cid_version": "v0"},
                    files={"file": ("qmail.json", data, "application/json")},
                    timeout=self.s.ipfs_timeout)
                r.raise_for_status()
                remote = (r.json().get("data") or {}).get("cid")
            elif p == "kubo":
                remote = None
                errors = []
                for api in self.kubo_apis or [self.s.kubo_api.rstrip("/")]:
                    try:
                        r = httpx.post(f"{api}/api/v0/add", params={"cid-version": 0, "pin": "true"},
                                       files={"file": ("qmail.json", data)}, timeout=self.s.ipfs_timeout)
                        r.raise_for_status()
                        remote = r.json().get("Hash")
                        break
                    except Exception as e:
                        errors.append(f"{api}: {e}")
                if remote is None:
                    raise IPFSError("all Kubo nodes failed: " + "; ".join(errors))
                self._cluster_pin(local)
            else:
                raise IPFSError(f"unknown IPFS provider {p!r}")
        except IPFSError:
            raise
        except Exception as e:
            raise IPFSError(f"upload failed: {e}") from e
        if remote and remote != local:
            raise IPFSError(f"provider returned CID {remote}, expected {local}")
        self._save_cache(local, data)
        return local

    def unpin(self, cid: str) -> None:
        """Unpin a block and garbage-collect it. Copies held by others cannot be erased."""
        _digest_of_cid(cid)
        self._drop_cache(cid)
        p = self.s.ipfs_provider
        try:
            if p == "mock":
                self._mock.pop(cid, None)
                return
            if self.s.cluster_api:
                try:
                    httpx.delete(f"{self.s.cluster_api.rstrip('/')}/pins/{cid}",
                                 timeout=self.s.ipfs_timeout).raise_for_status()
                except Exception:
                    pass
            if p == "kubo":
                errors = []
                for api in self.kubo_apis or [self.s.kubo_api.rstrip("/")]:
                    try:
                        httpx.post(f"{api}/api/v0/pin/rm",
                                   params={"arg": cid, "recursive": "true"},
                                   timeout=self.s.ipfs_timeout)
                        httpx.post(f"{api}/api/v0/repo/gc", timeout=max(30.0, self.s.ipfs_timeout))
                    except Exception as e:
                        errors.append(f"{api}: {e}")
                if errors and len(errors) == len(self.kubo_apis or [self.s.kubo_api.rstrip("/")]):
                    raise IPFSError("unpin failed on all Kubo nodes: " + "; ".join(errors))
            elif p == "pinata":
                if self.s.pinata_jwt:
                    httpx.delete(f"https://api.pinata.cloud/pinning/unpin/{cid}",
                                 headers={"Authorization": f"Bearer {self.s.pinata_jwt}"},
                                 timeout=self.s.ipfs_timeout)
        except Exception as e:
            raise IPFSError(f"unpin failed: {e}") from e

    def cat(self, cid: str) -> bytes:
        """Download from cache, our node or a gateway, verifying bytes hash to CID."""
        _digest_of_cid(cid)
        if self.s.ipfs_provider == "mock":
            data = self._mock.get(cid)
            if data is None:
                raise IPFSError("CID not found")
            if not verify_cid(cid, data):
                raise IPFSError("content does not match CID (tampered)")
            return data
        try:
            with open(self._path(cid), "rb") as f:
                data = f.read()
            if verify_cid(cid, data):
                return data
            self._drop_cache(cid)
        except OSError:
            pass
        errors = []
        if self.s.ipfs_provider == "kubo":
            for api in self.kubo_apis or [self.s.kubo_api.rstrip("/")]:
                try:
                    r = httpx.post(f"{api}/api/v0/cat", params={"arg": cid},
                                   timeout=self.s.ipfs_timeout)
                    r.raise_for_status()
                    if verify_cid(cid, r.content):
                        return r.content
                    errors.append(f"{api}: content does not match CID")
                except Exception as e:
                    errors.append(f"{api}: {e}")
        for gw in self.s.ipfs_gateways:
            try:
                r = httpx.get(gw.rstrip("/") + "/" + cid, timeout=self.s.ipfs_timeout,
                              follow_redirects=False)
                r.raise_for_status()
                if verify_cid(cid, r.content):
                    return r.content
                errors.append(f"{gw}: content does not match CID")
            except Exception as e:
                errors.append(f"{gw}: {e}")
        raise IPFSError("no gateway returned valid content: " + "; ".join(errors))


_client: IPFSClient | None = None


def configure(settings: Settings) -> IPFSClient:
    global _client
    _client = IPFSClient(settings)
    return _client


def _c() -> IPFSClient:
    if _client is None:
        raise IPFSError("IPFS not configured")
    return _client


def upload_blob(data: bytes) -> str:
    return _c().add(data)


def fetch_blob(cid: str) -> bytes:
    return _c().cat(cid)


def fetch_blob_verified(cid: str) -> bytes:
    data = _c().cat(cid)
    if not verify_cid(cid, data):
        raise IPFSError("content does not match CID")
    return data


def unpin_blob(cid: str) -> None:
    _c().unpin(cid)


def parse_key_bundle(raw: bytes) -> PublicKeys:
    try:
        j = json.loads(raw)
        keys = PublicKeys(base64.b64decode(j["kyber_public_key"], validate=True),
                          base64.b64decode(j["dilithium_public_key"], validate=True))
        if j.get("v") != 1 or len(keys.kyber) != KEM_PUB_LEN or len(keys.dilithium) != DSA_PUB_LEN:
            raise ValueError
        return keys
    except Exception:
        raise IPFSError("key bundle is malformed") from None


def upload_key_bundle(raw: bytes) -> str:
    """Pin a client-built (and signed, when provided) key bundle exactly as sent."""
    parse_key_bundle(raw)
    if len(raw) > MAX_SINGLE_BLOCK:
        raise IPFSError("key bundle too large")
    return _c().add(raw)


def upload_keys_to_ipfs(kyber_key: bytes, dilithium_key: bytes) -> str:
    if len(kyber_key) != KEM_PUB_LEN or len(dilithium_key) != DSA_PUB_LEN:
        raise IPFSError("unexpected public key size")
    bundle = json.dumps({
        "v": 1, "kem": "ML-KEM-768", "dsa": "ML-DSA-65",
        "kyber_public_key": base64.b64encode(kyber_key).decode(),
        "dilithium_public_key": base64.b64encode(dilithium_key).decode(),
    }, sort_keys=True, separators=(",", ":")).encode()
    return _c().add(bundle)


def fetch_keys_from_ipfs(cid: str) -> PublicKeys:
    c = _c()
    with c._lock:
        hit = c._cache.get(cid)
        if hit:
            c._cache.move_to_end(cid)
            return hit
    raw = c.cat(cid)
    keys = parse_key_bundle(raw)
    with c._lock:
        c._cache[cid] = keys
        while len(c._cache) > 2048:
            c._cache.popitem(last=False)
    return keys


uploadKeysToIPFS = upload_keys_to_ipfs
fetchKeysFromIPFS = fetch_keys_from_ipfs
