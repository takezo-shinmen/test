"""
Decentralised public-key storage on IPFS.

    upload_keys_to_ipfs(kyber_pub, dilithium_pub) -> CID      (alias: uploadKeysToIPFS)
    fetch_keys_from_ipfs(cid)                     -> PublicKeys (alias: fetchKeysFromIPFS)

Why the keys are tamper-proof: a CID *is* the SHA-256 of the content. We never
trust a gateway; after every download we recompute the hash of the bytes and
compare it to the CID. A gateway (or anyone) that serves different keys
produces a different hash and is rejected.

Providers (QMAIL_IPFS_PROVIDER): "local" (default: files on disk with real CIDs,
NOT decentralised), "kubo" (your own IPFS node), "pinata" (hosted pinning),
"mock" (in-memory, for tests). Every provider keeps a disk copy, hash-checked on read.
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

MAX_SINGLE_BLOCK = 256 * 1024     # files up to 256 KiB are ONE block; ours is ~4 KB
KEM_PUB_LEN, DSA_PUB_LEN = 1184, 1952


class IPFSError(Exception):
    pass


class PublicKeys(NamedTuple):
    kyber: bytes        # ML-KEM-768 public key (1184 B)
    dilithium: bytes    # ML-DSA-65 public key  (1952 B)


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
    """The dag-pb/UnixFS node IPFS builds for a small file (what `ipfs add` hashes)."""
    inner = b"\x08\x02" + b"\x12" + _varint(len(content)) + content + b"\x18" + _varint(len(content))
    return b"\x0a" + _varint(len(inner)) + inner


def compute_cid_v0(content: bytes) -> str:
    if len(content) > MAX_SINGLE_BLOCK:
        raise IPFSError("content too large for single-block CID check")
    return _b58encode(b"\x12\x20" + hashlib.sha256(_unixfs_block(content)).digest())


def _digest_of_cid(cid: str) -> bytes:
    try:
        if cid.startswith("Qm") and len(cid) == 46:                     # CIDv0
            mh = _b58decode(cid)
        elif cid.startswith("b"):                                       # CIDv1, base32
            raw = base64.b32decode(cid[1:].upper() + "=" * (-len(cid[1:]) % 8))
            if raw[0] != 1:
                raise ValueError
            _, i = _read_varint(raw, 1)          # codec (dag-pb or raw)
            mh = raw[i:]
        else:
            raise ValueError
        if mh[:2] != b"\x12\x20" or len(mh) != 34:                      # sha2-256 only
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


# ------------------------------------------------------------- providers ----
class IPFSClient:
    def __init__(self, s: Settings):
        self.s = s
        self._mock: dict[str, bytes] = {}
        self._cache: OrderedDict[str, PublicKeys] = OrderedDict()   # CIDs are immutable -> safe to cache
        self._lock = threading.Lock()
        self.cache_dir = s.ipfs_cache or s.db_path + ".blocks"

    def _path(self, cid: str) -> str:
        return os.path.join(self.cache_dir, cid)

    def _save(self, cid: str, data: bytes) -> None:
        os.makedirs(self.cache_dir, exist_ok=True)
        tmp = self._path(cid) + f".{threading.get_ident()}.tmp"
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, self._path(cid))

    def add(self, data: bytes) -> str:
        """Pin `data`, return its CID. The CID is also computed locally and must match."""
        local = compute_cid_v0(data)
        p = self.s.ipfs_provider
        try:
            if p == "mock":
                self._mock[local] = data
                return local
            if p == "local":
                self._save(local, data)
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
                r = httpx.post(f"{self.s.kubo_api}/api/v0/add", params={"cid-version": 0, "pin": "true"},
                               files={"file": ("qmail.json", data)}, timeout=self.s.ipfs_timeout)
                r.raise_for_status()
                remote = r.json().get("Hash")
            else:
                raise IPFSError(f"unknown IPFS provider {p!r}")
        except IPFSError:
            raise
        except httpx.ConnectError as e:
            hint = (f" - is your IPFS node running at {self.s.kubo_api}? "
                    "Install Kubo and run `ipfs daemon`") if p == "kubo" else ""
            raise IPFSError(f"{p} upload failed: node unreachable{hint}") from e
        except httpx.HTTPStatusError as e:
            body = (e.response.text or "").strip()[:200]
            raise IPFSError(f"{p} upload failed: HTTP {e.response.status_code} {body}".strip()) from e
        except Exception as e:
            raise IPFSError(f"{p} upload failed: {e}") from e
        if remote != local:      # provider hashed something other than what we sent
            raise IPFSError(f"provider returned CID {remote}, expected {local}")
        self._save(local, data)
        return local

    def cat(self, cid: str) -> bytes:
        """Download from the first gateway whose bytes hash to the CID."""
        _digest_of_cid(cid)                                     # validates format early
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
        except OSError:
            pass
        errors = []
        if self.s.ipfs_provider == "local":
            raise IPFSError("content missing or tampered in the local store")
        if self.s.ipfs_provider == "kubo":          # ask our own node first
            try:
                r = httpx.post(f"{self.s.kubo_api}/api/v0/cat", params={"arg": cid}, timeout=self.s.ipfs_timeout)
                r.raise_for_status()
                if verify_cid(cid, r.content):
                    return r.content
                errors.append("kubo: content does not match CID")
            except Exception as e:
                errors.append(f"kubo: {e}")
        for gw in self.s.ipfs_gateways:
            try:
                r = httpx.get(gw.rstrip("/") + "/" + cid, timeout=self.s.ipfs_timeout, follow_redirects=True)
                r.raise_for_status()
                if verify_cid(cid, r.content):
                    return r.content
                errors.append(f"{gw}: content does not match CID")    # lying gateway: try the next one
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


# ------------------------------------------------------------- messages -----
def upload_blob(data: bytes) -> str:
    """Pin an already-encrypted message and return its CID."""
    return _c().add(data)


def fetch_blob(cid: str) -> bytes:
    return _c().cat(cid)


# ----------------------------------------------------- the two functions -----
def upload_keys_to_ipfs(kyber_key: bytes, dilithium_key: bytes) -> str:
    """Bundle both public keys as JSON, pin it, return the CID."""
    if len(kyber_key) != KEM_PUB_LEN or len(dilithium_key) != DSA_PUB_LEN:
        raise IPFSError("unexpected public key size")
    bundle = json.dumps({
        "v": 1, "kem": "ML-KEM-768", "dsa": "ML-DSA-65",
        "kyber_public_key": base64.b64encode(kyber_key).decode(),
        "dilithium_public_key": base64.b64encode(dilithium_key).decode(),
    }, sort_keys=True, separators=(",", ":")).encode()
    return _c().add(bundle)


def fetch_keys_from_ipfs(cid: str) -> PublicKeys:
    """Download the bundle for `cid`, verify hash == CID, parse and size-check the keys."""
    c = _c()
    with c._lock:
        hit = c._cache.get(cid)
        if hit:
            c._cache.move_to_end(cid)
            return hit
    raw = c.cat(cid)
    try:
        j = json.loads(raw)
        keys = PublicKeys(base64.b64decode(j["kyber_public_key"], validate=True),
                          base64.b64decode(j["dilithium_public_key"], validate=True))
        if j.get("v") != 1 or len(keys.kyber) != KEM_PUB_LEN or len(keys.dilithium) != DSA_PUB_LEN:
            raise ValueError
    except Exception:
        raise IPFSError("key bundle is malformed") from None
    with c._lock:
        c._cache[cid] = keys
        while len(c._cache) > 2048:
            c._cache.popitem(last=False)
    return keys


uploadKeysToIPFS = upload_keys_to_ipfs      # names as requested
fetchKeysFromIPFS = fetch_keys_from_ipfs