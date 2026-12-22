import base64
import json
import os
import hashlib
import pytest
from app import ipfs
from app.config import Settings


def mk(tmp_path, **kw):
    ipfs.configure(Settings(str(tmp_path / "t.db"), ipfs_provider="mock", **kw))
    return ipfs._client


def keys():
    return os.urandom(ipfs.KEM_PUB_LEN), os.urandom(ipfs.DSA_PUB_LEN)


def test_cid_matches_real_ipfs_vector():
    assert ipfs.compute_cid_v0(b"hello world\n") == "QmT78zSuBmuS4z925WZfrqQ1qHaJ56DQaTfyMUF7F8ff5o"
    assert ipfs.verify_cid("QmT78zSuBmuS4z925WZfrqQ1qHaJ56DQaTfyMUF7F8ff5o", b"hello world\n")
    assert not ipfs.verify_cid("QmT78zSuBmuS4z925WZfrqQ1qHaJ56DQaTfyMUF7F8ff5o", b"hello world!\n")


def test_cidv1_forms_verify():
    data = b"hello world\n"
    for prefix, payload in ((b"\x01\x55", data), (b"\x01\x70", ipfs._unixfs_block(data))):
        raw = prefix + b"\x12\x20" + hashlib.sha256(payload).digest()
        cid = "b" + base64.b32encode(raw).decode().lower().rstrip("=")
        assert ipfs.verify_cid(cid, data)


def test_upload_fetch_roundtrip_and_cache(tmp_path):
    mk(tmp_path)
    kem, dsa = keys()
    cid = ipfs.uploadKeysToIPFS(kem, dsa)
    assert cid.startswith("Qm") and len(cid) == 46
    k = ipfs.fetchKeysFromIPFS(cid)
    assert k.kyber == kem and k.dilithium == dsa
    assert ipfs.fetch_keys_from_ipfs(cid) == k
    assert cid == ipfs.upload_keys_to_ipfs(kem, dsa)


def test_signed_raw_bundle_is_stored_verbatim(tmp_path):
    client = mk(tmp_path)
    kem, dsa = keys()
    bundle = json.dumps({
        "v": 1, "kem": "ML-KEM-768", "dsa": "ML-DSA-65",
        "name": "alice", "server": "a.test",
        "kyber_public_key": base64.b64encode(kem).decode(),
        "dilithium_public_key": base64.b64encode(dsa).decode(),
        "sig": base64.b64encode(b"signature").decode(),
    }, sort_keys=True, separators=(",", ":")).encode()
    cid = ipfs.upload_key_bundle(bundle)
    assert cid in client._mock and ipfs.fetch_blob_verified(cid) == bundle
    assert ipfs.parse_key_bundle(bundle).kyber == kem


def test_tampered_ipfs_content_is_rejected(tmp_path):
    client = mk(tmp_path)
    kem, dsa = keys()
    cid = ipfs.upload_keys_to_ipfs(kem, dsa)
    client._cache.clear()
    evil = keys()[0]
    j = json.loads(client._mock[cid])
    j["kyber_public_key"] = base64.b64encode(evil).decode()
    client._mock[cid] = json.dumps(j, sort_keys=True, separators=(",", ":")).encode()
    with pytest.raises(ipfs.IPFSError, match="tampered"):
        ipfs.fetch_keys_from_ipfs(cid)


def test_local_provider_removed_and_unpin_gc(tmp_path):
    with pytest.raises(ipfs.IPFSError, match="local"):
        ipfs.configure(Settings(str(tmp_path / "t.db"), ipfs_provider="local"))
    client = mk(tmp_path)
    cid = ipfs.upload_blob(b"secret bytes")
    assert cid in client._mock
    ipfs.unpin_blob(cid)
    assert cid not in client._mock
    with pytest.raises(ipfs.IPFSError):
        ipfs.fetch_blob(cid)


def test_malformed_cid_and_bad_sizes(tmp_path):
    mk(tmp_path)
    with pytest.raises(ipfs.IPFSError):
        ipfs.fetch_keys_from_ipfs("not-a-cid")
    with pytest.raises(ipfs.IPFSError):
        ipfs.upload_keys_to_ipfs(b"short", b"short")
