import base64, json, os
import pytest
from fastapi.testclient import TestClient
from app import ipfs
from app.config import Settings


def mk(tmp_path):
    ipfs.configure(Settings(str(tmp_path / "t.db"), ipfs_provider="mock"))
    return ipfs._client


def keys():
    return os.urandom(ipfs.KEM_PUB_LEN), os.urandom(ipfs.DSA_PUB_LEN)


def test_cid_matches_real_ipfs_vector():
    # `echo "hello world" | ipfs add --cid-version=0`
    assert ipfs.compute_cid_v0(b"hello world\n") == "QmT78zSuBmuS4z925WZfrqQ1qHaJ56DQaTfyMUF7F8ff5o"
    assert ipfs.verify_cid("QmT78zSuBmuS4z925WZfrqQ1qHaJ56DQaTfyMUF7F8ff5o", b"hello world\n")
    assert not ipfs.verify_cid("QmT78zSuBmuS4z925WZfrqQ1qHaJ56DQaTfyMUF7F8ff5o", b"hello world!\n")


def test_cidv1_forms_verify():
    data = b"hello world\n"
    import hashlib
    for prefix, payload in ((b"\x01\x55", data), (b"\x01\x70", ipfs._unixfs_block(data))):  # raw / dag-pb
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
    assert ipfs.fetch_keys_from_ipfs(cid) == k            # cached path
    assert cid == ipfs.upload_keys_to_ipfs(kem, dsa)      # deterministic: same keys -> same CID


def test_tampered_ipfs_content_is_rejected(tmp_path):
    client = mk(tmp_path)
    kem, dsa = keys()
    cid = ipfs.upload_keys_to_ipfs(kem, dsa)
    client._cache.clear()
    evil = keys()[0]
    j = json.loads(client._mock[cid]); j["kyber_public_key"] = base64.b64encode(evil).decode()
    client._mock[cid] = json.dumps(j, sort_keys=True, separators=(",", ":")).encode()   # attacker swaps the key
    with pytest.raises(ipfs.IPFSError, match="tampered"):
        ipfs.fetch_keys_from_ipfs(cid)


def test_malformed_cid_and_bad_sizes(tmp_path):
    mk(tmp_path)
    with pytest.raises(ipfs.IPFSError):
        ipfs.fetch_keys_from_ipfs("not-a-cid")
    with pytest.raises(ipfs.IPFSError):
        ipfs.upload_keys_to_ipfs(b"short", b"short")
