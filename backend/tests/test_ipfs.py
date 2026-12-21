import base64, json, sqlite3
import pytest
from fastapi.testclient import TestClient
from app import ipfs, pqc
from app.config import Settings
from app.main import create_app


def mk(tmp_path, **kw):
    s = Settings(str(tmp_path / "t.db"), ["http://x"], 1800, ipfs_provider="mock", **kw)
    return TestClient(create_app(s)), s


def auth(t): return {"Authorization": f"Bearer {t}"}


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
    _, s = mk(tmp_path)
    kem, dsa = pqc.generate_kem_keypair()[0], pqc.generate_dsa_keypair()[0]
    cid = ipfs.uploadKeysToIPFS(kem, dsa)
    assert cid.startswith("Qm") and len(cid) == 46
    k = ipfs.fetchKeysFromIPFS(cid)
    assert k.kyber == kem and k.dilithium == dsa
    assert ipfs.fetch_keys_from_ipfs(cid) == k            # cached path
    assert cid == ipfs.upload_keys_to_ipfs(kem, dsa)      # deterministic: same keys -> same CID


def test_tampered_ipfs_content_is_rejected(tmp_path):
    _, s = mk(tmp_path)
    client = ipfs._client
    kem, dsa = pqc.generate_kem_keypair()[0], pqc.generate_dsa_keypair()[0]
    cid = ipfs.upload_keys_to_ipfs(kem, dsa)
    client._cache.clear()
    evil = pqc.generate_kem_keypair()[0]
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


def test_db_stores_only_cid_not_keys(tmp_path):
    c, s = mk(tmp_path)
    r = c.post("/register", json={"email": "a@q.io", "password": "password123"}).json()
    cols = [x[1] for x in sqlite3.connect(s.db_path).execute("PRAGMA table_info(users)")]
    assert "ipfs_cid" in cols and "kem_pub" not in cols and "dsa_pub" not in cols
    assert sqlite3.connect(s.db_path).execute("SELECT ipfs_cid FROM users").fetchone()[0] == r["ipfs_cid"]
    pk = c.get("/public-keys/a@q.io").json()
    assert pk["kyber_pub"] == r["kyber_pub"] and len(base64.b64decode(pk["dili_pub"])) == 1952


def test_ipfs_outage_blocks_register_but_not_login(tmp_path):
    c, s = mk(tmp_path)
    c.post("/register", json={"email": "a@q.io", "password": "password123"})
    ipfs._client.s = Settings(s.db_path, [], 1800, ipfs_provider="pinata", pinata_jwt="")  # simulate broken provider
    r = c.post("/register", json={"email": "b@q.io", "password": "password123"})
    assert r.status_code == 502
    assert c.post("/login", json={"email": "b@q.io", "password": "password123"}).status_code == 401   # no half-created user
    ipfs._client._cache.clear()
    ipfs._client.s = s
    assert c.post("/login", json={"email": "a@q.io", "password": "password123"}).status_code == 200


def test_swapped_sender_key_on_ipfs_makes_mail_unverified(tmp_path):
    """Attacker re-points Alice's identity at a key bundle they control -> Bob must NOT see 'verified'."""
    c, s = mk(tmp_path)
    t = {n: c.post("/register", json={"email": f"{n}@q.io", "password": "password123"}).json()["token"] for n in ("alice", "bob")}
    c.post("/send-email", headers=auth(t["alice"]), json={"from_email": "alice@q.io", "to_email": "bob@q.io", "subject": "s", "body": "Meet at 5 pm"})
    assert c.post("/emails", headers=auth(t["bob"])).json()[0]["verified"] is True

    mallory_cid = ipfs.upload_keys_to_ipfs(pqc.generate_kem_keypair()[0], pqc.generate_dsa_keypair()[0])
    db = sqlite3.connect(s.db_path); db.execute("UPDATE users SET ipfs_cid=? WHERE email='alice@q.io'", (mallory_cid,)); db.commit()
    m = c.post("/emails", headers=auth(t["bob"])).json()[0]
    assert m["verified"] is False and "Meet at 5 pm" not in m["body"]