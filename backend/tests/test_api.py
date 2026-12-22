import base64
import hashlib
import os
import time

import pytest
from dilithium_py.ml_dsa import ML_DSA_65
from fastapi.testclient import TestClient

from app import pow
from app.config import Settings
from app.main import create_app

b64 = lambda n: base64.b64encode(os.urandom(n)).decode()
auth = lambda t: {"Authorization": f"Bearer {t}"}
DIFF = 4


def envelope(n=256, chunks=None):
    e = {"kem_ct": b64(1088), "nonce": b64(12), "body_ct": b64(n)}
    if chunks is not None:
        e["chunks"] = chunks
    return e


def mk(tmp_path, **kw):
    opts = dict(ipfs_provider="mock", pow_difficulty=DIFF, server_secret="test-secret")
    opts.update(kw)
    return TestClient(create_app(Settings(str(tmp_path / "t.db"), **opts)))


def register(c, name, key=None, dsa=None):
    key = key or b64(32)
    dsa = dsa or ML_DSA_65.keygen()
    r = c.post("/api/register", json={
        "name": name, "salt": b64(16), "auth": key,
        "kem_pub": base64.b64encode(os.urandom(1184)).decode(),
        "dsa_pub": base64.b64encode(dsa[0]).decode(),
        "vault": b64(100), "recovery_vault": b64(100),
    })
    assert r.status_code == 200, r.text
    return r.json()["token"], key, dsa


def deliver(c, to, sender="alice@a.test", env=None, expires=None):
    env = env or envelope()
    expires = expires or int(time.time()) + 300
    d = {k: v for k, v in env.items()}
    nonce = pow.mine(to, d, expires, DIFF)
    return c.post("/api/deliver", json={
        "to": to, "from": sender, "envelope": env,
        "pow": {"nonce": nonce, "expires": expires},
    })


def deliver_signed(c, to, sender, dsa, env=None, expires=None):
    env = env or envelope()
    expires = expires or int(time.time()) + 300
    d = {k: v for k, v in env.items()}
    nonce = pow.mine(to, d, expires, DIFF)
    msg = pow.delivery_message(to, sender, d, expires)
    signature = base64.b64encode(ML_DSA_65.sign(dsa[1], msg, ctx=pow.DELIVERY_CTX)).decode()
    return c.post("/api/deliver", json={
        "to": to, "from": sender, "envelope": env,
        "pow": {"nonce": nonce, "expires": expires}, "signature": signature,
    })


def upload_chunk(c, raw_b64, token=None):
    payload = {"data": raw_b64}
    headers = auth(token) if token else {}
    if token:
        ticket = c.post("/api/blobs/ticket", headers=headers, json={})
        assert ticket.status_code == 200, ticket.text
        payload["ticket"] = ticket.json()["ticket"]
    else:
        expires = int(time.time()) + 300
        data = base64.b64decode(raw_b64)
        payload["pow"] = {"nonce": pow.mine_upload(data, expires, DIFF), "expires": expires}
    return c.post("/api/blobs", headers=headers, json=payload)


def test_accounts_login_logout_and_salt_hiding(tmp_path):
    with mk(tmp_path) as c:
        t, key, _ = register(c, "alice")
        # Unknown names get a stable fake salt and no 404, hiding account existence.
        s1 = c.get("/api/salt/bob")
        s2 = c.get("/api/salt/bob")
        assert s1.status_code == s2.status_code == 200 and s1.json() == s2.json()
        real = c.get("/api/salt/alice").json()
        assert real != s1.json()
        assert s1.json() == c.get("/api/salt/bob").json()
        # Taken names are still discoverable at registration (documented).
        dup = c.post("/api/register", json={
            "name": "alice", "salt": b64(16), "auth": key,
            "kem_pub": base64.b64encode(os.urandom(1184)).decode(),
            "dsa_pub": base64.b64encode(ML_DSA_65.keygen()[0]).decode(),
            "vault": b64(100), "recovery_vault": b64(100)})
        assert dup.status_code == 409
        assert c.post("/api/login", json={"name": "alice", "auth": b64(32)}).status_code == 401
        login = c.post("/api/login", json={"name": "alice", "auth": key})
        assert login.status_code == 200
        assert "key_bundle" in login.json()
        assert c.get("/api/mail", headers=auth(t)).status_code == 200
        assert c.post("/api/logout", json={}, headers=auth(t)).status_code == 200
        assert c.get("/api/mail", headers=auth(t)).status_code == 401


def test_session_expiry(tmp_path):
    with mk(tmp_path, session_ttl=-1) as c:
        t, _, _ = register(c, "alice")
        assert c.get("/api/mail", headers=auth(t)).status_code == 401


def test_password_change(tmp_path):
    with mk(tmp_path) as c:
        t, key, _ = register(c, "alice")
        newkey = b64(32)
        r = c.post("/api/password", headers=auth(t), json={
            "auth": key, "new_auth": newkey, "salt": b64(16), "vault": b64(120)})
        assert r.status_code == 200
        newtok = r.json()["token"]
        assert c.get("/api/mail", headers=auth(t)).status_code == 401  # old session revoked
        assert c.get("/api/mail", headers=auth(newtok)).status_code == 200
        assert c.post("/api/login", json={"name": "alice", "auth": key}).status_code == 401
        assert c.post("/api/login", json={"name": "alice", "auth": newkey}).status_code == 200


def test_recovery_requires_signed_server_challenge(tmp_path):
    with mk(tmp_path) as c:
        t, _, dsa = register(c, "alice")
        start = c.post("/api/recovery/start", json={"name": "alice"})
        assert start.status_code == 200
        d = start.json()
        challenge = base64.b64decode(d["challenge"])
        assert ML_DSA_65.verify(base64.b64decode(d["server_pub"]), challenge,
                                base64.b64decode(d["server_sig"]), ctx=b"qmail-server-challenge")
        newkey = b64(32)
        body = {"name": "alice", "challenge_id": d["challenge_id"], "new_auth": newkey,
                "salt": b64(16), "vault": b64(130)}
        # Wrong signature is rejected.
        bad = c.post("/api/recovery/finish", json={
            **body, "signature": base64.b64encode(b"\0" * 3309).decode()})
        assert bad.status_code == 400
        sig = ML_DSA_65.sign(dsa[1], challenge, ctx=b"qmail-recovery")
        ok = c.post("/api/recovery/finish", json={
            **body, "signature": base64.b64encode(sig).decode()})
        assert ok.status_code == 200, ok.text
        # Challenge is single-use and the password was reset.
        again = c.post("/api/recovery/finish", json={
            **body, "signature": base64.b64encode(sig).decode()})
        assert again.status_code == 400
        assert c.get("/api/mail", headers=auth(t)).status_code == 401
        assert c.post("/api/login", json={"name": "alice", "auth": newkey}).status_code == 200


def test_pow_requests_blocks_and_quotas(tmp_path):
    with mk(tmp_path, mailbox_quota=8000, requests_quota=8000, sent_quota=3500, pow_difficulty=DIFF) as c:
        ta, _, _ = register(c, "alice")
        tb, _, dbob = register(c, "bob")
        # Unknown sender lands in Requests.
        r = deliver(c, "alice", sender="stranger@far.test", env=envelope(300))
        assert r.status_code == 200 and r.json()["folder"] == "requests"
        rows = c.get("/api/mail?folder=requests", headers=auth(ta)).json()["items"]
        assert len(rows) == 1
        # Replaying the same PoW is rejected.
        env = envelope(300)
        expires = int(time.time()) + 300
        nonce = pow.mine("alice", env, expires, DIFF)
        payload = {"to": "alice", "from": "x@y.test", "envelope": env,
                   "pow": {"nonce": nonce, "expires": expires}}
        assert c.post("/api/deliver", json=payload).status_code == 200
        assert c.post("/api/deliver", json=payload).status_code == 400
        # Expired PoW and bad PoW rejected.
        assert deliver(c, "alice", env=envelope(), expires=int(time.time()) - 1000).status_code == 400
        bad_env = envelope()
        bad_exp = int(time.time()) + 100
        bad_nonce = next(n for n in range(1000) if not pow.valid_solution("alice", bad_env, bad_exp, str(n), DIFF))
        bad = {"to": "alice", "from": "x@y.test", "envelope": bad_env,
               "pow": {"nonce": str(bad_nonce), "expires": bad_exp}}
        assert c.post("/api/deliver", json=bad).status_code == 400
        # Block lists only apply to proven (signed) senders.
        assert c.post("/api/blocks", headers=auth(ta), json={"sender": "bob@localhost:8000"}).status_code == 200
        assert deliver_signed(c, "alice", "bob@localhost:8000", dbob).status_code == 403
        assert c.delete("/api/blocks/bob@localhost:8000", headers=auth(ta)).status_code == 200
        # Known sender (contact added by sending) goes to Inbox; inbox quota is enforced.
        c.post("/api/sent", headers=auth(ta), json={"envelope": envelope(100), "recipients": ["bob@b.test"]})
        assert c.get("/api/mail?folder=inbox", headers=auth(ta)).status_code == 200
        assert c.post("/api/mail/1/accept", headers=auth(ta), json={}).status_code == 200
        assert c.get("/api/mail?folder=inbox", headers=auth(ta)).json()["items"][0]["folder"] == "inbox"
        # Sent storage quota enforced separately.
        assert c.post("/api/sent", headers=auth(ta), json={"envelope": envelope(900)}).status_code == 507


def test_cursor_pagination_read_delete_sync_and_unpin(tmp_path):
    from app import ipfs
    with mk(tmp_path) as c:
        t, _, _ = register(c, "bob")
        ids = []
        for i in range(5):
            r = deliver(c, "bob", env=envelope(100 + i))
            assert r.status_code == 200, r.text
            rows = c.get("/api/mail?folder=requests", headers=auth(t)).json()["items"]
            ids = [x["id"] for x in rows]
        p1 = c.get("/api/mail?folder=requests&limit=2", headers=auth(t)).json()
        assert len(p1["items"]) == 2 and p1["nextCursor"]
        p2 = c.get("/api/mail?folder=requests&limit=2&before=" + p1["nextCursor"], headers=auth(t)).json()
        assert len(p2["items"]) == 2 and {x["id"] for x in p1["items"]}.isdisjoint({x["id"] for x in p2["items"]})
        mid = p1["items"][0]["id"]
        cid = p1["items"][0]["cid"]
        assert cid in ipfs._client._mock
        assert c.post(f"/api/mail/{mid}/read", headers=auth(t)).status_code == 200
        assert c.delete(f"/api/mail/{mid}", headers=auth(t)).status_code == 200
        # Last reference gone -> unpinned/garbage-collected.
        assert cid not in ipfs._client._mock
        sync = c.get("/api/sync", headers=auth(t)).json()["items"]
        tomb = next(x for x in sync if x["cid"] == cid)
        assert tomb["deleted"] == 1 and tomb["is_read"] == 1
        # Primary message endpoint returns CID + raw bytes the browser can verify.
        other = next(x for x in sync if x["deleted"] == 0)
        got = c.get(f"/api/mail/{other['id']}", headers=auth(t)).json()
        assert got["cid"] == other["cid"] and base64.b64decode(got["raw"])


def test_chunked_blobs_and_rearchive(tmp_path):
    with mk(tmp_path) as c:
        t, _, _ = register(c, "bob")
        chunk = b64(1000)
        up = upload_chunk(c, chunk, token=t)
        assert up.status_code == 200
        cid = up.json()["cid"]
        env = envelope(200, chunks=[cid])
        r = deliver(c, "bob", env=env)
        assert r.status_code == 200
        rows = c.get("/api/mail?folder=requests", headers=auth(t)).json()["items"]
        got = c.get(f"/api/mail/{rows[0]['id']}", headers=auth(t)).json()
        assert got["envelope"]["chunks"] == [cid]
        # Chunk fetch returns raw bytes for browser CID verification.
        b = c.get(f"/api/blobs/{cid}", headers=auth(t)).json()
        assert base64.b64decode(b["raw"]) == base64.b64decode(chunk)
        assert c.post(f"/api/mail/{rows[0]['id']}/rearchive", headers=auth(t),
                      json={"envelope": envelope(300, chunks=[cid])}).status_code == 200
        # Oversized single envelope rejected with a clear 413.
        big = c.post("/api/deliver", json={"to": "bob", "from": "a@b.test",
                                           "envelope": envelope(140_000),
                                           "pow": {"nonce": "0", "expires": int(time.time()) + 60}})
        assert big.status_code == 413


def test_server_list_version_and_prekeys_and_registry_proof(tmp_path):
    from eth_account import Account
    signer = Account.create()
    with mk(tmp_path, registry_signer_key=signer.key.hex(),
            registry_contract="0x" + "11" * 20) as c:
        t, _, dsa = register(c, "alice")
        servers = ["https://a.qmail.test"]
        doc = {"v": 1, "version": 1, "address": "alice@localhost:8000",
               "servers": servers, "issuedAt": "2026-01-01T00:00:00Z"}
        canonical = __import__("json").dumps(doc, sort_keys=True, separators=(",", ":")).encode()
        doc["sig"] = base64.b64encode(ML_DSA_65.sign(dsa[1], canonical, ctx=b"qmail-server-list")).decode()
        raw = __import__("json").dumps(doc).encode()
        r = c.post("/api/server-list", headers=auth(t),
                   json={"raw": base64.b64encode(raw).decode()})
        assert r.status_code == 200, r.text
        got = c.get("/api/server-list/alice").json()
        assert base64.b64decode(got["raw"]) == raw
        # Old version rejected.
        doc1 = dict(doc, version=1)
        raw1 = __import__("json").dumps(doc1).encode()
        assert c.post("/api/server-list", headers=auth(t),
                      json={"raw": base64.b64encode(raw1).decode()}).status_code == 409
        # Prekey signature check.
        kem = os.urandom(1184)
        exp = int(time.time()) + 3600
        msg = f"qmail-prekey-v1|alice@localhost:8000|k1|{base64.b64encode(kem).decode()}|{exp}".encode()
        sig = ML_DSA_65.sign(dsa[1], msg, ctx=b"qmail-prekey")
        r = c.post("/api/prekeys", headers=auth(t), json={
            "key_id": "k1", "kem_pub": base64.b64encode(kem).decode(),
            "signature": base64.b64encode(sig).decode(), "expires": exp})
        assert r.status_code == 200, r.text
        assert c.get("/api/prekeys/alice").json()["items"][0]["key_id"] == "k1"
        # Registry authorisation proof is signed by the server's Ethereum key.
        owner = Account.create().address
        proof = c.post("/api/registry/proof", headers=auth(t), json={
            "owner": owner, "key_cid": c.get("/api/users/alice").json()["cid"],
            "server_list_cid": got["cid"]}).json()
        from eth_account import Account as A
        from eth_account.messages import encode_defunct
        from eth_utils import to_checksum_address
        digest = bytes.fromhex(proof["digest"][2:])
        recovered = A.recover_message(encode_defunct(primitive=digest), signature=proof["proof"])
        assert to_checksum_address(recovered) == to_checksum_address(signer.address)
