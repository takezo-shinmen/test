import base64, os

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app

b64 = lambda n: base64.b64encode(os.urandom(n)).decode()
auth = lambda t: {"Authorization": f"Bearer {t}"}
envelope = lambda: {"kem_ct": b64(1088), "nonce": b64(12), "body_ct": b64(4112)}


def mk(tmp_path, **kw):
    return TestClient(create_app(Settings(str(tmp_path / "t.db"), ipfs_provider="mock", **kw)))


def register(c, name, key=None):
    key = key or b64(32)
    r = c.post("/api/register", json={"name": name, "salt": b64(16), "auth": key, "kem_pub": b64(1184),
                                      "dsa_pub": b64(1952), "vault": b64(6460)})
    assert r.status_code == 200, r.text
    return r.json()["token"], key


def test_accounts(tmp_path):
    c = mk(tmp_path)
    t, key = register(c, "alice")
    assert c.post("/api/register", json={"name": "alice", "salt": b64(16), "auth": key, "kem_pub": b64(1184),
                                         "dsa_pub": b64(1952), "vault": "AA=="}).status_code == 409
    assert c.post("/api/login", json={"name": "alice", "auth": b64(32)}).status_code == 401
    assert c.post("/api/login", json={"name": "alice", "auth": key}).status_code == 200
    assert c.post("/api/logout", json={}, headers=auth(t)).status_code == 200
    assert c.get("/api/mail", headers=auth(t)).status_code == 401


def test_delivery_is_private_to_the_owner(tmp_path):
    c = mk(tmp_path)
    a, _ = register(c, "alice")
    b, _ = register(c, "bob")
    env = envelope()
    for _ in range(2):   # an identical re-send is stored once
        assert c.post("/api/deliver", json={"to": "bob", "envelope": env}).status_code == 200
    rows = c.get("/api/mail", headers=auth(b)).json()
    assert len(rows) == 1
    path = f"/api/mail/{rows[0]['id']}"
    assert c.get(path, headers=auth(b)).json() == env
    assert c.get(path, headers=auth(a)).status_code == 404
    assert c.delete(path, headers=auth(a)).status_code == 404
    assert c.get(path).status_code == 401
    assert c.post("/api/sent", json={"envelope": env}).status_code == 401


def test_limits(tmp_path):
    c = mk(tmp_path, mailbox_quota=8000)
    register(c, "bob")
    send = lambda e: c.post("/api/deliver", json={"to": "bob", "envelope": e}).status_code
    assert send(envelope()) == 200
    assert send(envelope()) == 507
    assert send({**envelope(), "kem_ct": b64(10)}) == 400
    assert c.post("/api/deliver", content=b"x" * 500_000).status_code == 413
    assert c.post("/api/deliver", json={"to": "nobody", "envelope": envelope()}).status_code == 404


def test_largest_allowed_message_is_stored(tmp_path):
    c = mk(tmp_path)
    t, _ = register(c, "bob")
    big = {**envelope(), "body_ct": b64(180_000)}
    assert c.post("/api/deliver", json={"to": "bob", "envelope": big}).status_code == 200
    assert c.get(f"/api/mail/{c.get('/api/mail', headers=auth(t)).json()[0]['id']}", headers=auth(t)).json() == big
