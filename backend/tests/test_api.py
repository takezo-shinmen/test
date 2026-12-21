import pytest
from fastapi.testclient import TestClient
from app.config import Settings
from app.main import create_app


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    db = tmp_path_factory.mktemp("d") / "t.db"
    c = TestClient(create_app(Settings(str(db), ["http://localhost:5173"], 1800, ipfs_provider="mock")))
    c.db_path = str(db)
    return c


def auth(tok): return {"Authorization": f"Bearer {tok}"}


@pytest.fixture(scope="module")
def users(client):
    out = {}
    for n in ("alice", "bob"):
        r = client.post("/register", json={"username": n, "email": f"{n}@q.io", "password": "correct horse"})
        assert r.status_code == 200, r.text
        out[n] = r.json()
    return out


def test_register_returns_real_key_sizes(users):
    import base64
    assert len(base64.b64decode(users["alice"]["kyber_pub"])) == 1184
    assert len(base64.b64decode(users["alice"]["dili_pub"])) == 1952


def test_duplicate_register(client, users):
    r = client.post("/register", json={"email": "alice@q.io", "password": "whatever123"})
    assert r.status_code == 400


def test_send_receive_end_to_end(client, users):
    a, b = users["alice"]["token"], users["bob"]["token"]
    r = client.post("/send-email", headers=auth(a), json={
        "from_email": "alice@q.io", "to_email": "bob@q.io", "subject": "Plan", "body": "Meet at 5 pm"})
    assert r.status_code == 200 and r.json()["wire"] == {
        "kem_ciphertext": 1088, "nonce": 12, "encrypted_body": r.json()["wire"]["encrypted_body"], "signature": 3309}
    mid = r.json()["id"]

    inbox = client.post("/emails", headers=auth(b)).json()
    assert inbox[0]["body"] == "Meet at 5 pm" and inbox[0]["verified"] and inbox[0]["encrypted"]
    assert inbox[0]["from"] == "alice@q.io" and inbox[0]["id"] == mid

    sent = client.post("/emails/sent", headers=auth(a)).json()
    assert sent[0]["body"] == "Meet at 5 pm"          # sender copy decrypts too

    info = client.post(f"/emails/{mid}/inspect", headers=auth(b)).json()
    assert info["signature_valid"] and info["parts"][0]["bytes"] == 1088


def test_spoofed_sender_rejected(client, users):
    r = client.post("/send-email", headers=auth(users["alice"]["token"]), json={
        "from_email": "bob@q.io", "to_email": "alice@q.io", "subject": "x", "body": "y"})
    assert r.status_code == 403


def test_unknown_recipient_and_no_auth(client, users):
    r = client.post("/send-email", headers=auth(users["alice"]["token"]), json={
        "from_email": "alice@q.io", "to_email": "nobody@q.io", "subject": "x", "body": "y"})
    assert r.status_code == 404
    assert client.post("/emails").status_code == 401


def test_login_logout_and_change_password(client, users):
    assert client.post("/login", json={"email": "bob@q.io", "password": "nope"}).status_code == 401
    t = client.post("/login", json={"email": "bob@q.io", "password": "correct horse"}).json()["token"]
    assert client.post("/change-password", headers=auth(t),
                       json={"current_password": "correct horse", "new_password": "new battery staple"}).status_code == 200
    t2 = client.post("/login", json={"email": "bob@q.io", "password": "new battery staple"}).json()["token"]
    # old mail still decrypts after password change: the keys did not change, only their wrapping
    assert client.post("/emails", headers=auth(t2)).json()[0]["body"] == "Meet at 5 pm"
    client.post("/logout", headers=auth(t2))
    assert client.post("/emails", headers=auth(t2)).status_code == 401


def test_delete_only_removes_own_copy(client, users):
    a = client.post("/login", json={"email": "alice@q.io", "password": "correct horse"}).json()["token"]
    b = client.post("/login", json={"email": "bob@q.io", "password": "new battery staple"}).json()["token"]
    mid = client.post("/emails/sent", headers=auth(a)).json()[0]["id"]
    assert client.delete(f"/emails/{mid}", headers=auth(a)).status_code == 200
    assert client.post("/emails/sent", headers=auth(a)).json() == []
    assert len(client.post("/emails", headers=auth(b)).json()) == 1


def test_database_never_contains_plaintext(client, users):
    import sqlite3
    raw = open(client.db_path, "rb").read() + open(client.db_path + "-wal", "rb").read() \
        if __import__("os").path.exists(client.db_path + "-wal") else open(client.db_path, "rb").read()
    assert b"Meet at 5 pm" not in raw
    assert b"correct horse" not in raw

def test_published_message_leaks_nothing_and_survives_restart(tmp_path):
    s = Settings(str(tmp_path / "t.db"), ["http://x"], 1800)        # default "local" provider
    c = TestClient(create_app(s))
    for n in ("alice", "bob"):
        assert c.post("/register", json={"email": f"{n}@q.io", "password": "password123"}).status_code == 200
    a = c.post("/login", json={"email": "alice@q.io", "password": "password123"}).json()["token"]
    cid = c.post("/send-email", headers=auth(a), json={"from_email": "alice@q.io", "to_email": "bob@q.io",
                 "subject": "TopSecretSubject", "body": "Meet at 5 pm"}).json()["cid"]
    blob = (tmp_path / "t.db.blocks" / cid).read_bytes()
    assert not any(x in blob for x in (b"alice", b"bob@", b"TopSecret", b"Meet"))

    c = TestClient(create_app(s))                                    # restart
    b = c.post("/login", json={"email": "bob@q.io", "password": "password123"}).json()["token"]
    m = c.post("/emails", headers=auth(b)).json()[0]
    assert m["verified"] and m["subject"] == "TopSecretSubject" and m["body"] == "Meet at 5 pm"

    (tmp_path / "t.db.blocks" / cid).write_bytes(blob + b" ")       # tamper
    m = c.post("/emails", headers=auth(b)).json()[0]
    assert not m["verified"] and "Meet" not in m["body"]


def test_validation_errors_are_text(tmp_path):
    c = TestClient(create_app(Settings(str(tmp_path / "t.db"), ["http://x"], 1800, ipfs_provider="mock")))
    r = c.post("/register", json={"email": "a@q.io", "password": "short"})
    assert r.status_code == 422 and isinstance(r.json()["detail"], str)
