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


def test_unicode_mail_roundtrip_and_oversize_rejected(client, users):
    a = users["alice"]["token"]
    r = client.post("/send-email", headers=auth(a), json={
        "from_email": "alice@q.io", "to_email": "bob@q.io", "subject": "héllo ✓", "body": "秘密 ✓"})
    assert r.status_code == 200, r.text
    b = client.post("/login", json={"email": "bob@q.io", "password": "new battery staple"}).json()["token"]
    inbox = client.post("/emails", headers=auth(b)).json()
    m = next(x for x in inbox if x["id"] == r.json()["id"])
    assert m["verified"] and m["subject"] == "héllo ✓" and m["body"] == "秘密 ✓" and m["folder"] == "inbox"

    too_big = client.post("/send-email", headers=auth(a), json={
        "from_email": "alice@q.io", "to_email": "bob@q.io", "subject": "big", "body": "é" * 80_000})
    assert too_big.status_code == 413
    too_long = client.post("/send-email", headers=auth(a), json={
        "from_email": "alice@q.io", "to_email": "bob@q.io", "subject": "big", "body": "x" * 100_001})
    assert too_long.status_code == 422


def test_database_never_contains_plaintext(client, users):
    import sqlite3
    raw = open(client.db_path, "rb").read() + open(client.db_path + "-wal", "rb").read() \
        if __import__("os").path.exists(client.db_path + "-wal") else open(client.db_path, "rb").read()
    assert b"Meet at 5 pm" not in raw
    assert b"correct horse" not in raw

def test_published_message_leaks_nothing_and_survives_restart(tmp_path):
    s = Settings(str(tmp_path / "t.db"), ["http://x"], 1800, ipfs_provider="local")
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


def test_old_inline_envelope_schema_is_migrated(tmp_path):
    import sqlite3
    db = tmp_path / "old.db"
    con = sqlite3.connect(db)
    con.executescript("""
        CREATE TABLE mailbox (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message_id TEXT NOT NULL, owner TEXT NOT NULL, folder TEXT NOT NULL,
            headers BLOB NOT NULL, kem_ct BLOB NOT NULL, nonce BLOB NOT NULL,
            body_ct BLOB NOT NULL, signature BLOB NOT NULL,
            is_read INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL
        );
    """)
    con.commit(); con.close()
    c = TestClient(create_app(Settings(str(db), ["http://x"], 1800, ipfs_provider="mock")))
    r = c.post("/register", json={"email": "new@q.io", "password": "password123"})
    assert r.status_code == 200, r.text


def test_self_send_delete_only_one_folder(tmp_path):
    c = TestClient(create_app(Settings(str(tmp_path / "t.db"), ["http://x"], 1800, ipfs_provider="mock")))
    t = c.post("/register", json={"email": "solo@q.io", "password": "password123"}).json()["token"]
    r = c.post("/send-email", headers=auth(t), json={
        "from_email": "solo@q.io", "to_email": "solo@q.io", "subject": "note", "body": "hi"})
    assert r.status_code == 200, r.text
    mid = r.json()["id"]
    assert len(c.post("/emails", headers=auth(t)).json()) == 1
    assert len(c.post("/emails/sent", headers=auth(t)).json()) == 1
    assert c.delete(f"/emails/{mid}?folder=inbox", headers=auth(t)).status_code == 200
    assert c.post("/emails", headers=auth(t)).json() == []
    assert len(c.post("/emails/sent", headers=auth(t)).json()) == 1
