"""End-to-end federation tests: two real Q-Mail HTTP servers on separate ports,
separate databases and separate IPFS stores (mock provider) exchanging mail."""
from __future__ import annotations

import base64
import json
import socket
import sqlite3
import threading
import time

import httpx
import pytest
import uvicorn

from app import ipfs, pqc
from app.config import Settings
from app.main import create_app, pack


def auth(tok):
    return {"Authorization": f"Bearer {tok}"}


def _free_socket() -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(16)
    return s


def _start(app, sock: socket.socket):
    config = uvicorn.Config(app, log_level="error", lifespan="off")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server.started:
        if time.time() > deadline:
            raise RuntimeError("uvicorn did not start")
        time.sleep(0.02)
    return server, thread


@pytest.fixture(scope="module")
def nodes(tmp_path_factory):
    root = tmp_path_factory.mktemp("fed")
    sock_a, sock_b = _free_socket(), _free_socket()
    url_a = f"http://127.0.0.1:{sock_a.getsockname()[1]}"
    url_b = f"http://127.0.0.1:{sock_b.getsockname()[1]}"
    db_a, db_b = str(root / "a.db"), str(root / "b.db")

    app_a = create_app(Settings(
        db_a, ["http://localhost:5173"], 1800, ipfs_provider="mock",
        node_domain="a.qmail", federation_peers={"b.qmail": url_b}, federation_timeout=5.0,
    ))
    app_b = create_app(Settings(
        db_b, ["http://localhost:5173"], 1800, ipfs_provider="mock",
        node_domain="b.qmail", federation_peers={"a.qmail": url_a}, federation_timeout=5.0,
    ))
    server_a, thread_a = _start(app_a, sock_a)
    server_b, thread_b = _start(app_b, sock_b)

    with httpx.Client(trust_env=False, timeout=30.0) as http:
        alice = http.post(url_a + "/register", json={
            "username": "Alice", "email": "alice@a.qmail", "password": "password123"})
        assert alice.status_code == 200, alice.text
        bob = http.post(url_b + "/register", json={
            "username": "Bob", "email": "bob@b.qmail", "password": "password456"})
        assert bob.status_code == 200, bob.text
        yield {
            "url_a": url_a, "url_b": url_b, "db_a": db_a, "db_b": db_b,
            "alice": alice.json(), "bob": bob.json(),
        }

    for server, thread in ((server_a, thread_a), (server_b, thread_b)):
        server.should_exit = True
    for thread in (thread_a, thread_b):
        thread.join(timeout=5)
    sock_a.close()
    sock_b.close()


@pytest.fixture()
def http():
    with httpx.Client(trust_env=False, timeout=30.0) as c:
        yield c


def test_federated_mail_two_way(nodes, http):
    a_tok, b_tok = nodes["alice"]["token"], nodes["bob"]["token"]

    r = http.post(nodes["url_a"] + "/send-email", headers=auth(a_tok), json={
        "from_email": "alice@a.qmail", "to_email": "bob@b.qmail",
        "subject": "Across nodes ✓", "body": "Hello from node A",
    })
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["delivery"] == "federated"
    mid = data["id"]

    # Recipient on node B decrypts and verifies the signature against Alice's
    # pinned remote key bundle on node B's own IPFS store.
    inbox = http.post(nodes["url_b"] + "/emails", headers=auth(b_tok)).json()
    msg = next(m for m in inbox if m["id"] == mid)
    assert msg["verified"] and msg["encrypted"] and msg["folder"] == "inbox"
    assert msg["from"] == "alice@a.qmail" and msg["to"] == "bob@b.qmail"
    assert msg["subject"] == "Across nodes ✓" and msg["body"] == "Hello from node A"

    info = http.post(f"{nodes['url_b']}/emails/{mid}/inspect?folder=inbox", headers=auth(b_tok))
    assert info.status_code == 200 and info.json()["signature_valid"]

    # Sender's copy is stored locally and decrypts too.
    sent = http.post(nodes["url_a"] + "/emails/sent", headers=auth(a_tok)).json()
    assert any(m["id"] == mid and m["verified"] and m["body"] == "Hello from node A" for m in sent)

    # Reply in the other direction.
    r2 = http.post(nodes["url_b"] + "/send-email", headers=auth(b_tok), json={
        "from_email": "bob@b.qmail", "to_email": "alice@a.qmail",
        "subject": "Re: Across nodes", "body": "Got it on node B",
    })
    assert r2.status_code == 200, r2.text
    assert r2.json()["delivery"] == "federated"
    a_inbox = http.post(nodes["url_a"] + "/emails", headers=auth(a_tok)).json()
    reply = next(m for m in a_inbox if m["id"] == r2.json()["id"])
    assert reply["verified"] and reply["from"] == "bob@b.qmail" and reply["body"] == "Got it on node B"

    # Both nodes pinned the remote identity fingerprint in their own DB.
    with sqlite3.connect(nodes["db_b"]) as c:
        row = c.execute("SELECT fingerprint FROM remote_users WHERE email='alice@a.qmail'").fetchone()
    assert row and row[0] == nodes["alice"]["fingerprint"]


def test_federated_identity_pin_blocks_key_swap(nodes, http):
    with sqlite3.connect(nodes["db_b"]) as c:
        original = c.execute(
            "SELECT fingerprint FROM remote_users WHERE email='alice@a.qmail'").fetchone()[0]
        c.execute("UPDATE remote_users SET fingerprint='WRONG:FP' WHERE email='alice@a.qmail'")
        c.commit()
    try:
        r = http.post(nodes["url_b"] + "/send-email", headers=auth(nodes["bob"]["token"]), json={
            "from_email": "bob@b.qmail", "to_email": "alice@a.qmail",
            "subject": "swap test", "body": "should be rejected",
        })
        assert r.status_code == 409 and "changed unexpectedly" in r.json()["detail"]
    finally:
        with sqlite3.connect(nodes["db_b"]) as c:
            c.execute("UPDATE remote_users SET fingerprint=? WHERE email='alice@a.qmail'", (original,))
            c.commit()


def test_federation_rejects_impostors_and_bad_envelopes(nodes, http):
    url_b = nodes["url_b"]

    # A remote node may not claim one of node B's own local users as sender.
    r = http.post(url_b + "/federation/deliver", json={
        "from_email": "bob@b.qmail", "to_email": "bob@b.qmail", "message_id": "spoof-1",
        "cid": "Qm" + "1" * 44, "envelope": "eA==",
    })
    assert r.status_code == 400 and "local" in r.json()["detail"]

    # Unknown recipient on this node.
    r = http.post(url_b + "/federation/deliver", json={
        "from_email": "alice@a.qmail", "to_email": "nobody@b.qmail", "message_id": "m1",
        "cid": "Qm" + "1" * 44, "envelope": "eA==",
    })
    assert r.status_code == 404

    # Envelope bytes must match the declared CID.
    raw = b'{"not":"an envelope"}'
    r = http.post(url_b + "/federation/deliver", json={
        "from_email": "alice@a.qmail", "to_email": "bob@b.qmail", "message_id": "m2",
        "cid": ipfs.compute_cid_v0(raw), "envelope": base64.b64encode(raw).decode(),
    })
    assert r.status_code == 400 and "Invalid envelope" in r.json()["detail"]

    # Structurally valid envelope with a forged signature must be rejected.
    forged = pqc.Envelope(pqc.canonical_headers(v="2"), b"\x00" * pqc.SIZES["kem_ciphertext"],
                          b"\x00" * pqc.NONCE_LEN, b"\x00" * pqc.SIZES["gcm_tag"],
                          b"\x00" * pqc.SIZES["dsa_signature"])
    packed = pack(forged)
    r = http.post(url_b + "/federation/deliver", json={
        "from_email": "alice@a.qmail", "to_email": "bob@b.qmail", "message_id": "m3",
        "cid": ipfs.compute_cid_v0(packed), "envelope": base64.b64encode(packed).decode(),
    })
    assert r.status_code == 400 and "signature" in r.json()["detail"].lower()
