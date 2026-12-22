import base64
import http.server
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

import pytest
from dilithium_py.ml_dsa import ML_DSA_65
from fastapi.testclient import TestClient

from app import ipfs, pow
from app.config import ConfigError, Settings, load_settings
from app.main import create_app

ROOT = Path(__file__).resolve().parents[2]
BACKEND = ROOT / "backend"
DIFF = 4


def b64(n):
    return base64.b64encode(os.urandom(n)).decode()


def envelope(n=256):
    return {"kem_ct": b64(1088), "nonce": b64(12), "body_ct": b64(n)}


def mk(tmp_path, **kw):
    opts = dict(ipfs_provider="mock", pow_difficulty=DIFF, server_secret="test-secret",
                web_dir="")
    opts.update(kw)
    return TestClient(create_app(Settings(str(tmp_path / "t.db"), **opts)))


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def register(c, name):
    key = b64(32)
    dsa = ML_DSA_65.keygen()
    r = c.post("/api/register", json={
        "name": name, "salt": b64(16), "auth": key,
        "kem_pub": base64.b64encode(os.urandom(1184)).decode(),
        "dsa_pub": base64.b64encode(dsa[0]).decode(),
        "vault": b64(100), "recovery_vault": b64(100),
    })
    assert r.status_code == 200, r.text
    return r.json()["token"], key, dsa


def deliver(c, to, sender="stranger@far.test", env=None, expires=None, signature=None, bad_pow=False):
    env = env or envelope()
    expires = expires or int(time.time()) + 300
    if bad_pow:
        bad_nonce = next(str(n) for n in range(1000)
                         if not pow.valid_solution(to, env, expires, str(n), DIFF))
        payload = {"to": to, "from": sender, "envelope": env,
                   "pow": {"nonce": bad_nonce, "expires": expires}}
    else:
        nonce = pow.mine(to, env, expires, DIFF)
        payload = {"to": to, "from": sender, "envelope": env,
                   "pow": {"nonce": nonce, "expires": expires}}
    if signature:
        payload["signature"] = signature
    return c.post("/api/deliver", json=payload)


def signed_delivery(c, to, sender, dsa, env=None):
    env = env or envelope()
    expires = int(time.time()) + 300
    msg = pow.delivery_message(to, sender, env, expires)
    sig = base64.b64encode(ML_DSA_65.sign(dsa[1], msg, ctx=pow.DELIVERY_CTX)).decode()
    return deliver(c, to, sender, env=env, expires=expires, signature=sig)


def upload_with_pow(c, raw: bytes, expires=None):
    expires = expires or int(time.time()) + 300
    nonce = pow.mine_upload(raw, expires, DIFF)
    return c.post("/api/blobs", json={
        "data": base64.b64encode(raw).decode(),
        "pow": {"nonce": nonce, "expires": expires},
    })


# ------------------------------------------------------------------ item 1 --
def test_requirements_include_sqlalchemy_asyncio_and_server_starts(tmp_path):
    lines = [line.strip() for line in (BACKEND / "requirements.txt").read_text().splitlines()]
    assert "SQLAlchemy[asyncio]==2.1.10" in lines
    assert "asyncpg==0.32.0" in lines

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    env = os.environ.copy()
    env.update({
        "QMAIL_ENV": "development",
        "QMAIL_DB_PATH": str(tmp_path / "fresh.db"),
        "QMAIL_IPFS_PROVIDER": "mock",
        "QMAIL_WEB_DIR": "",
    })
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1",
         "--port", str(port)],
        cwd=BACKEND, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        deadline = time.time() + 25
        body = None
        while time.time() < deadline:
            assert proc.poll() is None, proc.stdout.read() if proc.stdout else "server exited"
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/info", timeout=1) as r:
                    body = r.read().decode()
                    break
            except Exception:
                time.sleep(0.2)
        assert body is not None, "server did not answer /api/info"
        assert '"service":"qmail"' in body
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


# ------------------------------------------------------------------ item 2 --
def test_deliver_checks_pow_before_sender_limit_and_uses_proven_sender_limit(tmp_path):
    with mk(tmp_path, deliver_ip_limit=100, deliver_sender_limit=2,
            deliver_ip_window=600, deliver_sender_window=600) as c:
        register(c, "alice")
        register(c, "bob")
        _, _, alice_dsa = register(c, "alice2")
        # 35 junk requests claiming alice2@localhost:8000 must not rate-limit her.
        for _ in range(35):
            r = deliver(c, "bob", sender="alice2@localhost:8000", bad_pow=True)
            assert r.status_code == 400, r.text
        # Two proven (signed) deliveries are allowed, then the per-sender limit applies.
        r1 = signed_delivery(c, "bob", "alice2@localhost:8000", alice_dsa)
        assert r1.status_code == 200 and r1.json()["folder"] == "requests"
        r2 = signed_delivery(c, "bob", "alice2@localhost:8000", alice_dsa)
        assert r2.status_code == 200
        r3 = signed_delivery(c, "bob", "alice2@localhost:8000", alice_dsa)
        assert r3.status_code == 429


def test_unproven_sender_ignores_blocks_and_contacts_and_is_ip_limited(tmp_path):
    with mk(tmp_path, deliver_ip_limit=2, deliver_ip_window=600, pow_difficulty=DIFF) as c:
        tb, _, _ = register(c, "bob")
        # Bob has stranger@far.test as a known contact and has blocked them.
        assert c.post("/api/sent", headers=auth(tb), json={
            "envelope": envelope(100), "recipients": ["stranger@far.test"]}).status_code == 200
        assert c.post("/api/blocks", headers=auth(tb),
                      json={"sender": "stranger@far.test"}).status_code == 200
        # Unproven sender still lands in Requests (block/contact rules are only for proven senders).
        r1 = deliver(c, "bob", sender="stranger@far.test")
        assert r1.status_code == 200 and r1.json()["folder"] == "requests"
        r2 = deliver(c, "bob", sender="stranger@far.test", env=envelope(210))
        assert r2.status_code == 200 and r2.json()["folder"] == "requests"
        # Third unproven request from the same IP is rate-limited by IP.
        r3 = deliver(c, "bob", sender="stranger@far.test", env=envelope(220))
        assert r3.status_code == 429


def test_proven_known_contact_lands_in_inbox(tmp_path):
    with mk(tmp_path) as c:
        tb, _, _ = register(c, "bob")
        _, _, alice_dsa = register(c, "alice")
        r = signed_delivery(c, "bob", "alice@localhost:8000", alice_dsa)
        assert r.status_code == 200 and r.json()["folder"] == "requests"
        rows = c.get("/api/mail?folder=requests", headers=auth(tb)).json()["items"]
        assert c.post(f"/api/mail/{rows[0]['id']}/accept", headers=auth(tb),
                      json={"sender": "alice@localhost:8000"}).status_code == 200
        r2 = signed_delivery(c, "bob", "alice@localhost:8000", alice_dsa)
        assert r2.status_code == 200 and r2.json()["folder"] == "inbox"
        # The same known sender without a signature is NOT proven: always Requests.
        r3 = deliver(c, "bob", sender="alice@localhost:8000", env=envelope(280))
        assert r3.status_code == 200 and r3.json()["folder"] == "requests"


class _UserKeyHandler(http.server.BaseHTTPRequestHandler):
    body = b""

    def do_GET(self):
        if self.path == "/api/users/alice":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(self.body)))
            self.end_headers()
            self.wfile.write(self.body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *args):
        pass


def test_remote_sender_proof_is_verified_against_published_key(tmp_path):
    import json
    kem = os.urandom(1184)
    dsa = ML_DSA_65.keygen()
    raw = json.dumps({
        "v": 1, "kem": "ML-KEM-768", "dsa": "ML-DSA-65",
        "kyber_public_key": base64.b64encode(kem).decode(),
        "dilithium_public_key": base64.b64encode(dsa[0]).decode(),
    }, sort_keys=True, separators=(",", ":")).encode()
    cid = ipfs.compute_cid_v0(raw)
    body = json.dumps({
        "cid": cid, "raw": base64.b64encode(raw).decode(),
        "dsa_pub": base64.b64encode(dsa[0]).decode(),
    }).encode()
    handler = type("H", (_UserKeyHandler,), {"body": body})
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        with mk(tmp_path, proxy_allow_private=True) as c:
            tb, _, _ = register(c, "bob")
            sender = f"alice@127.0.0.1:{port}"
            assert c.post("/api/sent", headers=auth(tb), json={
                "envelope": envelope(90), "recipients": [sender]}).status_code == 200
            # Signed by the published remote key -> proven, so known contact lands in Inbox.
            r = signed_delivery(c, "bob", sender, dsa)
            assert r.status_code == 200 and r.json()["folder"] == "inbox"
            # Unsigned/forged claimed sender is unproven -> Requests even though known.
            r2 = deliver(c, "bob", sender=sender, env=envelope(120))
            assert r2.status_code == 200 and r2.json()["folder"] == "requests"
    finally:
        srv.shutdown()
        srv.server_close()


# ------------------------------------------------------------------ item 3 --
def test_uploads_require_proof_or_ticket_and_enforce_ip_limit(tmp_path):
    with mk(tmp_path, max_upload_bytes_per_ip=1500, max_total_blob_bytes=10_000) as c:
        token, _, _ = register(c, "bob")
        data1 = os.urandom(1000)
        payload = base64.b64encode(data1).decode()
        # No proof and no ticket.
        assert c.post("/api/blobs", json={"data": payload}).status_code == 401
        # Bad PoW.
        bad = c.post("/api/blobs", json={
            "data": payload, "pow": {"nonce": "bad", "expires": int(time.time()) + 300}})
        assert bad.status_code == 400
        # Valid PoW works once; replay is rejected.
        expires = int(time.time()) + 300
        nonce = pow.mine_upload(data1, expires, DIFF)
        good = {"data": payload, "pow": {"nonce": nonce, "expires": expires}}
        assert c.post("/api/blobs", json=good).status_code == 200
        assert c.post("/api/blobs", json=good).status_code == 400
        # Signed upload ticket requires a login and works for uploads.
        assert c.post("/api/blobs/ticket", json={}).status_code == 401
        ticket = c.post("/api/blobs/ticket", headers=auth(token), json={}).json()["ticket"]
        data2 = os.urandom(1000)
        r = c.post("/api/blobs", json={
            "data": base64.b64encode(data2).decode(), "ticket": ticket})
        assert r.status_code == 413  # per-IP byte limit (1500) exceeded


def test_ticket_upload_and_total_storage_limit(tmp_path):
    with mk(tmp_path, max_upload_bytes_per_ip=10_000, max_total_blob_bytes=1500) as c:
        token, _, _ = register(c, "bob")
        ticket = c.post("/api/blobs/ticket", headers=auth(token), json={}).json()["ticket"]
        r1 = c.post("/api/blobs", headers=auth(token), json={
            "data": base64.b64encode(os.urandom(1000)).decode(), "ticket": ticket})
        assert r1.status_code == 200, r1.text
        r2 = c.post("/api/blobs", headers=auth(token), json={
            "data": base64.b64encode(os.urandom(1000)).decode(), "ticket": ticket})
        assert r2.status_code == 507


def test_old_unreferenced_blobs_are_periodically_unpinned(tmp_path):
    with mk(tmp_path, blob_gc_interval=0.05, blob_ttl=0) as c:
        raw = os.urandom(400)
        r = upload_with_pow(c, raw)
        assert r.status_code == 200, r.text
        cid = r.json()["cid"]
        assert cid in ipfs._client._mock
        deadline = time.time() + 5
        while cid in ipfs._client._mock and time.time() < deadline:
            time.sleep(0.05)
        assert cid not in ipfs._client._mock


def test_blob_gc_keeps_referenced_chunks(tmp_path):
    with mk(tmp_path, blob_gc_interval=0.05, blob_ttl=0.2) as c:
        register(c, "bob")
        raw = os.urandom(400)
        cid = upload_with_pow(c, raw).json()["cid"]
        env = envelope(150)
        env["blobs"] = [cid]
        assert deliver(c, "bob", env=env).status_code == 200
        time.sleep(0.6)
        assert cid in ipfs._client._mock


# ------------------------------------------------------------------ item 4 --
def production_settings(**kw):
    base = dict(
        db_path="qmail.db",
        database_url="postgresql+asyncpg://qmail:A-long-random-db-pass-9f3k@postgres:5432/qmail",
        environment="production",
        server_secret="S" * 48,
        cluster_secret="C" * 48,
        ipfs_provider="mock",
        web_dir="",
    )
    base.update(kw)
    return Settings(**base)


def test_production_refuses_missing_or_default_secrets(tmp_path):
    production_settings().validate()
    bad_cases = [
        {"server_secret": ""},
        {"server_secret": "dev-insecure-secret-change-me"},
        {"server_secret": "too-short"},
        {"database_url": ""},
        {"database_url": "sqlite+aiosqlite:///qmail.db"},
        {"database_url": "postgresql+asyncpg://qmail:qmail@postgres:5432/qmail"},
        {"database_url": "postgresql+asyncpg://qmail:@postgres:5432/qmail"},
        {"cluster_secret": ""},
        {"cluster_secret": "0" * 64},
        {"cluster_secret": "short"},
    ]
    for bad in bad_cases:
        with pytest.raises(ConfigError):
            production_settings(**bad).validate()
    with pytest.raises(ConfigError):
        create_app(production_settings(server_secret="dev-insecure-secret-change-me"))
    # Explicit development mode still allows local placeholder secrets.
    Settings(environment="development").validate()


def test_load_settings_production_validation(monkeypatch):
    # Missing QMAIL_ENV defaults to production and refuses default secrets.
    monkeypatch.delenv("QMAIL_ENV", raising=False)
    monkeypatch.delenv("QMAIL_SERVER_SECRET", raising=False)
    monkeypatch.delenv("QMAIL_DATABASE_URL", raising=False)
    monkeypatch.delenv("QMAIL_CLUSTER_SECRET", raising=False)
    monkeypatch.delenv("CLUSTER_SECRET", raising=False)
    with pytest.raises(ConfigError):
        load_settings()
    # Explicit development mode remains available for local use/tests.
    monkeypatch.setenv("QMAIL_ENV", "development")
    assert load_settings().environment == "development"
    monkeypatch.setenv("QMAIL_ENV", "production")
    monkeypatch.setenv("QMAIL_SERVER_SECRET", "dev-insecure-secret-change-me")
    monkeypatch.setenv("QMAIL_DATABASE_URL", "postgresql+asyncpg://qmail:qmail@postgres:5432/qmail")
    monkeypatch.setenv("QMAIL_CLUSTER_SECRET", "0" * 64)
    with pytest.raises(ConfigError):
        load_settings()
    monkeypatch.setenv("QMAIL_SERVER_SECRET", "S" * 48)
    monkeypatch.setenv("QMAIL_DATABASE_URL",
                       "postgresql+asyncpg://qmail:A-long-random-db-pass-9f3k@postgres:5432/qmail")
    monkeypatch.setenv("QMAIL_CLUSTER_SECRET", "C" * 48)
    assert load_settings().environment == "production"


# ------------------------------------------------------------------ item 5 --
def test_account_lookup_and_delivery_lookup_are_strictly_rate_limited(tmp_path):
    with mk(tmp_path, lookup_limit=3, lookup_window=900) as c:
        register(c, "bob")
        for i in range(3):
            assert c.get(f"/api/users/nobody{i}").status_code == 404
        assert c.get("/api/users/nobody4").status_code == 429
        for i in range(3):
            r = deliver(c, f"missing{i}")
            assert r.status_code == 404, r.text
        assert deliver(c, "missing4").status_code == 429


# --------------------------------------------------------------- item 6/7 --
def test_docker_build_passes_web3_and_ipfs_args():
    dockerfile = (ROOT / "Dockerfile").read_text()
    compose = (ROOT / "docker-compose.yml").read_text()
    for var in ("VITE_REGISTRY_ADDRESS", "VITE_REGISTRY_CHAIN_ID",
                "VITE_SEPOLIA_RPC_URL", "VITE_IPFS_GATEWAYS"):
        assert f"ARG {var}" in dockerfile
        assert f"ENV VITE_" in dockerfile  # exported into the build environment
        assert f"{var}:" in compose
        assert var in compose


def test_compose_runs_three_kubo_and_three_cluster_peers_with_pinned_images():
    yaml = pytest.importorskip("yaml")
    compose_text = (ROOT / "docker-compose.yml").read_text()
    data = yaml.safe_load(compose_text)
    services = data["services"]
    kubos = {n: s for n, s in services.items()
             if str(s.get("image", "")).startswith("ipfs/kubo:")}
    clusters = {n: s for n, s in services.items()
                if str(s.get("image", "")).startswith("ipfs/ipfs-cluster:")}
    assert len(kubos) == 3
    assert len(clusters) == 3
    for service in list(kubos.values()) + list(clusters.values()):
        image = service["image"]
        assert not image.endswith(":latest")
        assert ":v" in image
    backend = services["backend"]
    assert backend["environment"]["QMAIL_ENV"] == "production"
    assert len(backend["environment"]["QMAIL_KUBO_API"].split(",")) == 3
    for secret_var in ("POSTGRES_PASSWORD", "QMAIL_SERVER_SECRET", "CLUSTER_SECRET"):
        assert f"${{{secret_var}:?" in compose_text
    assert "QMAIL_CLUSTER_SECRET" in backend["environment"]


def test_split_local_and_docker_env_examples():
    local = (BACKEND / ".env.example").read_text()
    docker = (BACKEND / ".env.docker.example").read_text()
    assert "QMAIL_ENV=development" in local
    assert "postgres:5432" not in local
    assert "kubo:5001" not in local
    assert "http://127.0.0.1:5001" in local
    assert "QMAIL_ENV=production" in docker
    assert "postgres:5432" in docker
    assert "kubo0:5001" in docker


class _CatHandler(http.server.BaseHTTPRequestHandler):
    payload = b""

    def do_POST(self):
        if self.path.startswith("/api/v0/cat"):
            length = int(self.headers.get("content-length") or 0)
            if length:
                self.rfile.read(length)
            self.send_response(200)
            self.send_header("Content-Length", str(len(self.payload)))
            self.end_headers()
            self.wfile.write(self.payload)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *args):
        pass


def test_ipfs_reading_continues_when_one_kubo_node_is_down(tmp_path):
    payload = b"replicated block payload"
    cid = ipfs.compute_cid_v0(payload)
    dead = socket.socket()
    dead.bind(("127.0.0.1", 0))
    dead_port = dead.getsockname()[1]
    dead.close()

    handler = type("H", (_CatHandler,), {"payload": payload})
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        settings = Settings(
            str(tmp_path / "ipfs.db"), ipfs_provider="kubo",
            kubo_api=f"http://127.0.0.1:{dead_port},http://127.0.0.1:{port}",
            ipfs_gateways=(), ipfs_timeout=1.0)
        client = ipfs.IPFSClient(settings)
        assert client.cat(cid) == payload
    finally:
        srv.shutdown()
        srv.server_close()
