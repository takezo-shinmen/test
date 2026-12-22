import base64
import hashlib
import http.server
import os
import socketserver
import threading
import time

import pytest
from fastapi.testclient import TestClient

from app import backup, ipfs, pow, proxy
from app.config import Settings
from app.main import create_app


def test_ssrf_validation_blocks_private_and_wrong_scheme(monkeypatch):
    real = proxy.socket.getaddrinfo
    monkeypatch.setattr(proxy.socket, "getaddrinfo",
                        lambda host, port, **kw: [(2, 1, 6, "", ("93.184.216.34", port))]
                        if host == "example.com" else real(host, port, **kw))
    proxy.validate_url("https://example.com/path", allow_private=False)
    for bad in ("http://example.com", "https://127.0.0.1/x", "https://10.0.0.5/x",
                "https://169.254.169.254/latest/meta-data", "https://[::1]/x",
                "https://user:pass@example.com/x", "file:///etc/passwd"):
        with pytest.raises(proxy.FetchError):
            proxy.validate_url(bad, allow_private=False)


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/ok":
            body = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/big":
            body = b"x" * 5000
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/ok")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *args):
        pass


@pytest.mark.asyncio
async def test_proxy_size_limit_and_redirects():
    srv = socketserver.TCPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        assert await proxy.safe_get(base + "/ok", 100, allow_private=True) == b'{"ok": true}'
        with pytest.raises(proxy.FetchError, match="too large"):
            await proxy.safe_get(base + "/big", 100, allow_private=True)
        with pytest.raises(proxy.FetchError, match="302"):
            await proxy.safe_get(base + "/redirect", 100, allow_private=True)
        with pytest.raises(proxy.FetchError):
            await proxy.safe_get(base + "/ok", 100, allow_private=False)
    finally:
        srv.shutdown()
        srv.server_close()


def test_encrypted_backup_and_restore(tmp_path):
    b64 = lambda n: base64.b64encode(os.urandom(n)).decode()
    db1 = str(tmp_path / "one.db")
    settings = Settings(db1, ipfs_provider="mock", pow_difficulty=4,
                        server_secret="backup-test", web_dir="")
    with TestClient(create_app(settings)) as c:
        key = b64(32)
        r = c.post("/api/register", json={
            "name": "alice", "salt": b64(16), "auth": key,
            "kem_pub": b64(1184), "dsa_pub": b64(1952),
            "vault": b64(100), "recovery_vault": b64(100)})
        assert r.status_code == 200
        env = {"kem_ct": b64(1088), "nonce": b64(12), "body_ct": b64(120)}
        expires = int(time.time()) + 300
        nonce = pow.mine("alice", env, expires, 4)
        token = r.json()["token"]
        c.post("/api/deliver", json={"to": "alice", "from": "a@b.test", "envelope": env,
                                     "pow": {"nonce": nonce, "expires": expires}})
        rows = c.get("/api/mail?folder=requests", headers={"Authorization": f"Bearer {token}"}).json()["items"]
        assert len(rows) == 1
        cid = rows[0]["cid"]
    live_client = ipfs._client
    backup_path = str(tmp_path / "backup.qmb")
    passphrase = "correct horse battery staple"
    result = backup.create_backup(backup_path, passphrase, db_path=db1, settings=settings,
                                  client=live_client)
    assert result["pins"] >= 1
    blob = open(backup_path, "rb").read()
    assert b"alice" not in blob  # encrypted at rest
    with pytest.raises(Exception):
        backup.decrypt_backup(blob, "wrong passphrase")
    assert backup.decrypt_backup(blob, passphrase)["pins"]["cids"]

    db2 = str(tmp_path / "restored.db")
    restore_settings = Settings(db2, ipfs_provider="mock", pow_difficulty=4,
                                server_secret="backup-test", web_dir="")
    restored_client = ipfs.IPFSClient(restore_settings)
    out = backup.restore_backup(backup_path, passphrase, db_path=db2,
                                settings=restore_settings, client=restored_client)
    assert out["database"] == "restored"
    assert cid in restored_client._mock
    # Restored database has the account and mailbox row.
    import sqlite3
    with sqlite3.connect(db2) as con:
        assert con.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1
        assert con.execute("SELECT COUNT(*) FROM mailbox").fetchone()[0] == 1
