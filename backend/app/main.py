"""
Q-Mail server. It never sees plaintext or private keys: browsers generate the
ML-KEM / ML-DSA keys, encrypt, sign, verify and decrypt. The server stores
public keys and ciphertext (in IPFS) and a per-user mailbox index.

Addresses are name@server. To mail another server, the sender's browser posts
the ciphertext straight to that server's /api/deliver.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import ipfs
from .config import Settings, load_settings
from .db import Database
from .ipfs import IPFSError
from .limits import RateLimiter

NAME = r"^[a-z0-9][a-z0-9._-]{0,31}$"
B64_KEY = Field(max_length=4096)
now_iso = lambda: datetime.now(timezone.utc).isoformat()
b64 = lambda b: base64.b64encode(b).decode()


def unb64(s: str, size: int | None = None) -> bytes:
    try:
        raw = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        raise HTTPException(400, "Invalid base64") from None
    if size is not None and len(raw) != size:
        raise HTTPException(400, "Unexpected field size")
    return raw


class Envelope(BaseModel):
    kem_ct: str = Field(max_length=1500)          # 1088 bytes
    nonce: str = Field(max_length=16)             # 12 bytes
    body_ct: str = Field(max_length=250_000)


class RegisterIn(BaseModel):
    name: str = Field(pattern=NAME)
    salt: str = Field(max_length=24)
    auth: str = Field(max_length=44)
    kem_pub: str = B64_KEY
    dsa_pub: str = B64_KEY
    vault: str = Field(max_length=20_000)


class LoginIn(BaseModel):
    name: str = Field(pattern=NAME)
    auth: str = Field(max_length=44)


class PasswordIn(BaseModel):
    auth: str = Field(max_length=44)
    new_auth: str = Field(max_length=44)
    salt: str = Field(max_length=24)
    vault: str = Field(max_length=20_000)


class DeliverIn(BaseModel):
    to: str = Field(pattern=NAME)
    envelope: Envelope


class SentIn(BaseModel):
    envelope: Envelope


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    db = Database(settings.db_path)
    ipfs.configure(settings)
    limiter = RateLimiter()
    app = FastAPI(title="Q-Mail server", docs_url=None, redoc_url=None, openapi_url=None)

    # Browsers on other Q-Mail servers must reach us. No cookies are used, so a
    # foreign page cannot act as a logged-in user.
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET", "POST", "DELETE"],
                       allow_headers=["Authorization", "Content-Type"])

    @app.middleware("http")
    async def guard(request: Request, call_next):
        length = request.headers.get("content-length")
        if request.method == "POST" and (length is None or not length.isdigit() or int(length) > 450_000):
            return JSONResponse({"detail": "Request too large"}, status_code=413,
                                headers={"Access-Control-Allow-Origin": "*"})
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; "
            "connect-src 'self' https: http://localhost:* http://127.0.0.1:*; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        return response

    @app.exception_handler(RequestValidationError)
    def invalid(_: Request, exc: RequestValidationError):
        msg = "; ".join(f"{e['loc'][-1]}: {e['msg']}" for e in exc.errors())
        return JSONResponse({"detail": msg}, status_code=422)

    def throttle(request: Request, what: str, limit: int, window: int, who: str | None = None):
        who = who or (request.client.host if request.client else "unknown")
        if not limiter.allow(f"{what}:{who}", limit, window):
            raise HTTPException(429, "Too many requests - wait a few minutes")

    token_hash = lambda t: hashlib.sha256(t.encode()).digest()

    def new_session(c, name: str) -> str:
        token = secrets.token_urlsafe(32)
        c.execute("DELETE FROM sessions WHERE expires < ?", (time.time(),))
        c.execute("INSERT INTO sessions VALUES (?,?,?)",
                  (token_hash(token), name, time.time() + settings.session_ttl))
        return token

    def current(authorization: str | None = Header(None)) -> str:
        if authorization and authorization.startswith("Bearer "):
            with db.conn() as c:
                row = c.execute("SELECT name FROM sessions WHERE token_hash=? AND expires>?",
                                (token_hash(authorization[7:]), time.time())).fetchone()
            if row:
                return row["name"]
        raise HTTPException(401, "Session expired - please log in again")

    def user(c, name: str):
        return c.execute("SELECT * FROM users WHERE name=?", (name,)).fetchone()

    def public_keys(cid: str) -> ipfs.PublicKeys:
        try:
            return ipfs.fetch_keys_from_ipfs(cid)
        except IPFSError as e:
            raise HTTPException(502, f"Could not fetch keys from IPFS: {e}")

    @app.get("/api/info")
    def info():
        return {"service": "qmail", "version": 2, "domain": settings.domain}

    # ------------------------------------------------------------- accounts ---
    @app.post("/api/register")
    def register(body: RegisterIn, request: Request):
        throttle(request, "register", 20, 3600)
        salt, auth = unb64(body.salt, 16), unb64(body.auth, 32)
        vault = unb64(body.vault)
        with db.conn() as c:
            if user(c, body.name):
                raise HTTPException(409, "That name is taken on this server")
        try:
            cid = ipfs.upload_keys_to_ipfs(unb64(body.kem_pub, ipfs.KEM_PUB_LEN),
                                           unb64(body.dsa_pub, ipfs.DSA_PUB_LEN))
        except IPFSError as e:
            raise HTTPException(502, f"Could not publish keys to IPFS: {e}")
        try:
            with db.conn() as c:
                c.execute("INSERT INTO users VALUES (?,?,?,?,?,?)",
                          (body.name, salt, hashlib.sha256(auth).digest(), cid, vault, now_iso()))
                return {"token": new_session(c, body.name), "cid": cid}
        except sqlite3.IntegrityError:
            raise HTTPException(409, "That name is taken on this server")

    @app.get("/api/salt/{name}")
    def salt(name: str, request: Request):
        throttle(request, "salt", 60, 900)
        with db.conn() as c:
            u = user(c, name)
        if not u:
            raise HTTPException(404, "No such account on this server")
        return {"salt": b64(u["salt"])}

    def check_password(u, auth: str) -> bool:
        return bool(u) and hmac.compare_digest(u["auth_hash"], hashlib.sha256(unb64(auth, 32)).digest())

    @app.post("/api/login")
    def login(body: LoginIn, request: Request):
        throttle(request, "login", 30, 900)
        throttle(request, "login-name", 10, 900, f"{body.name}|{request.client.host if request.client else ''}")
        with db.conn() as c:
            u = user(c, body.name)
            if not check_password(u, body.auth):
                raise HTTPException(401, "Invalid address or password")
            token = new_session(c, body.name)
        k = public_keys(u["key_cid"])
        return {"token": token, "vault": b64(u["vault"]), "kem_pub": b64(k.kyber), "dsa_pub": b64(k.dilithium)}

    @app.post("/api/password")
    def password(body: PasswordIn, request: Request, name: str = Depends(current)):
        throttle(request, "password", 5, 900, name)
        with db.conn() as c:
            if not check_password(user(c, name), body.auth):
                raise HTTPException(400, "Current password is incorrect")
            c.execute("UPDATE users SET salt=?, auth_hash=?, vault=? WHERE name=?",
                      (unb64(body.salt, 16), hashlib.sha256(unb64(body.new_auth, 32)).digest(),
                       unb64(body.vault), name))
            c.execute("DELETE FROM sessions WHERE name=?", (name,))
            return {"token": new_session(c, name)}

    @app.post("/api/logout")
    def logout(authorization: str | None = Header(None), _: str = Depends(current)):
        with db.conn() as c:
            c.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash(authorization[7:]),))
        return {"ok": True}

    @app.get("/api/users/{name}")
    def lookup(name: str, request: Request):
        throttle(request, "lookup", 600, 900)
        with db.conn() as c:
            u = user(c, name)
        if not u:
            raise HTTPException(404, "No such account on this server")
        k = public_keys(u["key_cid"])
        return {"kem_pub": b64(k.kyber), "dsa_pub": b64(k.dilithium), "cid": u["key_cid"]}

    # ----------------------------------------------------------------- mail ---
    def store(owner: str, folder: str, env: Envelope) -> None:
        unb64(env.kem_ct, 1088), unb64(env.nonce, 12), unb64(env.body_ct)
        data = json.dumps(env.model_dump(), sort_keys=True).encode()
        if len(data) > ipfs.MAX_SINGLE_BLOCK - 1024:
            raise HTTPException(413, "Message too large")
        with db.conn() as c:
            if not user(c, owner):
                raise HTTPException(404, "No such account on this server")
            used = c.execute("SELECT COALESCE(SUM(size),0) FROM mailbox WHERE owner=? AND folder=?", (owner, folder)).fetchone()[0]
        if used + len(data) > settings.mailbox_quota:
            raise HTTPException(507, "That mailbox is full")
        try:
            cid = ipfs.upload_blob(data)
        except IPFSError as e:
            raise HTTPException(502, f"Could not publish the message to IPFS: {e}")
        with db.conn() as c:     # a re-sent identical envelope is ignored
            c.execute("INSERT OR IGNORE INTO mailbox (owner,folder,cid,size,is_read,created_at) VALUES (?,?,?,?,?,?)",
                      (owner, folder, cid, len(data), int(folder == "sent"), now_iso()))

    @app.post("/api/deliver")
    def deliver(body: DeliverIn, request: Request):
        """Open to anyone, like inbound email. Recipients verify the signature themselves."""
        throttle(request, "deliver", 60, 600)
        throttle(request, "deliver-to", 120, 600, body.to)   # one mailbox cannot be flooded from many IPs
        store(body.to, "inbox", body.envelope)
        return {"ok": True}

    @app.post("/api/sent")
    def sent(body: SentIn, name: str = Depends(current)):
        store(name, "sent", body.envelope)
        return {"ok": True}

    @app.get("/api/mail")
    def mail(name: str = Depends(current)):
        """Index of the newest 200 per folder; ciphertext is fetched per message."""
        out = []
        with db.conn() as c:
            for folder in ("inbox", "sent"):
                rows = c.execute("SELECT id,folder,cid,is_read,created_at FROM mailbox WHERE owner=? AND folder=? "
                                 "ORDER BY id DESC LIMIT 200", (name, folder)).fetchall()
                out += [dict(r) for r in rows]
        return out

    def own(c, mail_id: int, name: str):
        row = c.execute("SELECT * FROM mailbox WHERE id=? AND owner=?", (mail_id, name)).fetchone()
        if not row:
            raise HTTPException(404, "Message not found")
        return row

    @app.get("/api/mail/{mail_id}")
    def message(mail_id: int, name: str = Depends(current)):
        with db.conn() as c:
            row = own(c, mail_id, name)
        try:
            return json.loads(ipfs.fetch_blob(row["cid"]))
        except (IPFSError, ValueError) as e:
            raise HTTPException(502, f"Could not fetch the message from IPFS: {e}")

    @app.post("/api/mail/{mail_id}/read")
    def read(mail_id: int, name: str = Depends(current)):
        with db.conn() as c:
            own(c, mail_id, name)
            c.execute("UPDATE mailbox SET is_read=1 WHERE id=?", (mail_id,))
        return {"ok": True}

    @app.delete("/api/mail/{mail_id}")
    def delete(mail_id: int, name: str = Depends(current)):
        with db.conn() as c:
            own(c, mail_id, name)
            c.execute("DELETE FROM mailbox WHERE id=?", (mail_id,))
        return {"ok": True}

    if os.path.isdir(settings.web_dir):          # the built frontend, same origin
        app.mount("/", StaticFiles(directory=settings.web_dir, html=True), name="web")
    return app


app = create_app()
