"""Q-Mail server.

It never sees plaintext or private keys: browsers generate the ML-KEM /
ML-DSA keys, encrypt, sign, verify and decrypt.  The server stores public keys
and ciphertext in IPFS and metadata in PostgreSQL (SQLite in tests).
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any

from dilithium_py.ml_dsa import ML_DSA_65
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import and_, delete, func, insert, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncConnection

from . import backup, ipfs, pow, proxy, registry
from .config import Settings, load_settings
from .db import (
    Database, blobs, block_refs, blocks, contacts, mail_parts, mailbox,
    prekeys, recovery_challenges, sessions, used_pow, users,
)
from .ipfs import IPFSError
from .limits import RateLimiter

NAME = r"^[a-z0-9][a-z0-9._-]{0,31}$"
ADDRESS = r"^[a-z0-9][a-z0-9._-]{0,31}@[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::\d{1,5})?$"
B64_KEY = Field(max_length=4096)
SERVER_CTX = b"qmail-server-challenge"
RECOVERY_CTX = b"qmail-recovery"
SERVER_LIST_CTX = b"qmail-server-list"
PREKEY_CTX = b"qmail-prekey"

now_iso = lambda: datetime.now(timezone.utc).isoformat()
b64 = lambda b: base64.b64encode(b).decode()


def unb64(s: str, size: int | None = None, max_size: int | None = None) -> bytes:
    try:
        raw = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        raise HTTPException(400, "Invalid base64") from None
    if size is not None and len(raw) != size:
        raise HTTPException(400, "Unexpected field size")
    if max_size is not None and len(raw) > max_size:
        raise HTTPException(413, "Field too large")
    return raw


class Envelope(BaseModel):
    kem_ct: str = Field(max_length=1500)          # 1088 bytes
    nonce: str = Field(max_length=16)             # 12 bytes
    body_ct: str = Field(max_length=250_000)
    chunks: list[str] = Field(default_factory=list, max_length=256)
    blobs: list[str] = Field(default_factory=list, max_length=256)
    prekey: str | None = Field(default=None, max_length=64)


class PowIn(BaseModel):
    nonce: str = Field(max_length=64)
    expires: int


class RegisterIn(BaseModel):
    name: str = Field(pattern=NAME)
    salt: str = Field(max_length=24)
    auth: str = Field(max_length=44)
    kem_pub: str = B64_KEY
    dsa_pub: str = B64_KEY
    vault: str = Field(max_length=40_000)
    recovery_vault: str = Field(max_length=40_000)
    key_bundle: str | None = Field(default=None, max_length=20_000)


class LoginIn(BaseModel):
    name: str = Field(pattern=NAME)
    auth: str = Field(max_length=44)


class PasswordIn(BaseModel):
    auth: str = Field(max_length=44)
    new_auth: str = Field(max_length=44)
    salt: str = Field(max_length=24)
    vault: str = Field(max_length=40_000)


class RecoveryStartIn(BaseModel):
    name: str = Field(pattern=NAME)


class RecoveryFinishIn(BaseModel):
    name: str = Field(pattern=NAME)
    challenge_id: str = Field(max_length=128)
    signature: str = Field(max_length=6000)
    new_auth: str = Field(max_length=44)
    salt: str = Field(max_length=24)
    vault: str = Field(max_length=40_000)
    recovery_vault: str | None = Field(default=None, max_length=40_000)


class DeliverIn(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    to: str = Field(pattern=NAME)
    sender: str = Field(alias="from", pattern=ADDRESS)
    envelope: Envelope
    pow: PowIn
    signature: str | None = Field(default=None, max_length=6000)


class SentIn(BaseModel):
    envelope: Envelope
    recipients: list[str] = Field(default_factory=list, max_length=64)


class BlobIn(BaseModel):
    data: str = Field(max_length=300_000)
    pow: PowIn | None = None
    ticket: str | None = Field(default=None, max_length=4096)


class ServerListIn(BaseModel):
    raw: str = Field(max_length=100_000)


class PrekeyIn(BaseModel):
    key_id: str = Field(max_length=64)
    kem_pub: str = Field(max_length=2000)
    signature: str = Field(max_length=6000)
    expires: int


class BlockIn(BaseModel):
    sender: str = Field(pattern=ADDRESS)


class AcceptIn(BaseModel):
    sender: str | None = Field(default=None, pattern=ADDRESS)


class RegistryProofIn(BaseModel):
    owner: str = Field(max_length=64)
    key_cid: str = Field(max_length=128)
    server_list_cid: str = Field(max_length=128)


class SyncOp(BaseModel):
    cid: str = Field(max_length=128)
    folder: str | None = None
    is_read: bool | None = None
    deleted: bool | None = None
    updated_at: float


class SyncIn(BaseModel):
    ops: list[SyncOp] = Field(max_length=500)


class RearchiveIn(BaseModel):
    envelope: Envelope


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    settings.validate()
    db = Database(settings.db_path, settings.database_url, settings.auto_create_schema)
    ipfs.configure(settings)
    limiter = RateLimiter(settings.redis_url)

    async def cleanup_old_blobs(now: float | None = None) -> int:
        """Unpin and forget old unreferenced uploads (periodic GC)."""
        now = time.time() if now is None else now
        cutoff = datetime.fromtimestamp(now - settings.blob_ttl, tz=timezone.utc).isoformat()
        async with db.connect() as c:
            rows = (await c.execute(select(blobs.c.cid).where(
                blobs.c.created_at < cutoff))).all()
        candidates = [r[0] for r in rows]
        removed: list[str] = []
        for cid in candidates:
            async with db.begin() as c:
                ref = (await c.execute(select(block_refs.c.refs).where(
                    block_refs.c.cid == cid))).first()
                if ref and int(ref[0]) > 0:
                    continue
                res = await c.execute(delete(blobs).where(blobs.c.cid == cid))
                if res.rowcount:
                    removed.append(cid)
            if cid in removed:
                try:
                    await asyncio.to_thread(ipfs.unpin_blob, cid)
                except IPFSError:
                    pass
        return len(removed)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await db.ensure_ready()
        stop = asyncio.Event()

        async def gc_loop():
            while not stop.is_set():
                try:
                    await cleanup_old_blobs()
                except asyncio.CancelledError:
                    raise
                except Exception:
                    pass
                try:
                    await asyncio.wait_for(stop.wait(), timeout=max(0.05, settings.blob_gc_interval))
                except asyncio.TimeoutError:
                    pass

        task = asyncio.create_task(gc_loop()) if settings.blob_gc_interval > 0 else None
        try:
            yield
        finally:
            stop.set()
            if task is not None:
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):
                    pass
            await db.dispose()

    app = FastAPI(title="Q-Mail server", docs_url=None, redoc_url=None, openapi_url=None,
                  lifespan=lifespan)
    app.state.cleanup_blobs = cleanup_old_blobs

    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET", "POST", "DELETE"],
                       allow_headers=["Authorization", "Content-Type"])

    @app.middleware("http")
    async def guard(request: Request, call_next):
        await db.ensure_ready()
        length = request.headers.get("content-length")
        if request.method == "POST" and (length is None or not length.isdigit() or int(length) > 500_000):
            return JSONResponse({"detail": "Request too large"}, status_code=413,
                                headers={"Access-Control-Allow-Origin": "*"})
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; img-src 'self' data: blob:; "
            "connect-src 'self' https: http://localhost:* http://127.0.0.1:*; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        return response

    @app.exception_handler(RequestValidationError)
    def invalid(_: Request, exc: RequestValidationError):
        msg = "; ".join(f"{e['loc'][-1]}: {e['msg']}" for e in exc.errors())
        return JSONResponse({"detail": msg}, status_code=422)

    async def throttle(request: Request, what: str, limit: int, window: int, who: str | None = None):
        who = who or (request.client.host if request.client else "unknown")
        if not await limiter.allow(f"{what}:{who}", limit, window):
            raise HTTPException(429, "Too many requests - wait a few minutes")

    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def uploader_key(ip: str) -> str:
        return hmac.new(settings.server_secret.encode(), f"upload-ip:{ip}".encode(),
                        hashlib.sha256).hexdigest()[:32]

    def issue_upload_ticket(name: str, ip: str) -> str:
        exp = int(time.time()) + settings.upload_ticket_ttl
        payload = json.dumps({"sub": name, "ip": ip, "exp": exp},
                             sort_keys=True, separators=(",", ":")).encode()
        body = base64.urlsafe_b64encode(payload).decode().rstrip("=")
        sig = hmac.new(settings.server_secret.encode(),
                       b"qmail-upload-ticket\n" + body.encode(), hashlib.sha256).digest()
        return body + "." + base64.urlsafe_b64encode(sig).decode().rstrip("=")

    def verify_upload_ticket(ticket: str, ip: str) -> str | None:
        try:
            body, sig_part = ticket.split(".", 1)
            payload = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
            sig = base64.urlsafe_b64decode(sig_part + "=" * (-len(sig_part) % 4))
            want = hmac.new(settings.server_secret.encode(),
                            b"qmail-upload-ticket\n" + body.encode(), hashlib.sha256).digest()
            if not hmac.compare_digest(sig, want):
                return None
            data = json.loads(payload)
            if int(data["exp"]) <= time.time() or data.get("ip") != ip:
                return None
            return str(data["sub"])
        except Exception:
            return None

    sender_key_cache: dict[str, tuple[float, bytes]] = {}

    async def sender_dsa_key(sender: str, c: AsyncConnection) -> bytes | None:
        user_part, host = sender.split("@", 1)
        if host == settings.domain.lower():
            u = await get_user(c, user_part)
            return bytes(u["dsa_pub"]) if (u and u["dsa_pub"]) else None
        now = time.time()
        cached = sender_key_cache.get(sender)
        if cached and cached[0] > now:
            return cached[1]
        host_name = host.split(":")[0]
        scheme = "http" if (settings.proxy_allow_private and
                            host_name in ("localhost", "127.0.0.1", "::1")) else "https"
        try:
            raw_resp = await proxy.safe_get(
                f"{scheme}://{host}/api/users/{user_part}", settings.proxy_max_bytes,
                timeout=5.0, allow_private=settings.proxy_allow_private)
            data = json.loads(raw_resp)
            raw = base64.b64decode(data["raw"], validate=True)
            cid = str(data["cid"])
            if not ipfs.verify_cid(cid, raw):
                return None
            keys = ipfs.parse_key_bundle(raw)
            if base64.b64encode(keys.dilithium).decode() != data.get("dsa_pub"):
                return None
        except Exception:
            return None
        if len(sender_key_cache) > 1024:
            sender_key_cache.clear()
        sender_key_cache[sender] = (now + 300, keys.dilithium)
        return keys.dilithium

    async def verify_sender_proof(sender: str, to: str, env_dict: dict, expires: int,
                                  signature: str | None, c: AsyncConnection) -> bool:
        if not signature:
            return False
        try:
            sig = base64.b64decode(signature, validate=True)
            if len(sig) != 3309:
                return False
            dsa = await sender_dsa_key(sender, c)
            if not dsa:
                return False
            msg = pow.delivery_message(to, sender, env_dict, expires)
            return bool(ML_DSA_65.verify(dsa, msg, sig, ctx=pow.DELIVERY_CTX))
        except Exception:
            return False

    token_hash = lambda t: hashlib.sha256(t.encode()).digest()

    async def new_session(c: AsyncConnection, name: str) -> str:
        token = secrets.token_urlsafe(32)
        await c.execute(delete(sessions).where(sessions.c.expires < time.time()))
        await c.execute(insert(sessions).values(token_hash=token_hash(token), name=name,
                                                expires=time.time() + settings.session_ttl))
        return token

    async def current(authorization: str | None = Header(None)) -> str:
        if authorization and authorization.startswith("Bearer "):
            async with db.connect() as c:
                r = await c.execute(select(sessions.c.name).where(
                    and_(sessions.c.token_hash == token_hash(authorization[7:]),
                         sessions.c.expires > time.time())))
                row = r.first()
            if row:
                return row[0]
        raise HTTPException(401, "Session expired - please log in again")

    async def optional_current(authorization: str | None = Header(None)) -> str | None:
        try:
            return await current(authorization)
        except HTTPException:
            return None

    async def get_user(c: AsyncConnection, name: str):
        r = await c.execute(select(users).where(users.c.name == name))
        return r.mappings().first()

    def fake_salt(name: str) -> bytes:
        return hmac.new(settings.server_secret.encode(), name.encode(), hashlib.sha256).digest()[:16]

    async def server_dsa_keys(c: AsyncConnection) -> tuple[bytes, bytes]:
        pub = await db.get_meta(c, "server_dsa_pub")
        priv = await db.get_meta(c, "server_dsa_priv")
        if pub and priv:
            return base64.b64decode(pub), base64.b64decode(priv)
        kp = ML_DSA_65.keygen()
        await db.set_meta(c, "server_dsa_pub", base64.b64encode(kp[0]).decode())
        await db.set_meta(c, "server_dsa_priv", base64.b64encode(kp[1]).decode())
        return kp[0], kp[1]

    async def fetch_raw_cid(cid: str) -> bytes:
        try:
            return await asyncio.to_thread(ipfs.fetch_blob_verified, cid)
        except IPFSError as e:
            raise HTTPException(502, f"Could not fetch content from IPFS: {e}")

    async def drop_unpinned(cids: list[str]) -> None:
        for cid in set(cids):
            async with db.begin() as c:
                r = await c.execute(select(block_refs.c.refs).where(block_refs.c.cid == cid))
                row = r.first()
                if row and int(row[0]) > 0:
                    continue
            try:
                await asyncio.to_thread(ipfs.unpin_blob, cid)
            except IPFSError:
                pass

    async def dec_refs_and_collect(c: AsyncConnection, cids: list[str]) -> list[str]:
        to_unpin = []
        for cid in cids:
            refs = await db.dec_ref(c, cid, 1)
            if refs == 0:
                to_unpin.append(cid)
        return to_unpin

    async def delete_mailbox_row(c: AsyncConnection, row) -> list[str]:
        r = await c.execute(select(mail_parts.c.cid).where(mail_parts.c.mailbox_id == row["id"]))
        parts = [x[0] for x in r.all()]
        await c.execute(delete(mail_parts).where(mail_parts.c.mailbox_id == row["id"]))
        await c.execute(update(mailbox).where(mailbox.c.id == row["id"]).values(
            deleted=1, updated_at=time.time()))
        return await dec_refs_and_collect(c, [row["cid"], *parts])

    # ------------------------------------------------------------- info ------
    @app.get("/api/info")
    def info():
        return {
            "service": "qmail", "version": 3, "domain": settings.domain,
            "pow_difficulty": settings.pow_difficulty,
            "max_message_bytes": settings.max_message_bytes,
            "max_attachment_bytes": settings.max_attachment_bytes,
            "max_envelope_bytes": settings.max_envelope_bytes,
            "max_chunks": settings.max_chunks,
            "external_email": False,
        }

    # ---------------------------------------------------------- accounts -----
    @app.post("/api/register")
    async def register(body: RegisterIn, request: Request):
        # Generic, strictly rate-limited flow.  A taken name still returns 409:
        # registration inherently reveals whether a name is free.
        await throttle(request, "register", 10, 3600)
        salt, auth = unb64(body.salt, 16), unb64(body.auth, 32)
        vault = unb64(body.vault, max_size=30_000)
        recovery_vault = unb64(body.recovery_vault, max_size=30_000)
        if len(vault) < 28 or len(recovery_vault) < 28:
            raise HTTPException(400, "Invalid vault")
        kem = unb64(body.kem_pub, ipfs.KEM_PUB_LEN)
        dsa = unb64(body.dsa_pub, ipfs.DSA_PUB_LEN)
        async with db.connect() as c:
            if await get_user(c, body.name):
                raise HTTPException(409, "That name is taken on this server")
        if body.key_bundle:
            raw = unb64(body.key_bundle, max_size=ipfs.MAX_SINGLE_BLOCK)
            try:
                parsed = ipfs.parse_key_bundle(raw)
            except IPFSError as e:
                raise HTTPException(400, str(e))
            if parsed.kyber != kem or parsed.dilithium != dsa:
                raise HTTPException(400, "Key bundle does not match public keys")
            try:
                cid = await asyncio.to_thread(ipfs.upload_key_bundle, raw)
            except IPFSError as e:
                raise HTTPException(502, f"Could not publish keys to IPFS: {e}")
        else:
            try:
                cid = await asyncio.to_thread(ipfs.upload_keys_to_ipfs, kem, dsa)
            except IPFSError as e:
                raise HTTPException(502, f"Could not publish keys to IPFS: {e}")
        try:
            async with db.begin() as c:
                if await get_user(c, body.name):
                    raise HTTPException(409, "That name is taken on this server")
                await c.execute(insert(users).values(
                    name=body.name, salt=salt, auth_hash=hashlib.sha256(auth).digest(),
                    key_cid=cid, vault=vault, recovery_vault=recovery_vault,
                    dsa_pub=dsa, kem_pub=kem, created_at=now_iso(),
                    server_list_version=0))
                await db.inc_ref(c, cid, 1)
                token = await new_session(c, body.name)
            return {"token": token, "cid": cid}
        except HTTPException:
            # Only discard a newly published bundle; never unpin a CID that an
            # existing account might still reference (identical keys => same CID).
            async with db.connect() as c:
                ref = (await c.execute(select(block_refs.c.refs).where(
                    block_refs.c.cid == cid))).first()
            if not ref:
                try:
                    await asyncio.to_thread(ipfs.unpin_blob, cid)
                except Exception:
                    pass
            raise
        except IntegrityError:
            raise HTTPException(409, "That name is taken on this server")

    @app.get("/api/salt/{name}")
    async def salt(name: str, request: Request):
        await throttle(request, "salt", 60, 900)
        # Stable fake salt for unknown names: equal response and timing classes,
        # so /api/salt no longer reveals which accounts exist.
        async with db.connect() as c:
            u = await get_user(c, name)
        return {"salt": b64(u["salt"] if u else fake_salt(name))}

    def check_password(u, auth: str) -> bool:
        try:
            raw = unb64(auth, 32)
        except HTTPException:
            return False
        return bool(u) and hmac.compare_digest(u["auth_hash"], hashlib.sha256(raw).digest())

    @app.post("/api/login")
    async def login(body: LoginIn, request: Request):
        await throttle(request, "login", 30, 900)
        await throttle(request, "login-name", 10, 900,
                       f"{body.name}|{request.client.host if request.client else ''}")
        async with db.begin() as c:
            u = await get_user(c, body.name)
            if not check_password(u, body.auth):
                raise HTTPException(401, "Invalid address or password")
            token = await new_session(c, body.name)
        raw = await fetch_raw_cid(u["key_cid"])
        return {
            "token": token, "vault": b64(u["vault"]), "key_cid": u["key_cid"],
            "key_bundle": b64(raw),
            "recovery_vault": b64(u["recovery_vault"]) if u["recovery_vault"] else None,
            "kem_pub": b64(u["kem_pub"]), "dsa_pub": b64(u["dsa_pub"]),
            "server_list_cid": u["server_list_cid"],
        }

    @app.post("/api/password")
    async def password(body: PasswordIn, request: Request, name: str = Depends(current)):
        await throttle(request, "password", 5, 900, name)
        salt = unb64(body.salt, 16)
        new_auth = unb64(body.new_auth, 32)
        vault = unb64(body.vault, max_size=30_000)
        async with db.begin() as c:
            u = await get_user(c, name)
            if not check_password(u, body.auth):
                raise HTTPException(400, "Current password is incorrect")
            await c.execute(update(users).where(users.c.name == name).values(
                salt=salt, auth_hash=hashlib.sha256(new_auth).digest(), vault=vault))
            await c.execute(delete(sessions).where(sessions.c.name == name))
            token = await new_session(c, name)
        return {"token": token}

    @app.post("/api/logout")
    async def logout(authorization: str | None = Header(None), _: str = Depends(current)):
        async with db.begin() as c:
            await c.execute(delete(sessions).where(
                sessions.c.token_hash == token_hash(authorization[7:])))
        return {"ok": True}

    # ---------------------------------------------------------- recovery -----
    @app.post("/api/recovery/start")
    async def recovery_start(body: RecoveryStartIn, request: Request):
        await throttle(request, "recovery-start", 10, 900)
        async with db.begin() as c:
            pub, priv = await server_dsa_keys(c)
            challenge = secrets.token_bytes(32)
            sig = ML_DSA_65.sign(priv, challenge, ctx=SERVER_CTX)
            cid = secrets.token_urlsafe(24)
            expires = time.time() + 300
            u = await get_user(c, body.name)
            recovery_vault = b64(u["recovery_vault"]) if (u and u["recovery_vault"]) else b64(os.urandom(256))
            if u:
                await c.execute(delete(recovery_challenges).where(
                    or_(recovery_challenges.c.expires < time.time(),
                        recovery_challenges.c.name == body.name)))
                await c.execute(insert(recovery_challenges).values(
                    id=cid, name=body.name, challenge=challenge, server_sig=sig,
                    expires=expires, used=0))
        return {
            "challenge_id": cid, "challenge": b64(challenge), "expires": expires,
            "server_sig": b64(sig), "server_pub": b64(pub),
            "recovery_vault": recovery_vault,
            "kem_pub": b64(u["kem_pub"]) if (u and u["kem_pub"]) else None,
            "dsa_pub": b64(u["dsa_pub"]) if (u and u["dsa_pub"]) else None,
        }

    @app.post("/api/recovery/finish")
    async def recovery_finish(body: RecoveryFinishIn, request: Request):
        await throttle(request, "recovery-finish", 10, 900)
        sig = unb64(body.signature, 3309)
        new_auth = unb64(body.new_auth, 32)
        salt = unb64(body.salt, 16)
        vault = unb64(body.vault, max_size=30_000)
        async with db.begin() as c:
            r = await c.execute(select(recovery_challenges).where(
                recovery_challenges.c.id == body.challenge_id))
            ch = r.mappings().first()
            u = await get_user(c, body.name)
            if not ch or not u or ch["name"] != body.name or ch["used"] or ch["expires"] < time.time():
                raise HTTPException(400, "Recovery challenge invalid or expired")
            if not u["dsa_pub"] or not ML_DSA_65.verify(u["dsa_pub"], ch["challenge"], sig, ctx=RECOVERY_CTX):
                raise HTTPException(400, "Recovery signature is invalid")
            await c.execute(update(recovery_challenges).where(
                recovery_challenges.c.id == body.challenge_id).values(used=1))
            vals: dict[str, Any] = {
                "salt": salt, "auth_hash": hashlib.sha256(new_auth).digest(), "vault": vault}
            if body.recovery_vault:
                rv = unb64(body.recovery_vault, max_size=30_000)
                if len(rv) >= 28:
                    vals["recovery_vault"] = rv
            await c.execute(update(users).where(users.c.name == body.name).values(**vals))
            await c.execute(delete(sessions).where(sessions.c.name == body.name))
            token = await new_session(c, body.name)
        return {"token": token}

    # ------------------------------------------------------------- lookup ----
    @app.get("/api/users/{name}")
    async def lookup(name: str, request: Request):
        # Account names are enumerable because senders need real public keys;
        # strict per-IP limits make bulk discovery impractical.
        await throttle(request, "lookup", settings.lookup_limit, settings.lookup_window)
        async with db.connect() as c:
            u = await get_user(c, name)
        if not u:
            raise HTTPException(404, "No such account on this server")
        raw = await fetch_raw_cid(u["key_cid"])
        return {
            "kem_pub": b64(u["kem_pub"]), "dsa_pub": b64(u["dsa_pub"]),
            "cid": u["key_cid"], "raw": b64(raw),
            "server_list_cid": u["server_list_cid"],
        }

    @app.post("/api/proxy/keys")
    async def proxy_keys(body: dict, request: Request, name: str = Depends(current)):
        await throttle(request, "proxy", 300, 900, name)
        address = str(body.get("address", "")).strip().lower()
        import re
        if not re.fullmatch(ADDRESS, address):
            raise HTTPException(400, "Invalid address")
        user_part, host = address.split("@", 1)
        host_name = host.split(":")[0]
        scheme = "http" if (settings.proxy_allow_private and host_name in ("localhost", "127.0.0.1", "::1")) else "https"
        url = f"{scheme}://{host}/api/users/{user_part}"
        try:
            raw_resp = await proxy.safe_get(url, settings.proxy_max_bytes, timeout=8.0,
                                            allow_private=settings.proxy_allow_private)
        except proxy.FetchError as e:
            raise HTTPException(502, f"Could not fetch remote keys: {e}")
        try:
            data = json.loads(raw_resp)
            if not isinstance(data, dict) or not {"kem_pub", "dsa_pub", "cid"}.issubset(data):
                raise ValueError
        except Exception:
            raise HTTPException(502, "Remote server returned invalid key data")
        return data

    def _proxy_target(body: dict) -> tuple[str, str, str]:
        import re
        address = str(body.get("address", "")).strip().lower()
        if not re.fullmatch(ADDRESS, address):
            raise HTTPException(400, "Invalid address")
        user_part, host = address.split("@", 1)
        host_name = host.split(":")[0]
        scheme = "http" if (settings.proxy_allow_private and host_name in ("localhost", "127.0.0.1", "::1")) else "https"
        return user_part, host, scheme

    async def _proxy_fetch(url: str, max_bytes: int, label: str) -> dict:
        try:
            raw_resp = await proxy.safe_get(url, max_bytes, timeout=8.0,
                                            allow_private=settings.proxy_allow_private)
        except proxy.FetchError as e:
            raise HTTPException(502, f"Could not fetch remote {label}: {e}")
        try:
            data = json.loads(raw_resp)
            if not isinstance(data, dict):
                raise ValueError
        except Exception:
            raise HTTPException(502, f"Remote server returned invalid {label} data")
        return data

    @app.post("/api/proxy/prekeys")
    async def proxy_prekeys(body: dict, request: Request, name: str = Depends(current)):
        await throttle(request, "proxy", 300, 900, name)
        user_part, host, scheme = _proxy_target(body)
        data = await _proxy_fetch(f"{scheme}://{host}/api/prekeys/{user_part}",
                                  max(settings.proxy_max_bytes, 262_144), "prekeys")
        if not isinstance(data.get("items"), list):
            raise HTTPException(502, "Remote server returned invalid prekey data")
        return data

    @app.post("/api/proxy/server-list")
    async def proxy_server_list(body: dict, request: Request, name: str = Depends(current)):
        await throttle(request, "proxy", 300, 900, name)
        user_part, host, scheme = _proxy_target(body)
        data = await _proxy_fetch(f"{scheme}://{host}/api/server-list/{user_part}",
                                  settings.proxy_max_bytes, "server list")
        if not {"cid", "raw"}.issubset(data):
            raise HTTPException(502, "Remote server returned invalid server list data")
        return data

    # --------------------------------------------------------------- mail ----
    def validate_envelope(env: Envelope) -> dict:
        unb64(env.kem_ct, 1088)
        unb64(env.nonce, 12)
        body = unb64(env.body_ct)
        if not body:
            raise HTTPException(400, "Empty message")
        if len(env.chunks) + len(env.blobs) > settings.max_chunks:
            raise HTTPException(413, f"Too many chunks (max {settings.max_chunks})")
        for cid in [*env.chunks, *env.blobs]:
            if not ipfs.is_valid_cid(cid):
                raise HTTPException(400, "Invalid chunk CID")
        d = env.model_dump()
        if not d.get("chunks"):
            d.pop("chunks", None)
        if not d.get("blobs"):
            d.pop("blobs", None)
        if not d.get("prekey"):
            d.pop("prekey", None)
        raw = pow.canonical_envelope(d)
        if len(raw) > settings.max_envelope_bytes:
            raise HTTPException(413, f"Envelope too large (max {settings.max_envelope_bytes} bytes); use chunking")
        return d

    async def store(owner: str, folder: str, env: Envelope, cleanup_on_dup: bool = True) -> int:
        d = validate_envelope(env)
        data = pow.canonical_envelope(d)
        chunks = list(dict.fromkeys([*(d.get("chunks") or []), *(d.get("blobs") or [])]))
        quota = {"inbox": settings.mailbox_quota, "requests": settings.requests_quota,
                 "sent": settings.sent_quota}[folder]
        async with db.connect() as c:
            if not await get_user(c, owner):
                raise HTTPException(404, "No such account on this server")
            existing = (await c.execute(select(mailbox.c.id).where(
                and_(mailbox.c.owner == owner, mailbox.c.cid == ipfs.compute_cid_v0(data))))).first()
            if existing:
                return existing[0]
            used = (await c.execute(select(func.coalesce(func.sum(mailbox.c.size), 0)).where(
                and_(mailbox.c.owner == owner, mailbox.c.folder == folder,
                     mailbox.c.deleted == 0)))).scalar_one()
            if int(used) + len(data) > quota:
                label = "Sent storage limit" if folder == "sent" else "That mailbox is full"
                raise HTTPException(507, f"{label} ({quota} bytes)")
            for cid in chunks:
                br = (await c.execute(select(blobs.c.cid).where(blobs.c.cid == cid))).first()
                if not br:
                    raise HTTPException(400, "Unknown chunk CID - upload chunks first")
        try:
            cid = await asyncio.to_thread(ipfs.upload_blob, data)
        except IPFSError as e:
            raise HTTPException(502, f"Could not publish the message to IPFS: {e}")
        ts = time.time()
        try:
            async with db.begin() as c:
                res = await c.execute(insert(mailbox).values(
                    owner=owner, folder=folder, cid=cid, size=len(data),
                    is_read=int(folder == "sent"), deleted=0,
                    created_at=now_iso(), updated_at=ts))
                mid = int(res.inserted_primary_key[0]) if res.inserted_primary_key else 0
                await db.inc_ref(c, cid, 1)
                for part in chunks:
                    await c.execute(insert(mail_parts).values(mailbox_id=mid, cid=part))
                    await db.inc_ref(c, part, 1)
                return mid
        except IntegrityError:
            # concurrent identical delivery
            await drop_unpinned([cid])
            raise HTTPException(409, "Duplicate message")

    @app.post("/api/blobs/ticket")
    async def blob_ticket(request: Request, name: str = Depends(current)):
        await throttle(request, "blob-ticket", 60, 3600, name)
        return {
            "ticket": issue_upload_ticket(name, client_ip(request)),
            "expires": int(time.time()) + settings.upload_ticket_ttl,
        }

    @app.post("/api/blobs")
    async def upload_blob(body: BlobIn, request: Request, owner: str | None = Depends(optional_current)):
        ip = client_ip(request)
        await throttle(request, "blobs", 300, 3600)
        data = unb64(body.data, max_size=settings.max_blob_bytes)
        if len(data) > ipfs.MAX_SINGLE_BLOCK - 1024:
            raise HTTPException(413, "Chunk too large")
        if not data:
            raise HTTPException(400, "Empty chunk")

        use_pow = False
        pow_digest: str | None = None
        if body.ticket:
            ticket_owner = verify_upload_ticket(body.ticket, ip)
            if ticket_owner is None:
                raise HTTPException(401, "Invalid or expired upload ticket")
            if owner and owner != ticket_owner:
                raise HTTPException(403, "Upload ticket belongs to another account")
            owner = owner or ticket_owner
        elif body.pow:
            if not pow.check_expiry(body.pow.expires, settings.pow_ttl):
                raise HTTPException(400, "Proof-of-work expired")
            if not pow.valid_upload_solution(data, body.pow.expires, body.pow.nonce,
                                             settings.pow_difficulty):
                raise HTTPException(400, "Invalid proof-of-work")
            pow_digest = pow.upload_solution_digest(data, body.pow.expires, body.pow.nonce)
            use_pow = True
        else:
            raise HTTPException(401, "Proof-of-work or upload ticket required")

        cid = ipfs.compute_cid_v0(data)
        now = time.time()
        cutoff = datetime.fromtimestamp(now - settings.upload_ip_window,
                                        tz=timezone.utc).isoformat()
        uk = uploader_key(ip)
        existing = False
        async with db.begin() as c:
            await c.execute(delete(used_pow).where(used_pow.c.expires < now))
            if use_pow:
                try:
                    await c.execute(insert(used_pow).values(
                        digest=pow_digest, expires=body.pow.expires))
                except IntegrityError:
                    raise HTTPException(400, "Proof-of-work already used")
            row = (await c.execute(select(blobs.c.cid).where(blobs.c.cid == cid))).first()
            if row:
                existing = True
            else:
                total = (await c.execute(select(
                    func.coalesce(func.sum(blobs.c.size), 0)))).scalar_one()
                if int(total) + len(data) > settings.max_total_blob_bytes:
                    raise HTTPException(507, "Total blob storage limit reached")
                ip_used = (await c.execute(select(func.coalesce(func.sum(blobs.c.size), 0)).where(
                    and_(blobs.c.uploader_key == uk, blobs.c.created_at >= cutoff)))).scalar_one()
                if int(ip_used) + len(data) > settings.max_upload_bytes_per_ip:
                    raise HTTPException(413, "Upload byte limit exceeded for this IP")
        if existing:
            return {"cid": cid}
        try:
            await asyncio.to_thread(ipfs.upload_blob, data)
        except IPFSError as e:
            raise HTTPException(502, f"Could not publish chunk: {e}")
        async with db.begin() as c:
            existing_row = (await c.execute(select(blobs.c.cid).where(blobs.c.cid == cid))).first()
            if not existing_row:
                await c.execute(insert(blobs).values(
                    cid=cid, size=len(data), owner=owner, uploader_key=uk,
                    created_at=now_iso()))
        return {"cid": cid}

    @app.get("/api/ipfs/{cid}")
    async def get_ipfs(cid: str, request: Request, name: str = Depends(current)):
        await throttle(request, "ipfs-get", 600, 900, name)
        raw = await fetch_raw_cid(cid)
        return {"cid": cid, "raw": b64(raw)}

    @app.get("/api/blobs/{cid}")
    async def get_blob(cid: str, request: Request, name: str = Depends(current)):
        await throttle(request, "blob-get", 600, 900, name)
        raw = await fetch_raw_cid(cid)
        return {"cid": cid, "raw": b64(raw)}

    @app.delete("/api/blobs/{cid}")
    async def delete_blob(cid: str, name: str = Depends(current)):
        async with db.begin() as c:
            row = (await c.execute(select(blobs).where(blobs.c.cid == cid))).mappings().first()
            if not row:
                raise HTTPException(404, "Blob not found")
            if row["owner"] and row["owner"] != name:
                raise HTTPException(404, "Blob not found")
            ref = (await c.execute(select(block_refs.c.refs).where(block_refs.c.cid == cid))).first()
            if ref and int(ref[0]) > 0:
                raise HTTPException(409, "Blob is still referenced")
            await c.execute(delete(blobs).where(blobs.c.cid == cid))
        try:
            await asyncio.to_thread(ipfs.unpin_blob, cid)
        except IPFSError:
            pass
        return {"ok": True}

    @app.post("/api/deliver")
    async def deliver(body: DeliverIn, request: Request):
        """Open to anyone, like inbound email.

        Proof-of-work is checked before any per-sender accounting so forged
        `from` values cannot rate-limit a real sender.  Only a sender whose
        ML-DSA signature verifies against their published key is "proven" and
        subject to per-sender limits, block lists and the known-contact Inbox
        rule.  Unproven senders always land in Requests and are limited by IP.
        """
        env_dict = body.envelope.model_dump()
        if not env_dict.get("chunks"):
            env_dict.pop("chunks", None)
        if not env_dict.get("blobs"):
            env_dict.pop("blobs", None)
        if not env_dict.get("prekey"):
            env_dict.pop("prekey", None)
        validate_envelope(body.envelope)
        if not pow.check_expiry(body.pow.expires, settings.pow_ttl):
            raise HTTPException(400, "Proof-of-work expired")
        if not pow.valid_solution(body.to, env_dict, body.pow.expires, body.pow.nonce,
                                  settings.pow_difficulty):
            raise HTTPException(400, "Invalid proof-of-work")
        digest = pow.solution_digest(body.to, env_dict, body.pow.expires, body.pow.nonce)

        await throttle(request, "deliver-ip", settings.deliver_ip_limit,
                       settings.deliver_ip_window)
        sender = body.sender.strip().lower()
        async with db.connect() as c:
            u = await get_user(c, body.to)
            if not u:
                await throttle(request, "deliver-lookup", settings.lookup_limit,
                               settings.lookup_window)
                raise HTTPException(404, "No such account on this server")
            proven = await verify_sender_proof(sender, body.to, env_dict,
                                               body.pow.expires, body.signature, c)
        if proven:
            await throttle(request, "deliver-sender", settings.deliver_sender_limit,
                           settings.deliver_sender_window, sender)
        await throttle(request, "deliver-to", settings.deliver_to_limit,
                       settings.deliver_to_window, body.to)
        async with db.begin() as c:
            u = await get_user(c, body.to)
            if not u:
                raise HTTPException(404, "No such account on this server")
            await c.execute(delete(used_pow).where(used_pow.c.expires < time.time()))
            try:
                await c.execute(insert(used_pow).values(digest=digest,
                                                        expires=body.pow.expires))
            except IntegrityError:
                raise HTTPException(400, "Proof-of-work already used")
            known = False
            if proven:
                blocked = (await c.execute(select(blocks.c.sender).where(
                    and_(blocks.c.owner == body.to, blocks.c.sender == sender)))).first()
                if blocked:
                    raise HTTPException(403, "Sender is blocked")
                known = bool((await c.execute(select(contacts.c.address).where(
                    and_(contacts.c.owner == body.to, contacts.c.address == sender)))).first())
        folder = "inbox" if (proven and known) else "requests"
        await store(body.to, folder, body.envelope)
        return {"ok": True, "folder": folder}

    @app.post("/api/sent")
    async def sent(body: SentIn, request: Request, name: str = Depends(current)):
        await throttle(request, "sent", 120, 3600, name)
        await throttle(request, "sent-burst", 15, 60, name)
        recipients = []
        import re
        for addr in body.recipients:
            a = addr.strip().lower()
            if not re.fullmatch(ADDRESS, a):
                raise HTTPException(400, "Invalid recipient address")
            recipients.append(a)
        await store(name, "sent", body.envelope)
        if recipients:
            async with db.begin() as c:
                for a in recipients:
                    exists = (await c.execute(select(contacts.c.address).where(
                        and_(contacts.c.owner == name, contacts.c.address == a)))).first()
                    if not exists:
                        await c.execute(insert(contacts).values(
                            owner=name, address=a, created_at=now_iso()))
        return {"ok": True}

    @app.get("/api/mail")
    async def mail(name: str = Depends(current),
                   folder: str | None = Query(default=None),
                   limit: int = Query(default=50, ge=1, le=100),
                   before: int | None = Query(default=None)):
        conds = [mailbox.c.owner == name, mailbox.c.deleted == 0]
        if folder:
            if folder not in ("inbox", "requests", "sent"):
                raise HTTPException(400, "Unknown folder")
            conds.append(mailbox.c.folder == folder)
        if before is not None:
            conds.append(mailbox.c.id < before)
        async with db.connect() as c:
            rows = (await c.execute(select(
                mailbox.c.id, mailbox.c.folder, mailbox.c.cid, mailbox.c.is_read,
                mailbox.c.created_at, mailbox.c.updated_at
            ).where(and_(*conds)).order_by(mailbox.c.id.desc()).limit(limit + 1))).mappings().all()
        items = [dict(r) for r in rows[:limit]]
        next_cursor = str(items[-1]["id"]) if len(rows) > limit else None
        return {"items": items, "nextCursor": next_cursor}

    async def own(c: AsyncConnection, mail_id: int, name: str, include_deleted: bool = False):
        conds = [mailbox.c.id == mail_id, mailbox.c.owner == name]
        if not include_deleted:
            conds.append(mailbox.c.deleted == 0)
        row = (await c.execute(select(mailbox).where(and_(*conds)))).mappings().first()
        if not row:
            raise HTTPException(404, "Message not found")
        return row

    @app.get("/api/mail/{mail_id}")
    async def message(mail_id: int, name: str = Depends(current)):
        async with db.connect() as c:
            row = await own(c, mail_id, name)
        raw = await fetch_raw_cid(row["cid"])
        return {"cid": row["cid"], "raw": b64(raw),
                "envelope": json.loads(raw)}

    @app.post("/api/mail/{mail_id}/read")
    async def read(mail_id: int, name: str = Depends(current)):
        async with db.begin() as c:
            await own(c, mail_id, name)
            await c.execute(update(mailbox).where(mailbox.c.id == mail_id).values(
                is_read=1, updated_at=time.time()))
        return {"ok": True}

    @app.post("/api/mail/{mail_id}/accept")
    async def accept(mail_id: int, body: AcceptIn | None = None, name: str = Depends(current)):
        async with db.begin() as c:
            row = await own(c, mail_id, name)
            if row["folder"] == "requests":
                await c.execute(update(mailbox).where(mailbox.c.id == mail_id).values(
                    folder="inbox", updated_at=time.time()))
            if body and body.sender:
                sender = body.sender.strip().lower()
                exists = (await c.execute(select(contacts.c.address).where(
                    and_(contacts.c.owner == name, contacts.c.address == sender)))).first()
                if not exists:
                    await c.execute(insert(contacts).values(
                        owner=name, address=sender, created_at=now_iso()))
        return {"ok": True}

    @app.delete("/api/mail/{mail_id}")
    async def delete_mail(mail_id: int, name: str = Depends(current)):
        async with db.begin() as c:
            row = await own(c, mail_id, name)
            to_unpin = await delete_mailbox_row(c, row)
        await drop_unpinned(to_unpin)
        return {"ok": True}

    @app.post("/api/mail/{mail_id}/rearchive")
    async def rearchive(mail_id: int, body: RearchiveIn, name: str = Depends(current)):
        """Replace a stored envelope with one re-encrypted to the archive key."""
        d = validate_envelope(body.envelope)
        data = pow.canonical_envelope(d)
        new_chunks = list(dict.fromkeys([*(d.get("chunks") or []), *(d.get("blobs") or [])]))
        async with db.connect() as c:
            row = await own(c, mail_id, name)
            old_parts = [x[0] for x in (await c.execute(
                select(mail_parts.c.cid).where(mail_parts.c.mailbox_id == mail_id))).all()]
        try:
            new_cid = await asyncio.to_thread(ipfs.upload_blob, data)
        except IPFSError as e:
            raise HTTPException(502, f"Could not publish archive copy: {e}")
        to_unpin: list[str] = []
        async with db.begin() as c:
            row = await own(c, mail_id, name)
            old_cid = row["cid"]
            await c.execute(update(mailbox).where(mailbox.c.id == mail_id).values(
                cid=new_cid, size=len(data), updated_at=time.time()))
            await c.execute(delete(mail_parts).where(mail_parts.c.mailbox_id == mail_id))
            await db.inc_ref(c, new_cid, 1)
            for part in new_chunks:
                await c.execute(insert(mail_parts).values(mailbox_id=mail_id, cid=part))
                await db.inc_ref(c, part, 1)
            for part in old_parts:
                if part not in new_chunks:
                    if await db.dec_ref(c, part, 1) == 0:
                        to_unpin.append(part)
            if await db.dec_ref(c, old_cid, 1) == 0:
                to_unpin.append(old_cid)
        await drop_unpinned(to_unpin)
        return {"ok": True, "cid": new_cid}

    @app.get("/api/sync")
    async def sync_pull(name: str = Depends(current)):
        async with db.connect() as c:
            rows = (await c.execute(select(
                mailbox.c.id, mailbox.c.folder, mailbox.c.cid, mailbox.c.is_read,
                mailbox.c.deleted, mailbox.c.created_at, mailbox.c.updated_at
            ).where(mailbox.c.owner == name))).mappings().all()
        return {"items": [dict(r) for r in rows]}

    @app.post("/api/sync")
    async def sync_push(body: SyncIn, name: str = Depends(current)):
        applied = 0
        to_unpin: list[str] = []
        async with db.begin() as c:
            for op in body.ops:
                row = (await c.execute(select(mailbox).where(and_(
                    mailbox.c.owner == name, mailbox.c.cid == op.cid)))).mappings().first()
                if not row or op.updated_at <= float(row["updated_at"]):
                    continue
                vals: dict[str, Any] = {"updated_at": op.updated_at}
                if op.is_read is not None:
                    vals["is_read"] = int(op.is_read)
                if op.folder in ("inbox", "requests", "sent") and not row["deleted"]:
                    vals["folder"] = op.folder
                if op.deleted and not row["deleted"]:
                    vals["deleted"] = 1
                    r = await c.execute(select(mail_parts.c.cid).where(
                        mail_parts.c.mailbox_id == row["id"]))
                    parts = [x[0] for x in r.all()]
                    await c.execute(delete(mail_parts).where(
                        mail_parts.c.mailbox_id == row["id"]))
                    to_unpin += await dec_refs_and_collect(c, [row["cid"], *parts])
                await c.execute(update(mailbox).where(mailbox.c.id == row["id"]).values(**vals))
                applied += 1
        await drop_unpinned(to_unpin)
        return {"applied": applied}

    # ------------------------------------------------------ block / contacts -
    @app.get("/api/blocks")
    async def get_blocks(name: str = Depends(current)):
        async with db.connect() as c:
            rows = (await c.execute(select(blocks.c.sender, blocks.c.created_at).where(
                blocks.c.owner == name).order_by(blocks.c.sender))).mappings().all()
        return {"items": [dict(r) for r in rows]}

    @app.post("/api/blocks")
    async def add_block(body: BlockIn, name: str = Depends(current)):
        sender = body.sender.strip().lower()
        async with db.begin() as c:
            exists = (await c.execute(select(blocks.c.sender).where(
                and_(blocks.c.owner == name, blocks.c.sender == sender)))).first()
            if not exists:
                await c.execute(insert(blocks).values(owner=name, sender=sender,
                                                      created_at=now_iso()))
        return {"ok": True}

    @app.delete("/api/blocks/{sender:path}")
    async def remove_block(sender: str, name: str = Depends(current)):
        async with db.begin() as c:
            await c.execute(delete(blocks).where(
                and_(blocks.c.owner == name, blocks.c.sender == sender.strip().lower())))
        return {"ok": True}

    # --------------------------------------------------------- server list ---
    @app.post("/api/server-list")
    async def publish_server_list(body: ServerListIn, name: str = Depends(current)):
        raw = unb64(body.raw, max_size=100_000)
        try:
            doc = json.loads(raw)
            version = int(doc["version"])
            address = str(doc["address"])
            sig = base64.b64decode(doc["sig"], validate=True)
            servers = doc["servers"]
            if doc.get("v") != 1 or not isinstance(servers, list) or not servers:
                raise ValueError
            if not all(isinstance(s, str) and s.startswith(("https://", "http://localhost", "http://127.0.0.1"))
                       for s in servers):
                raise ValueError
            if address.split("@")[0] != name:
                raise ValueError
        except Exception:
            raise HTTPException(400, "Invalid server list")
        canonical = json.dumps({k: v for k, v in doc.items() if k != "sig"},
                               sort_keys=True, separators=(",", ":")).encode()
        async with db.begin() as c:
            u = await get_user(c, name)
            if not u or not u["dsa_pub"]:
                raise HTTPException(404, "No such account on this server")
            if not ML_DSA_65.verify(u["dsa_pub"], canonical, sig, ctx=SERVER_LIST_CTX):
                raise HTTPException(400, "Invalid server-list signature")
            if version <= int(u["server_list_version"] or 0):
                raise HTTPException(409, "Stale server-list version")
            old_cid = u["server_list_cid"]
            try:
                cid = await asyncio.to_thread(ipfs.upload_blob, raw)
            except IPFSError as e:
                raise HTTPException(502, f"Could not publish server list: {e}")
            await c.execute(update(users).where(users.c.name == name).values(
                server_list_cid=cid, server_list_version=version))
            await db.inc_ref(c, cid, 1)
            to_unpin = []
            if old_cid and old_cid != cid:
                if await db.dec_ref(c, old_cid, 1) == 0:
                    to_unpin.append(old_cid)
        await drop_unpinned(to_unpin)
        return {"ok": True, "cid": cid, "version": version}

    @app.get("/api/server-list/{name}")
    async def get_server_list(name: str, request: Request):
        await throttle(request, "server-list", 300, 900)
        async with db.connect() as c:
            u = await get_user(c, name)
        if not u or not u["server_list_cid"]:
            raise HTTPException(404, "No server list published")
        raw = await fetch_raw_cid(u["server_list_cid"])
        return {"cid": u["server_list_cid"], "raw": b64(raw),
                "version": int(u["server_list_version"] or 0)}

    # ---------------------------------------------------- registry / prekeys -
    @app.post("/api/registry/proof")
    async def registry_proof(body: RegistryProofIn, name: str = Depends(current)):
        async with db.connect() as c:
            u = await get_user(c, name)
        if not u:
            raise HTTPException(404, "No such account")
        if body.key_cid != u["key_cid"]:
            raise HTTPException(400, "Key CID does not match your account")
        server_list_cid = body.server_list_cid or (u["server_list_cid"] or "")
        try:
            proof = registry.sign_authorization(
                settings, name, body.owner, body.key_cid, server_list_cid)
        except registry.RegistryError as e:
            raise HTTPException(503, str(e))
        return proof

    @app.post("/api/prekeys")
    async def publish_prekey(body: PrekeyIn, name: str = Depends(current)):
        kem = unb64(body.kem_pub, ipfs.KEM_PUB_LEN)
        sig = unb64(body.signature, 3309)
        if body.expires < time.time() - 5:
            raise HTTPException(400, "Prekey already expired")
        async with db.begin() as c:
            u = await get_user(c, name)
            address = f"{name}@{settings.domain}"
            msg = f"qmail-prekey-v1|{address}|{body.key_id}|{body.kem_pub}|{body.expires}".encode()
            if not u or not u["dsa_pub"] or not ML_DSA_65.verify(u["dsa_pub"], msg, sig, ctx=PREKEY_CTX):
                raise HTTPException(400, "Invalid prekey signature")
            await c.execute(delete(prekeys).where(and_(
                prekeys.c.name == name, prekeys.c.key_id == body.key_id)))
            await c.execute(insert(prekeys).values(
                name=name, key_id=body.key_id, kem_pub=kem, signature=sig,
                expires=body.expires, created_at=time.time()))
            await c.execute(delete(prekeys).where(and_(
                prekeys.c.name == name, prekeys.c.expires < time.time())))
        return {"ok": True}

    @app.get("/api/prekeys/{name}")
    async def get_prekeys(name: str, request: Request):
        await throttle(request, "prekeys", 300, 900)
        async with db.begin() as c:
            await c.execute(delete(prekeys).where(prekeys.c.expires < time.time()))
            rows = (await c.execute(select(prekeys).where(prekeys.c.name == name).order_by(
                prekeys.c.expires.desc()).limit(10))).mappings().all()
        if not rows:
            raise HTTPException(404, "No active prekeys")
        return {"items": [{"key_id": r["key_id"], "kem_pub": b64(r["kem_pub"]),
                           "signature": b64(r["signature"]), "expires": r["expires"]}
                          for r in rows]}

    # ------------------------------------------------------------ backups ----
    @app.post("/api/admin/backup")
    async def admin_backup(request: Request, name: str = Depends(current)):
        raise HTTPException(404, "Backups run out-of-band with app.backup CLI")

    if os.path.isdir(settings.web_dir):
        app.mount("/", StaticFiles(directory=settings.web_dir, html=True), name="web")
    return app


def __getattr__(name: str):
    """Create the module-level ASGI app lazily so importing create_app never
    requires production secrets; `uvicorn app.main:app` still resolves it."""
    if name == "app":
        global app
        app = create_app()
        return app
    raise AttributeError(name)
