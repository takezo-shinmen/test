"""Q-Mail API. Endpoint shapes match what the React frontend already calls."""
from __future__ import annotations

import base64
import json
import re
import sqlite3
import uuid
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from . import ipfs, keystore, pqc
from .config import Settings, load_settings
from .db import Database
from .ipfs import IPFSError, fetch_keys_from_ipfs, upload_keys_to_ipfs
from .sessions import RateLimiter, Session, SessionStore

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
b64 = lambda b: base64.b64encode(b).decode()
now_iso = lambda: datetime.now(timezone.utc).isoformat()
# The only cleartext in a published envelope: no addresses, no subject.
PUBLIC_HEADER = pqc.canonical_headers(v="2")
PARTS = ("headers", "kem_ct", "nonce", "body_ct", "signature")
# Keep the packed, base64-encoded envelope inside one 256 KiB UnixFS block so
# the locally computed CID always matches what Kubo/Pinata return.
MAX_BODY_CHARS = 100_000
MAX_BODY_BYTES = 140_000
MAX_SUBJECT_BYTES = 4_000


def pack(e: pqc.Envelope) -> bytes:
    return json.dumps({k: b64(getattr(e, k)) for k in PARTS}, sort_keys=True).encode()


def load_envelope(cid: str) -> pqc.Envelope:
    raw = ipfs.fetch_blob(cid)
    try:
        j = json.loads(raw)
        return pqc.Envelope(**{k: base64.b64decode(j[k], validate=True) for k in PARTS})
    except Exception:
        raise IPFSError("stored message is malformed") from None


# ---------------------------------------------------------------- schemas ---
class _In(BaseModel):
    model_config = ConfigDict(extra="ignore")  # frontend still sends smtp_* fields; ignored


class RegisterIn(_In):
    username: str = Field(default="", max_length=100)
    email: str = Field(max_length=254)
    password: str = Field(min_length=8, max_length=256)


class LoginIn(_In):
    email: str = Field(max_length=254)
    password: str = Field(max_length=256)


class ChangePasswordIn(_In):
    current_password: str = Field(max_length=256)
    new_password: str = Field(min_length=8, max_length=256)


class SendIn(_In):
    from_email: str = Field(max_length=254)
    to_email: str = Field(max_length=254)
    subject: str = Field(default="", max_length=998)
    body: str = Field(default="", max_length=MAX_BODY_CHARS)


# ------------------------------------------------------------------- app ----
def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    db = Database(settings.db_path)
    ipfs.configure(settings)
    sessions = SessionStore(settings.session_ttl)
    limiter = RateLimiter()

    app = FastAPI(title="Q-Mail (ML-KEM-768 + ML-DSA-65)")
    app.add_middleware(
        CORSMiddleware, allow_origins=settings.allowed_origins,
        allow_credentials=True, allow_methods=["*"], allow_headers=["*"],
    )

    @app.exception_handler(RequestValidationError)
    def invalid(_: Request, exc: RequestValidationError):
        # The UI shows `detail` as text, so it must be a string rather than a list.
        msg = "; ".join(f"{e['loc'][-1]}: {e['msg']}" for e in exc.errors())
        return JSONResponse({"detail": msg}, status_code=422)

    def current(authorization: str | None = Header(None)) -> tuple[str, Session]:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(401, "Not authenticated")
        token = authorization[7:].strip()
        s = sessions.get(token)
        if not s:
            raise HTTPException(401, "Session expired - please log in again")
        return token, s

    def ip(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def user_row(c, email: str):
        return c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()

    def load_user_keys(u) -> ipfs.PublicKeys:
        """Fetch a user's keys from IPFS, verify the CID hash and bind them to the fingerprint."""
        k = fetch_keys_from_ipfs(u["ipfs_cid"])
        if pqc.fingerprint(k.kyber, k.dilithium) != u["fingerprint"]:
            raise IPFSError("public key bundle does not match the account fingerprint")
        return k

    def keys_of(u) -> ipfs.PublicKeys:
        try:
            return load_user_keys(u)
        except IPFSError as e:
            raise HTTPException(502, f"Could not fetch public keys from IPFS: {e}")

    # ---------------------------------------------------------- accounts ----
    @app.post("/register")
    def register(body: RegisterIn, request: Request):
        key = f"reg:{ip(request)}"
        if limiter.blocked(key, 10, 3600):
            raise HTTPException(429, "Too many registrations from this network")
        limiter.hit(key)

        email = body.email.strip().lower()
        if not EMAIL_RE.match(email):
            raise HTTPException(400, "Invalid email address")

        with db.conn() as c:
            if user_row(c, email):
                raise HTTPException(400, "Email already exists")

        kem_pub, kem_priv = pqc.generate_kem_keypair()    # for secrecy
        dsa_pub, dsa_priv = pqc.generate_dsa_keypair()    # for signing
        salt = keystore.new_salt()
        verifier, kek = keystore.derive(body.password, salt)
        fp = pqc.fingerprint(kem_pub, dsa_pub)

        try:   # public keys go to IPFS; only the CID is stored in our DB
            cid = upload_keys_to_ipfs(kem_pub, dsa_pub)
        except IPFSError as e:
            raise HTTPException(502, f"Could not publish public keys to IPFS: {e}")

        try:
            with db.conn() as c:
                c.execute(
                    "INSERT INTO users (email,username,kdf_salt,auth_verifier,ipfs_cid,"
                    "kem_priv_enc,dsa_priv_enc,fingerprint,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                    (email, body.username.strip() or email.split("@")[0], salt, verifier,
                     cid,
                     keystore.wrap(kek, f"{email}|kem", kem_priv),
                     keystore.wrap(kek, f"{email}|dsa", dsa_priv),
                     fp, now_iso()),
                )
        except sqlite3.IntegrityError:
            raise HTTPException(400, "Email already exists")

        token = sessions.create(email, kem_priv, dsa_priv)
        return {
            "message": "User registered successfully",
            "token": token,
            "username": body.username.strip() or email.split("@")[0],
            "kyber_pub": b64(kem_pub),     # names kept for the existing frontend
            "dili_pub": b64(dsa_pub),
            "x25519_pub": "", "ed25519_pub": "",   # no classical keys: pure PQC
            "fingerprint": fp,
            "ipfs_cid": cid,
        }

    @app.post("/login")
    def login(body: LoginIn, request: Request):
        email = body.email.strip().lower()
        ekey, ikey = f"login:{email}", f"login-ip:{ip(request)}"
        if limiter.blocked(ekey, 5, 900) or limiter.blocked(ikey, 30, 900):
            raise HTTPException(429, "Too many login attempts. Try again in a few minutes.")

        with db.conn() as c:
            u = user_row(c, email)
        if u is None:
            # burn comparable time so response timing doesn't reveal which emails exist
            keystore.derive(body.password, b"\x00" * keystore.SALT_LEN)
            ok = False
        else:
            verifier, kek = keystore.derive(body.password, u["kdf_salt"])
            ok = keystore.check(u["auth_verifier"], verifier)
        if not ok:
            limiter.hit(ekey); limiter.hit(ikey)
            raise HTTPException(401, "Invalid email or password")
        limiter.reset(ekey)

        try:
            kem_priv = keystore.unwrap(kek, f"{email}|kem", u["kem_priv_enc"])
            dsa_priv = keystore.unwrap(kek, f"{email}|dsa", u["dsa_priv_enc"])
        except Exception:
            raise HTTPException(500, "Account key data could not be unlocked") from None
        try:   # login must still work if IPFS is briefly unreachable
            k = load_user_keys(u)
            kyber_b64, dili_b64 = b64(k.kyber), b64(k.dilithium)
        except IPFSError:
            kyber_b64 = dili_b64 = ""
        return {
            "token": sessions.create(email, kem_priv, dsa_priv),
            "username": u["username"],
            "kyber_pub": kyber_b64, "dili_pub": dili_b64,
            "x25519_pub": "", "ed25519_pub": "",
            "fingerprint": u["fingerprint"],
            "ipfs_cid": u["ipfs_cid"],
        }

    @app.post("/logout")
    def logout(auth=Depends(current)):
        sessions.delete(auth[0])
        return {"message": "Logged out"}

    @app.post("/change-password")
    def change_password(body: ChangePasswordIn, auth=Depends(current)):
        _, s = auth
        key = f"chpw:{s.email}"
        if limiter.blocked(key, 5, 900):
            raise HTTPException(429, "Too many attempts")
        with db.conn() as c:
            u = user_row(c, s.email)
            verifier, _ = keystore.derive(body.current_password, u["kdf_salt"])
            if not keystore.check(u["auth_verifier"], verifier):
                limiter.hit(key)
                raise HTTPException(400, "Current password is incorrect")
            # Keys themselves never change - only the wrapping around them.
            salt = keystore.new_salt()
            new_verifier, new_kek = keystore.derive(body.new_password, salt)
            c.execute(
                "UPDATE users SET kdf_salt=?, auth_verifier=?, kem_priv_enc=?, dsa_priv_enc=? WHERE email=?",
                (salt, new_verifier,
                 keystore.wrap(new_kek, f"{s.email}|kem", s.kem_priv),
                 keystore.wrap(new_kek, f"{s.email}|dsa", s.dsa_priv), s.email),
            )
        return {"message": "Password changed"}

    @app.get("/public-keys/{email}")
    def public_keys(email: str):
        with db.conn() as c:
            u = user_row(c, email.strip().lower())
        if not u:
            raise HTTPException(404, "User not found")
        k = keys_of(u)
        return {"kyber_pub": b64(k.kyber), "dili_pub": b64(k.dilithium),
                "fingerprint": u["fingerprint"], "ipfs_cid": u["ipfs_cid"]}

    # -------------------------------------------------------------- send ----
    @app.post("/send-email")
    def send_email(body: SendIn, auth=Depends(current)):
        _, s = auth
        sender = s.email
        if body.from_email.strip().lower() != sender:
            raise HTTPException(403, "from_email does not match the logged-in account")
        rcpt = body.to_email.strip().lower()
        if not EMAIL_RE.match(rcpt):
            raise HTTPException(400, "Invalid recipient address")
        if len(body.body.encode("utf-8")) > MAX_BODY_BYTES:
            raise HTTPException(413, "Message body is too large (maximum 140,000 UTF-8 bytes)")
        if len(body.subject.encode("utf-8")) > MAX_SUBJECT_BYTES:
            raise HTTPException(413, "Subject is too large")
        skey = f"send:{sender}"
        if limiter.blocked(skey, 120, 3600):
            raise HTTPException(429, "Send limit reached - try again later")
        limiter.hit(skey)
        with db.conn() as c:
            r, me = user_row(c, rcpt), user_row(c, sender)
        if not r:
            raise HTTPException(404, f"{rcpt} is not a Q-Mail user - no ML-KEM public key to encrypt to")

        r_kem = keys_of(r).kyber                       # fetched + hash-checked via IPFS
        me_kem = keys_of(me).kyber
        message_id, ts = str(uuid.uuid4()), now_iso()

        def envelope(copy: str, kem_pub: bytes) -> pqc.Envelope:
            # from / to / subject travel inside the ciphertext, and are signed with it
            inner = json.dumps({"from": sender, "to": rcpt, "subject": body.subject, "body": body.body,
                                "message_id": message_id, "timestamp": ts, "copy": copy},
                               ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            return pqc.seal(s.dsa_priv, kem_pub, PUBLIC_HEADER, inner)

        env_in = envelope("recipient", r_kem)   # Bob can read it
        env_out = envelope("sender", me_kem)    # Alice can re-read her Sent folder
        try:
            cid_in = ipfs.upload_blob(pack(env_in))
            cid_out = ipfs.upload_blob(pack(env_out))
        except IPFSError as e:
            raise HTTPException(502, f"Could not publish the message to IPFS: {e}")

        with db.conn() as c:
            for owner, folder, cid, read in ((rcpt, "inbox", cid_in, 0), (sender, "sent", cid_out, 1)):
                c.execute(
                    "INSERT INTO mailbox (message_id,owner,folder,sender,cid,is_read,created_at) VALUES (?,?,?,?,?,?,?)",
                    (message_id, owner, folder, sender, cid, read, ts))
        return {"success": True, "id": message_id, "cid": cid_in,
                "wire": {"kem_ciphertext": len(env_in.kem_ct), "nonce": len(env_in.nonce),
                         "encrypted_body": len(env_in.body_ct), "signature": len(env_in.signature)}}

    # ----------------------------------------------------------- receive ----
    def open_row(c, row, s: Session) -> dict:
        sender = user_row(c, row["sender"])
        verified, mail = False, {}
        note = "[Signature verification failed - content withheld]"
        if sender:
            try:
                env = load_envelope(row["cid"])
                sender_dsa = load_user_keys(sender).dilithium
                inner = json.loads(pqc.open_envelope(sender_dsa, s.kem_priv, env).decode("utf-8"))
                if not isinstance(inner, dict):
                    raise ValueError("envelope payload is not an object")
                expected = {"from": row["sender"], "message_id": row["message_id"],
                            "copy": "recipient" if row["folder"] == "inbox" else "sender"}
                if row["folder"] == "inbox":
                    expected["to"] = row["owner"]
                fields_ok = all(isinstance(inner.get(k), str) for k in ("from", "to", "subject", "body"))
                if fields_ok and all(inner.get(k) == v for k, v in expected.items()):
                    mail, verified = inner, True
                else:
                    note = "[Message does not belong in this mailbox - content withheld]"
            except IPFSError:
                note = "[Message or sender key could not be fetched from IPFS - content withheld]"
            except pqc.SignatureInvalid:
                pass
            except pqc.DecryptionFailed:
                note = "[Decryption failed]"
            except (pqc.CryptoError, ValueError, UnicodeDecodeError, TypeError):
                note = "[Message is malformed - content withheld]"
        text = mail.get("body", note)
        return {
            "id": row["message_id"], "from": row["sender"], "folder": row["folder"],
            "to": mail.get("to", row["owner"]), "subject": mail.get("subject", "(unavailable)"),
            "preview": (text[:90] + "…") if len(text) > 90 else text,
            "time": row["created_at"], "read": bool(row["is_read"]), "cid": row["cid"],
            "encrypted": True, "verified": verified, "body": text, "attachment": False,
        }

    def list_folder(folder: str, s: Session, limit: int):
        with db.conn() as c:
            rows = c.execute(
                "SELECT * FROM mailbox WHERE owner=? AND folder=? ORDER BY id DESC LIMIT ?",
                (s.email, folder, limit)).fetchall()
            return [open_row(c, r, s) for r in rows]

    @app.post("/emails")
    def inbox(limit: int = 100, auth=Depends(current)):
        return list_folder("inbox", auth[1], min(max(limit, 1), 500))

    @app.post("/emails/sent")
    def sent(limit: int = 100, auth=Depends(current)):
        return list_folder("sent", auth[1], min(max(limit, 1), 500))

    @app.post("/emails/{email_id}/read")
    def mark_read(email_id: str, folder: str | None = None, auth=Depends(current)):
        if folder is not None and folder not in ("inbox", "sent"):
            raise HTTPException(400, "Invalid folder")
        with db.conn() as c:
            if folder:
                c.execute("UPDATE mailbox SET is_read=1 WHERE owner=? AND message_id=? AND folder=?",
                          (auth[1].email, email_id, folder))
            else:
                c.execute("UPDATE mailbox SET is_read=1 WHERE owner=? AND message_id=?",
                          (auth[1].email, email_id))
        return {"success": True}

    @app.delete("/emails/{email_id}")
    def delete(email_id: str, folder: str | None = None, auth=Depends(current)):
        if folder is not None and folder not in ("inbox", "sent"):
            raise HTTPException(400, "Invalid folder")
        with db.conn() as c:  # removes only YOUR copy (and one folder when specified)
            if folder:
                n = c.execute("DELETE FROM mailbox WHERE owner=? AND message_id=? AND folder=?",
                              (auth[1].email, email_id, folder)).rowcount
            else:
                n = c.execute("DELETE FROM mailbox WHERE owner=? AND message_id=?",
                              (auth[1].email, email_id)).rowcount
        if not n:
            raise HTTPException(404, "Email not found")
        return {"success": True}

    # --------------------------------------------------- learn / inspect ----
    @app.post("/emails/{email_id}/inspect")
    def inspect(email_id: str, auth=Depends(current)):
        """Shows what actually travelled for one message (sizes + hex previews)."""
        s = auth[1]
        with db.conn() as c:
            row = c.execute("SELECT * FROM mailbox WHERE owner=? AND message_id=? ORDER BY id LIMIT 1",
                            (s.email, email_id)).fetchone()
            if not row:
                raise HTTPException(404, "Email not found")
            sender = user_row(c, row["sender"])
        try:
            env = load_envelope(row["cid"])
            sig_ok = bool(sender and pqc.verify(load_user_keys(sender).dilithium, env))
        except IPFSError as e:
            raise HTTPException(502, f"Could not fetch the message from IPFS: {e}")
        part = lambda name, b, note: {"name": name, "bytes": len(b), "hex": b[:12].hex() + "…", "note": note}
        return {
            "headers": env.header_dict(),
            "cid": row["cid"],
            "folder": row["folder"],
            "signature_valid": sig_ok,
            "parts": [
                part("kem_ciphertext", env.kem_ct, "ML-KEM-768: only the recipient's private key can open this"),
                part("nonce", env.nonce, "AES-GCM nonce, random per message"),
                part("encrypted_body", env.body_ct, "AES-256-GCM: from, to, subject, body + 16-byte authentication tag"),
                part("signature", env.signature, "ML-DSA-65 over public header + kem_ct + nonce + body_ct"),
            ],
        }

    @app.get("/crypto/info")
    def crypto_info():
        return {
            "kem": {"name": "ML-KEM-768", "standard": "FIPS 203", "formerly": "Kyber-768", "purpose": "secrecy"},
            "dsa": {"name": "ML-DSA-65", "standard": "FIPS 204", "formerly": "Dilithium3", "purpose": "signing"},
            "symmetric": "AES-256-GCM", "kdf": "HKDF-SHA256", "sizes_bytes": pqc.SIZES,
        }

    @app.post("/fetch-imap")
    def fetch_imap():
        raise HTTPException(501, "External IMAP import is not part of the PQC backend. "
                                 "Only Q-Mail to Q-Mail mail is supported.")

    @app.get("/health")
    def health():
        return {
            "status": "ok",
            "ipfs_provider": settings.ipfs_provider,
            "decentralised": settings.ipfs_provider in ("kubo", "pinata"),
        }

    return app


app = create_app()