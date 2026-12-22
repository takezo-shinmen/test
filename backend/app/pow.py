"""Proof-of-work for inbound delivery and anonymous uploads.

Delivery: the client finds a nonce such that

    sha256("qmail-pow-v1\\n" + recipient + "\\n" + sha256(canonical_envelope) + "\\n" + expires + "\\n" + nonce)

has `difficulty` leading zero bits.  It is bound to the recipient, the exact
encrypted envelope and an expiry timestamp, and the server accepts each
solution once.

Uploads: anonymous /api/blobs requests use a similar PoW bound to the exact
uploaded bytes and an expiry.
"""
from __future__ import annotations

import hashlib
import json
import time

DELIVERY_CTX = b"qmail-deliver"


def canonical_envelope(fields: dict) -> bytes:
    clean = {k: fields[k] for k in ("kem_ct", "nonce", "body_ct")}
    chunks = fields.get("chunks") or []
    if chunks:
        clean["chunks"] = list(chunks)
    if fields.get("prekey"):
        clean["prekey"] = fields["prekey"]
    if fields.get("blobs"):
        clean["blobs"] = list(fields["blobs"])
    return json.dumps(clean, sort_keys=True, separators=(",", ":")).encode()


def challenge_for(to: str, envelope: dict, expires: int) -> str:
    env_hash = hashlib.sha256(canonical_envelope(envelope)).hexdigest()
    return f"qmail-pow-v1\n{to}\n{env_hash}\n{expires}"


def delivery_message(to: str, sender: str, envelope: dict, expires: int) -> bytes:
    """Message signed by a proven sender's ML-DSA identity key."""
    env_hash = hashlib.sha256(canonical_envelope(envelope)).hexdigest()
    return f"qmail-deliver-v1\n{to}\n{sender}\n{env_hash}\n{expires}".encode()


def upload_challenge(data: bytes, expires: int) -> str:
    return f"qmail-upload-pow-v1\n{hashlib.sha256(data).hexdigest()}\n{expires}"


def leading_zero_bits(data: bytes) -> int:
    bits = 0
    for byte in data:
        if byte == 0:
            bits += 8
            continue
        bits += 8 - byte.bit_length()
        break
    return bits


def valid_solution(to: str, envelope: dict, expires: int, nonce: str, difficulty: int) -> bool:
    if not isinstance(nonce, str) or not nonce or len(nonce) > 64:
        return False
    ch = challenge_for(to, envelope, expires)
    digest = hashlib.sha256(f"{ch}\n{nonce}".encode()).digest()
    return leading_zero_bits(digest) >= difficulty


def solution_digest(to: str, envelope: dict, expires: int, nonce: str) -> str:
    ch = challenge_for(to, envelope, expires)
    return hashlib.sha256(f"{ch}\n{nonce}".encode()).hexdigest()


def valid_upload_solution(data: bytes, expires: int, nonce: str, difficulty: int) -> bool:
    if not isinstance(nonce, str) or not nonce or len(nonce) > 64:
        return False
    ch = upload_challenge(data, expires)
    digest = hashlib.sha256(f"{ch}\n{nonce}".encode()).digest()
    return leading_zero_bits(digest) >= difficulty


def upload_solution_digest(data: bytes, expires: int, nonce: str) -> str:
    ch = upload_challenge(data, expires)
    return hashlib.sha256(f"{ch}\n{nonce}".encode()).hexdigest()


def check_expiry(expires: int, ttl: int, now: float | None = None) -> bool:
    now = time.time() if now is None else now
    return now - 5 <= expires <= now + ttl


def mine(to: str, envelope: dict, expires: int, difficulty: int) -> str:
    """Test/helper miner (production mining happens in the browser)."""
    ch = challenge_for(to, envelope, expires)
    nonce = 0
    while True:
        s = f"{ch}\n{nonce}"
        if leading_zero_bits(hashlib.sha256(s.encode()).digest()) >= difficulty:
            return str(nonce)
        nonce += 1


def mine_upload(data: bytes, expires: int, difficulty: int) -> str:
    """Test/helper miner for anonymous blob upload PoW."""
    ch = upload_challenge(data, expires)
    nonce = 0
    while True:
        s = f"{ch}\n{nonce}"
        if leading_zero_bits(hashlib.sha256(s.encode()).digest()) >= difficulty:
            return str(nonce)
        nonce += 1
