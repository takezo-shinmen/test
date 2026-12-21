"""
Q-Mail post-quantum crypto core.

Two *different* algorithms do two *different* jobs:

  ML-KEM-768  (FIPS 203, formerly Kyber)      -> SECRECY.
      A KEM (Key Encapsulation Mechanism) does not encrypt your message. It
      lets the sender create a fresh random 32-byte secret AND a 1088-byte
      "ciphertext" that only the holder of the recipient's private key can
      turn back into that same secret.

  ML-DSA-65   (FIPS 204, formerly Dilithium)  -> AUTHENTICITY.
      A DSA (Digital Signature Algorithm) proves who wrote the message and
      that nobody changed it on the way.

The message body itself is encrypted with AES-256-GCM (fast, symmetric,
quantum-resistant at 256-bit). The KEM's only job is to get the AES key to
the recipient safely.

    sender                                          recipient
    ------                                          ---------
    secret, kem_ct = KEM.encaps(recipient_pub)
    aes_key  = HKDF(secret)
    body_ct  = AES-GCM(aes_key, nonce, body, aad=headers)
    sig      = DSA.sign(sender_priv, frame(headers, kem_ct, nonce, body_ct))
                         ---- headers, kem_ct, nonce, body_ct, sig --->
                                                    DSA.verify(sender_pub, ..., sig)
                                                    secret   = KEM.decaps(recipient_priv, kem_ct)
                                                    body     = AES-GCM(HKDF(secret)).decrypt(...)
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from dilithium_py.ml_dsa import ML_DSA_65
from kyber_py.ml_kem import ML_KEM_768

PROTOCOL = b"qmail-v1"           # domain separation: used as DSA context + HKDF label
HKDF_INFO = PROTOCOL + b"/aes-256-gcm"
NONCE_LEN = 12

# Expected sizes (bytes) - used for validation and for the /crypto/info endpoint
SIZES = {
    "kem_public": 1184,
    "kem_private": 2400,
    "kem_ciphertext": 1088,
    "shared_secret": 32,
    "dsa_public": 1952,
    "dsa_private": 4032,
    "dsa_signature": 3309,
    "nonce": NONCE_LEN,
    "gcm_tag": 16,
}


class CryptoError(Exception):
    """Base class for all failures in this module."""


class SignatureInvalid(CryptoError):
    pass


class DecryptionFailed(CryptoError):
    pass


# --------------------------------------------------------------------------
# Keys (made once per user)
# --------------------------------------------------------------------------
def generate_kem_keypair() -> tuple[bytes, bytes]:
    """-> (public 1184 B, private 2400 B). The public key is for receiving secrets."""
    return ML_KEM_768.keygen()


def generate_dsa_keypair() -> tuple[bytes, bytes]:
    """-> (public 1952 B, private 4032 B). The private key is for signing."""
    return ML_DSA_65.keygen()


def fingerprint(kem_pub: bytes, dsa_pub: bytes) -> str:
    """Short human-comparable identity of a user's two public keys."""
    h = hashlib.sha256(kem_pub + dsa_pub).hexdigest().upper()
    return ":".join(h[i:i + 4] for i in range(0, 32, 4))  # 8 groups of 4 hex chars


# --------------------------------------------------------------------------
# Building blocks
# --------------------------------------------------------------------------
def derive_aes_key(shared_secret: bytes) -> bytes:
    """HKDF-SHA256: turns the KEM's 32-byte secret into a 32-byte AES key."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=HKDF_INFO).derive(shared_secret)


def canonical_headers(**fields: str) -> bytes:
    """Deterministic JSON so sender and receiver hash the exact same bytes."""
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def signed_data(headers: bytes, kem_ct: bytes, nonce: bytes, body_ct: bytes) -> bytes:
    """
    The exact bytes that get signed. Every part is length-prefixed so that
    bytes can never be shifted from one field to another (plain concatenation
    would be ambiguous).
    """
    out = bytearray(PROTOCOL)
    for part in (headers, kem_ct, nonce, body_ct):
        out += struct.pack(">I", len(part)) + part
    return bytes(out)


# --------------------------------------------------------------------------
# Envelope = everything that travels
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Envelope:
    headers: bytes      # readable (from/to/subject/...), authenticated by GCM + signature
    kem_ct: bytes       # 1088 B  - lets the recipient recover the AES key
    nonce: bytes        # 12 B    - unique per message
    body_ct: bytes      # len(body) + 16 B GCM tag
    signature: bytes    # 3309 B  - ML-DSA-65 over signed_data(...)

    def header_dict(self) -> dict:
        return json.loads(self.headers)


def _require_len(value: bytes, expected: int, name: str) -> None:
    if not isinstance(value, (bytes, bytearray)) or len(value) != expected:
        raise CryptoError(f"invalid {name} length")


def seal(sender_dsa_priv: bytes, recipient_kem_pub: bytes, headers: bytes, plaintext: bytes) -> Envelope:
    """Alice sends: encapsulate -> derive key -> encrypt -> sign."""
    _require_len(recipient_kem_pub, SIZES["kem_public"], "ML-KEM-768 public key")
    _require_len(sender_dsa_priv, SIZES["dsa_private"], "ML-DSA-65 private key")
    if not isinstance(headers, (bytes, bytearray)) or not isinstance(plaintext, (bytes, bytearray)):
        raise CryptoError("headers and plaintext must be bytes")
    try:
        secret, kem_ct = ML_KEM_768.encaps(bytes(recipient_kem_pub))    # KEM
        aes_key = derive_aes_key(secret)                                # HKDF
        nonce = os.urandom(NONCE_LEN)
        body_ct = AESGCM(aes_key).encrypt(nonce, bytes(plaintext), bytes(headers))  # AES-GCM, headers as AAD
        sig = ML_DSA_65.sign(                                           # DSA
            bytes(sender_dsa_priv), signed_data(bytes(headers), kem_ct, nonce, body_ct), ctx=PROTOCOL
        )
    except CryptoError:
        raise
    except Exception as e:
        raise CryptoError(f"sealing failed: {e}") from e
    return Envelope(bytes(headers), kem_ct, nonce, body_ct, sig)


def verify(sender_dsa_pub: bytes, env: Envelope) -> bool:
    if not isinstance(sender_dsa_pub, (bytes, bytearray)) or len(sender_dsa_pub) != SIZES["dsa_public"]:
        return False
    try:
        if (len(env.headers) > 1024 * 1024 or len(env.kem_ct) != SIZES["kem_ciphertext"]
                or len(env.nonce) != NONCE_LEN or len(env.body_ct) < SIZES["gcm_tag"]
                or len(env.signature) != SIZES["dsa_signature"]):
            return False
        data = signed_data(env.headers, env.kem_ct, env.nonce, env.body_ct)
        return bool(ML_DSA_65.verify(bytes(sender_dsa_pub), data, env.signature, ctx=PROTOCOL))
    except Exception:
        return False


def open_envelope(sender_dsa_pub: bytes, recipient_kem_priv: bytes, env: Envelope) -> bytes:
    """
    Bob receives: verify FIRST (never decrypt something you can't authenticate),
    then decapsulate -> derive key -> decrypt.
    """
    if not verify(sender_dsa_pub, env):
        raise SignatureInvalid("ML-DSA-65 signature check failed")
    _require_len(recipient_kem_priv, SIZES["kem_private"], "ML-KEM-768 private key")
    _require_len(env.kem_ct, SIZES["kem_ciphertext"], "ML-KEM-768 ciphertext")
    _require_len(env.nonce, NONCE_LEN, "AES-GCM nonce")
    if len(env.body_ct) < SIZES["gcm_tag"]:
        raise DecryptionFailed("AES-GCM ciphertext is too short")
    try:
        secret = ML_KEM_768.decaps(bytes(recipient_kem_priv), env.kem_ct)
    except Exception as e:
        raise DecryptionFailed("ML-KEM-768 decapsulation failed") from e
    # Note: ML-KEM uses "implicit rejection": a tampered kem_ct doesn't raise,
    # it yields a *different* secret, so AES-GCM's tag check below fails instead.
    try:
        return AESGCM(derive_aes_key(secret)).decrypt(env.nonce, env.body_ct, env.headers)
    except InvalidTag as e:
        raise DecryptionFailed("AES-GCM authentication failed (wrong key or tampered data)") from e
