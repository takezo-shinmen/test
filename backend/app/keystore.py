"""
Password handling and private-key protection.

One scrypt run turns the password into a 32-byte master key. HKDF then splits
it into two independent keys:
    "auth" -> stored as the login verifier (proves you know the password)
    "kek"  -> Key-Encryption-Key, wraps the ML-KEM and ML-DSA private keys
Knowing the stored verifier does NOT let you derive the KEK, so a database
leak does not expose private keys without brute-forcing the password.
"""
import hashlib
import hmac
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SALT_LEN = 16


def _master(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**15, r=8, p=1,
                          maxmem=128 * 1024 * 1024, dklen=32)


def _split(master: bytes, label: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"qmail-v1/" + label).derive(master)


def new_salt() -> bytes:
    return os.urandom(SALT_LEN)


def derive(password: str, salt: bytes) -> tuple[bytes, bytes]:
    """-> (auth_verifier, kek)"""
    m = _master(password, salt)
    return _split(m, b"auth"), _split(m, b"kek")


def check(expected_auth: bytes, auth: bytes) -> bool:
    return hmac.compare_digest(expected_auth, auth)


def wrap(kek: bytes, label: str, secret: bytes) -> bytes:
    """AES-256-GCM, returns nonce || ciphertext. `label` is bound as AAD."""
    nonce = os.urandom(12)
    return nonce + AESGCM(kek).encrypt(nonce, secret, label.encode())


def unwrap(kek: bytes, label: str, blob: bytes) -> bytes:
    return AESGCM(kek).decrypt(blob[:12], blob[12:], label.encode())
