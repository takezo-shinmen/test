import sqlite3
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    email          TEXT PRIMARY KEY,
    username       TEXT NOT NULL,
    kdf_salt       BLOB NOT NULL,
    auth_verifier  BLOB NOT NULL,
    ipfs_cid       TEXT NOT NULL,      -- CID of the JSON bundle {kyber_public_key, dilithium_public_key}
    kem_priv_enc   BLOB NOT NULL,      -- ML-KEM private key, AES-GCM wrapped (2400 B + 28)
    dsa_priv_enc   BLOB NOT NULL,      -- ML-DSA private key, AES-GCM wrapped (4032 B + 28)
    fingerprint    TEXT NOT NULL,
    created_at     TEXT NOT NULL
);

-- An index only: the encrypted messages live on IPFS. One row per (message, owner). The recipient's row holds an envelope encrypted
-- to the recipient's ML-KEM key; the sender's row holds a second envelope
-- encrypted to the sender's own key, so Sent mail stays readable.
CREATE TABLE IF NOT EXISTS mailbox (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id  TEXT NOT NULL,
    owner       TEXT NOT NULL REFERENCES users(email),
    folder      TEXT NOT NULL CHECK (folder IN ('inbox','sent')),
    sender      TEXT NOT NULL,
    cid         TEXT NOT NULL,      -- IPFS CID of the encrypted envelope
    is_read     INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mailbox_owner ON mailbox(owner, folder, id DESC);
CREATE INDEX IF NOT EXISTS idx_mailbox_msg ON mailbox(owner, message_id);
"""


class Database:
    def __init__(self, path: str):
        self.path = path
        with self.conn() as c:
            c.execute("PRAGMA journal_mode=WAL")
            # Databases created before IPFS storage stored envelopes inline.
            # They cannot be read by the CID-based schema, so rebuild the
            # mailbox index table instead of crashing on the first request.
            cols = {r["name"] for r in c.execute("PRAGMA table_info(mailbox)")}
            if cols and not {"sender", "cid"}.issubset(cols):
                c.execute("DROP TABLE mailbox")
            c.executescript(SCHEMA)

    @contextmanager
    def conn(self):
        c = sqlite3.connect(self.path, timeout=10)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        try:
            yield c
            c.commit()
        except Exception:
            c.rollback()
            raise
        finally:
            c.close()