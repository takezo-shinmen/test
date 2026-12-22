import sqlite3
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    name       TEXT PRIMARY KEY,
    salt       BLOB NOT NULL,
    auth_hash  BLOB NOT NULL,   -- SHA-256 of the client's password-derived login key
    key_cid    TEXT NOT NULL,   -- IPFS CID of the public key bundle
    vault      BLOB NOT NULL,   -- private keys, encrypted in the browser
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash BLOB PRIMARY KEY,
    name       TEXT NOT NULL,
    expires    REAL NOT NULL
);
-- An index only: the encrypted messages live in IPFS.
CREATE TABLE IF NOT EXISTS mailbox (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    owner      TEXT NOT NULL REFERENCES users(name),
    folder     TEXT NOT NULL CHECK (folder IN ('inbox','sent')),
    cid        TEXT NOT NULL,
    size       INTEGER NOT NULL,
    is_read    INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    UNIQUE (owner, folder, cid)
);
CREATE INDEX IF NOT EXISTS idx_mailbox ON mailbox(owner, folder, id DESC);
"""


class Database:
    def __init__(self, path: str):
        self.path = path
        with self.conn() as c:
            c.execute("PRAGMA journal_mode=WAL")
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
