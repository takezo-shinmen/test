"""Async SQLAlchemy database layer (PostgreSQL in production, SQLite in tests).

Schema changes are managed by Alembic (see backend/alembic).  For convenience
(the TestClient suites and quick local runs) `create_all` is used when
`QMAIL_AUTO_CREATE_SCHEMA=1` (the default); production sets it to 0 and runs
`alembic upgrade head`.
"""
from __future__ import annotations

import asyncio
from typing import AsyncIterator

from sqlalchemy import (
    BigInteger, Boolean, Column, Float, ForeignKey, Integer, LargeBinary, MetaData,
    String, Table, Text, UniqueConstraint, event, select, update,
)
from sqlalchemy.dialects.postgresql import BYTEA
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, create_async_engine
from sqlalchemy.pool import StaticPool

metadata = MetaData()

# LargeBinary compiles to BYTEA on PostgreSQL automatically.
users = Table(
    "users", metadata,
    Column("name", String(64), primary_key=True),
    Column("salt", LargeBinary, nullable=False),
    Column("auth_hash", LargeBinary, nullable=False),
    Column("key_cid", String(128), nullable=False),
    Column("vault", LargeBinary, nullable=False),
    Column("recovery_vault", LargeBinary, nullable=True),
    Column("dsa_pub", LargeBinary, nullable=True),
    Column("kem_pub", LargeBinary, nullable=True),
    Column("created_at", String(64), nullable=False),
    Column("server_list_cid", String(128), nullable=True),
    Column("server_list_version", Integer, nullable=False, default=0),
)

sessions = Table(
    "sessions", metadata,
    Column("token_hash", LargeBinary, primary_key=True),
    Column("name", String(64), ForeignKey("users.name", ondelete="CASCADE"), nullable=False, index=True),
    Column("expires", Float, nullable=False),
)

mailbox = Table(
    "mailbox", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("owner", String(64), ForeignKey("users.name", ondelete="CASCADE"), nullable=False),
    Column("folder", String(16), nullable=False),          # inbox | requests | sent
    Column("cid", String(128), nullable=False),
    Column("size", Integer, nullable=False),
    Column("is_read", Integer, nullable=False, default=0),
    Column("deleted", Integer, nullable=False, default=0),  # tombstone for sync
    Column("created_at", String(64), nullable=False),
    Column("updated_at", Float, nullable=False),
    UniqueConstraint("owner", "cid", name="uq_mailbox_owner_cid"),
)
# index created in migration / below
from sqlalchemy import Index
Index("idx_mailbox_owner_folder_id", mailbox.c.owner, mailbox.c.folder, mailbox.c.id.desc())

mail_parts = Table(
    "mail_parts", metadata,
    Column("mailbox_id", Integer, ForeignKey("mailbox.id", ondelete="CASCADE"), primary_key=True),
    Column("cid", String(128), primary_key=True),
)

block_refs = Table(
    "block_refs", metadata,
    Column("cid", String(128), primary_key=True),
    Column("refs", Integer, nullable=False, default=0),
)

blobs = Table(
    "blobs", metadata,
    Column("cid", String(128), primary_key=True),
    Column("size", Integer, nullable=False),
    Column("owner", String(64), nullable=True),
    Column("uploader_key", String(64), nullable=True),
    Column("created_at", String(64), nullable=False),
)
Index("idx_blobs_uploader_created", blobs.c.uploader_key, blobs.c.created_at)

blocks = Table(
    "blocks", metadata,
    Column("owner", String(64), ForeignKey("users.name", ondelete="CASCADE"), primary_key=True),
    Column("sender", String(255), primary_key=True),
    Column("created_at", String(64), nullable=False),
)

contacts = Table(
    "contacts", metadata,
    Column("owner", String(64), ForeignKey("users.name", ondelete="CASCADE"), primary_key=True),
    Column("address", String(255), primary_key=True),
    Column("created_at", String(64), nullable=False),
)

used_pow = Table(
    "used_pow", metadata,
    Column("digest", String(64), primary_key=True),
    Column("expires", Float, nullable=False),
)

recovery_challenges = Table(
    "recovery_challenges", metadata,
    Column("id", String(64), primary_key=True),
    Column("name", String(64), ForeignKey("users.name", ondelete="CASCADE"), nullable=False),
    Column("challenge", LargeBinary, nullable=False),
    Column("server_sig", LargeBinary, nullable=False),
    Column("expires", Float, nullable=False),
    Column("used", Integer, nullable=False, default=0),
)

prekeys = Table(
    "prekeys", metadata,
    Column("name", String(64), ForeignKey("users.name", ondelete="CASCADE"), primary_key=True),
    Column("key_id", String(64), primary_key=True),
    Column("kem_pub", LargeBinary, nullable=False),
    Column("signature", LargeBinary, nullable=False),
    Column("expires", Float, nullable=False),
    Column("created_at", Float, nullable=False),
)

server_meta = Table(
    "server_meta", metadata,
    Column("k", String(64), primary_key=True),
    Column("v", Text, nullable=False),
)


class Database:
    def __init__(self, db_path: str = "qmail.db", database_url: str = "",
                 auto_create: bool = True):
        self.path = db_path
        url = database_url or f"sqlite+aiosqlite:///{db_path}"
        kwargs: dict = {"future": True}
        if url.startswith("sqlite"):
            kwargs["connect_args"] = {"check_same_thread": False}
            if ":memory:" in url or url.endswith("://"):
                kwargs["poolclass"] = StaticPool
        self.engine: AsyncEngine = create_async_engine(url, **kwargs)
        self.auto_create = auto_create
        self._ready = False
        self._lock = asyncio.Lock()
        if url.startswith("sqlite"):
            @event.listens_for(self.engine.sync_engine, "connect")
            def _fk(dbapi_conn, _rec):  # pragma: no cover - driver callback
                cur = dbapi_conn.cursor()
                cur.execute("PRAGMA foreign_keys=ON")
                cur.close()

    async def ensure_ready(self) -> None:
        if self._ready or not self.auto_create:
            return
        async with self._lock:
            if self._ready:
                return
            async with self.engine.begin() as conn:
                await conn.run_sync(metadata.create_all)
            self._ready = True

    async def dispose(self) -> None:
        await self.engine.dispose()

    def begin(self):
        return self.engine.begin()

    def connect(self):
        return self.engine.connect()

    async def get_meta(self, conn: AsyncConnection, key: str) -> str | None:
        r = await conn.execute(select(server_meta.c.v).where(server_meta.c.k == key))
        row = r.first()
        return row[0] if row else None

    async def set_meta(self, conn: AsyncConnection, key: str, value: str) -> None:
        await conn.execute(server_meta.delete().where(server_meta.c.k == key))
        await conn.execute(server_meta.insert().values(k=key, v=value))

    async def inc_ref(self, conn: AsyncConnection, cid: str, n: int = 1) -> int:
        r = await conn.execute(select(block_refs.c.refs).where(block_refs.c.cid == cid).with_for_update())
        row = r.first()
        if row:
            refs = int(row[0]) + n
            await conn.execute(update(block_refs).where(block_refs.c.cid == cid).values(refs=refs))
        else:
            refs = n
            await conn.execute(block_refs.insert().values(cid=cid, refs=refs))
        return refs

    async def dec_ref(self, conn: AsyncConnection, cid: str, n: int = 1) -> int:
        r = await conn.execute(select(block_refs.c.refs).where(block_refs.c.cid == cid).with_for_update())
        row = r.first()
        if not row:
            return 0
        refs = max(0, int(row[0]) - n)
        if refs == 0:
            await conn.execute(block_refs.delete().where(block_refs.c.cid == cid))
        else:
            await conn.execute(update(block_refs).where(block_refs.c.cid == cid).values(refs=refs))
        return refs
