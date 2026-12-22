"""initial schema

Revision ID: 0001_initial
Revises:
Create Date: 2026-12-22
"""
from alembic import op
import sqlalchemy as sa

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("name", sa.String(64), primary_key=True),
        sa.Column("salt", sa.LargeBinary(), nullable=False),
        sa.Column("auth_hash", sa.LargeBinary(), nullable=False),
        sa.Column("key_cid", sa.String(128), nullable=False),
        sa.Column("vault", sa.LargeBinary(), nullable=False),
        sa.Column("recovery_vault", sa.LargeBinary(), nullable=True),
        sa.Column("dsa_pub", sa.LargeBinary(), nullable=True),
        sa.Column("kem_pub", sa.LargeBinary(), nullable=True),
        sa.Column("created_at", sa.String(64), nullable=False),
        sa.Column("server_list_cid", sa.String(128), nullable=True),
        sa.Column("server_list_version", sa.Integer(), nullable=False, server_default="0"),
    )
    op.create_table(
        "sessions",
        sa.Column("token_hash", sa.LargeBinary(), primary_key=True),
        sa.Column("name", sa.String(64), sa.ForeignKey("users.name", ondelete="CASCADE"), nullable=False),
        sa.Column("expires", sa.Float(), nullable=False),
    )
    op.create_index("ix_sessions_name", "sessions", ["name"])
    op.create_table(
        "mailbox",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("owner", sa.String(64), sa.ForeignKey("users.name", ondelete="CASCADE"), nullable=False),
        sa.Column("folder", sa.String(16), nullable=False),
        sa.Column("cid", sa.String(128), nullable=False),
        sa.Column("size", sa.Integer(), nullable=False),
        sa.Column("is_read", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("deleted", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.String(64), nullable=False),
        sa.Column("updated_at", sa.Float(), nullable=False),
        sa.UniqueConstraint("owner", "cid", name="uq_mailbox_owner_cid"),
    )
    op.create_index("idx_mailbox_owner_folder_id", "mailbox", ["owner", "folder", sa.text("id DESC")])
    op.create_table(
        "mail_parts",
        sa.Column("mailbox_id", sa.Integer(), sa.ForeignKey("mailbox.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("cid", sa.String(128), primary_key=True),
    )
    op.create_table(
        "block_refs",
        sa.Column("cid", sa.String(128), primary_key=True),
        sa.Column("refs", sa.Integer(), nullable=False, server_default="0"),
    )
    op.create_table(
        "blobs",
        sa.Column("cid", sa.String(128), primary_key=True),
        sa.Column("size", sa.Integer(), nullable=False),
        sa.Column("owner", sa.String(64), nullable=True),
        sa.Column("created_at", sa.String(64), nullable=False),
    )
    op.create_table(
        "blocks",
        sa.Column("owner", sa.String(64), sa.ForeignKey("users.name", ondelete="CASCADE"), primary_key=True),
        sa.Column("sender", sa.String(255), primary_key=True),
        sa.Column("created_at", sa.String(64), nullable=False),
    )
    op.create_table(
        "contacts",
        sa.Column("owner", sa.String(64), sa.ForeignKey("users.name", ondelete="CASCADE"), primary_key=True),
        sa.Column("address", sa.String(255), primary_key=True),
        sa.Column("created_at", sa.String(64), nullable=False),
    )
    op.create_table(
        "used_pow",
        sa.Column("digest", sa.String(64), primary_key=True),
        sa.Column("expires", sa.Float(), nullable=False),
    )
    op.create_table(
        "recovery_challenges",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("name", sa.String(64), sa.ForeignKey("users.name", ondelete="CASCADE"), nullable=False),
        sa.Column("challenge", sa.LargeBinary(), nullable=False),
        sa.Column("server_sig", sa.LargeBinary(), nullable=False),
        sa.Column("expires", sa.Float(), nullable=False),
        sa.Column("used", sa.Integer(), nullable=False, server_default="0"),
    )
    op.create_table(
        "prekeys",
        sa.Column("name", sa.String(64), sa.ForeignKey("users.name", ondelete="CASCADE"), primary_key=True),
        sa.Column("key_id", sa.String(64), primary_key=True),
        sa.Column("kem_pub", sa.LargeBinary(), nullable=False),
        sa.Column("signature", sa.LargeBinary(), nullable=False),
        sa.Column("expires", sa.Float(), nullable=False),
        sa.Column("created_at", sa.Float(), nullable=False),
    )
    op.create_table(
        "server_meta",
        sa.Column("k", sa.String(64), primary_key=True),
        sa.Column("v", sa.Text(), nullable=False),
    )


def downgrade() -> None:
    for name in ("server_meta", "prekeys", "recovery_challenges", "used_pow", "contacts",
                 "blocks", "blobs", "block_refs", "mail_parts", "mailbox", "sessions", "users"):
        op.drop_table(name)
