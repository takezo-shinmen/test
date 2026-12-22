"""blob uploader accounting

Revision ID: 0002_blob_uploader
Revises: 0001_initial
Create Date: 2026-12-22
"""
from alembic import op
import sqlalchemy as sa

revision = "0002_blob_uploader"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("blobs", sa.Column("uploader_key", sa.String(64), nullable=True))
    op.create_index("idx_blobs_uploader_created", "blobs", ["uploader_key", "created_at"])


def downgrade() -> None:
    op.drop_index("idx_blobs_uploader_created", table_name="blobs")
    op.drop_column("blobs", "uploader_key")
