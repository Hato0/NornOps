"""add executable knowledge base entries

Revision ID: 0005_executable_kb
Revises: 0004_case_notes
Create Date: 2026-07-31

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005_executable_kb"
down_revision: str | None = "0004_case_notes"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "executable_kb_entries",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("filename", sa.String(length=255), nullable=False),
        sa.Column("canonical_paths", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("os", sa.String(length=16), nullable=False),
        sa.Column("product_name", sa.String(length=255), nullable=True),
        sa.Column("vendor", sa.String(length=255), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("expected_signer", sa.Text(), nullable=True),
        sa.Column("known_misuse_notes", sa.Text(), nullable=True),
        sa.Column("tags", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("os", "filename", name="uq_executable_kb_os_filename"),
    )
    op.create_index("ix_executable_kb_entries_filename", "executable_kb_entries", ["filename"])
    op.create_index("ix_executable_kb_entries_os", "executable_kb_entries", ["os"])


def downgrade() -> None:
    op.drop_index("ix_executable_kb_entries_os", table_name="executable_kb_entries")
    op.drop_index("ix_executable_kb_entries_filename", table_name="executable_kb_entries")
    op.drop_table("executable_kb_entries")