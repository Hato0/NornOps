"""add tags to cases

Revision ID: 0002_case_tags
Revises: 0001_init
Create Date: 2026-07-30

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002_case_tags"
down_revision: str | None = "0001_init"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "cases",
        sa.Column(
            "tags",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default="[]",
        ),
    )
    # Drop the server default now that existing rows are backfilled; the app
    # supplies the value on insert.
    op.alter_column("cases", "tags", server_default=None)


def downgrade() -> None:
    op.drop_column("cases", "tags")
