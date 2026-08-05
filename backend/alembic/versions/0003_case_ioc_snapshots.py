"""add snapshot fields to case_iocs

Revision ID: 0003_case_ioc_snapshots
Revises: 0002_case_tags
Create Date: 2026-07-31

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_case_ioc_snapshots"
down_revision: str | None = "0002_case_tags"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("case_iocs", sa.Column("snapshot_score", sa.Integer(), nullable=True))
    op.add_column(
        "case_iocs", sa.Column("snapshot_verdict", sa.String(length=32), nullable=True)
    )
    op.add_column("case_iocs", sa.Column("snapshot_explanation", sa.Text(), nullable=True))
    op.add_column("case_iocs", sa.Column("added_by", sa.Integer(), nullable=True))
    op.create_foreign_key(
        "fk_case_iocs_added_by_users",
        "case_iocs",
        "users",
        ["added_by"],
        ["id"],
        ondelete="SET NULL",
    )


def downgrade() -> None:
    op.drop_constraint("fk_case_iocs_added_by_users", "case_iocs", type_="foreignkey")
    op.drop_column("case_iocs", "added_by")
    op.drop_column("case_iocs", "snapshot_explanation")
    op.drop_column("case_iocs", "snapshot_verdict")
    op.drop_column("case_iocs", "snapshot_score")
