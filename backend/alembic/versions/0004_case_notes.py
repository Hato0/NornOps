"""attach notes to case IOCs

Revision ID: 0004_case_notes
Revises: 0003_case_ioc_snapshots
Create Date: 2026-07-31

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004_case_notes"
down_revision: str | None = "0003_case_ioc_snapshots"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "notes",
        sa.Column("case_ioc_id", sa.Integer(), nullable=True),
    )
    op.create_foreign_key(
        "fk_notes_case_ioc_id_case_iocs",
        "notes",
        "case_iocs",
        ["case_ioc_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index("ix_notes_case_ioc_id", "notes", ["case_ioc_id"])


def downgrade() -> None:
    op.drop_index("ix_notes_case_ioc_id", table_name="notes")
    op.drop_constraint("fk_notes_case_ioc_id_case_iocs", "notes", type_="foreignkey")
    op.drop_column("notes", "case_ioc_id")