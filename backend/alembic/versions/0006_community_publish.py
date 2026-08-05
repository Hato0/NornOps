"""extend community_iocs with publisher attribution and snapshots

Revision ID: 0006_community_publish
Revises: 0005_executable_kb
Create Date: 2026-08-04

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0006_community_publish"
down_revision: str | None = "0005_executable_kb"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "community_iocs",
        sa.Column("published_by_user_id", sa.Integer(), nullable=True),
    )
    op.add_column(
        "community_iocs",
        sa.Column("published_by_org_id", sa.Integer(), nullable=True),
    )
    op.add_column(
        "community_iocs",
        sa.Column(
            "tags",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
    )
    op.add_column("community_iocs", sa.Column("snapshot_score", sa.Integer(), nullable=True))
    op.add_column(
        "community_iocs",
        sa.Column("snapshot_verdict", sa.String(length=32), nullable=True),
    )
    op.create_foreign_key(
        "fk_community_iocs_published_by_user_id",
        "community_iocs",
        "users",
        ["published_by_user_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_foreign_key(
        "fk_community_iocs_published_by_org_id",
        "community_iocs",
        "organizations",
        ["published_by_org_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index(
        "ix_community_iocs_published_by_user_id",
        "community_iocs",
        ["published_by_user_id"],
    )
    op.create_index(
        "ix_community_iocs_published_by_org_id",
        "community_iocs",
        ["published_by_org_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_community_iocs_published_by_org_id", table_name="community_iocs")
    op.drop_index("ix_community_iocs_published_by_user_id", table_name="community_iocs")
    op.drop_constraint("fk_community_iocs_published_by_org_id", "community_iocs", type_="foreignkey")
    op.drop_constraint("fk_community_iocs_published_by_user_id", "community_iocs", type_="foreignkey")
    op.drop_column("community_iocs", "snapshot_verdict")
    op.drop_column("community_iocs", "snapshot_score")
    op.drop_column("community_iocs", "tags")
    op.drop_column("community_iocs", "published_by_org_id")
    op.drop_column("community_iocs", "published_by_user_id")
