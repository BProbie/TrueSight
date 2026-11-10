"""二期：平台公告表（A 端发布、B 端按生效时间读取）。

Revision ID: 20261110_2200_a7b8c9d0e1f2
Revises: 20261110_2100_f6a7b8c9d0e1
Create Date: 2026-11-10 22:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261110_2200_a7b8c9d0e1f2"
down_revision: str | None = "20261110_2100_f6a7b8c9d0e1"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "announcements",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("audience", sa.String(length=32), nullable=False),
        sa.Column("tenant_id", sa.Integer(), nullable=True),
        sa.Column("effective_from", sa.DateTime(), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=True),
        sa.Column("published", sa.Boolean(), nullable=False),
        sa.Column("created_by", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_announcements_tenant_id_tenants",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_announcements"),
    )
    op.create_index("ix_announcements_kind", "announcements", ["kind"], unique=False)
    op.create_index("ix_announcements_tenant_id", "announcements", ["tenant_id"], unique=False)
    op.create_index(
        "ix_announcements_effective_from", "announcements", ["effective_from"], unique=False
    )
    op.create_index("ix_announcements_created_at", "announcements", ["created_at"], unique=False)
    op.create_index(
        "ix_announcements_effective",
        "announcements",
        ["published", "effective_from"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_announcements_effective", table_name="announcements")
    op.drop_index("ix_announcements_created_at", table_name="announcements")
    op.drop_index("ix_announcements_effective_from", table_name="announcements")
    op.drop_index("ix_announcements_tenant_id", table_name="announcements")
    op.drop_index("ix_announcements_kind", table_name="announcements")
    op.drop_table("announcements")
