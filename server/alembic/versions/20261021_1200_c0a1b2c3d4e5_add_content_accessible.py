"""findings 增加 content_accessible（页面内容是否可访问）。

为什么需要它
------------
「页面抓取失败」既可能是站点不可达，也可能是 robots 拒绝、4xx、SSL 失败。
只靠一条失败说明无法区分；新增该字段后可筛选「能取得页面内容 / 不能」，
也避免把可访问但抓取失败的站点与完全不可达的站点混为一谈。

Revision ID: 20261021_1200_c0a1b2c3d4e5
Revises: 7bb72e6d4f87
Create Date: 2026-10-21 12:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261021_1200_c0a1b2c3d4e5"
down_revision: str | None = "7bb72e6d4f87"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("findings", schema=None) as batch_op:
        batch_op.add_column(sa.Column("content_accessible", sa.Boolean(), nullable=True))
        batch_op.create_index(
            "ix_findings_content_accessible", ["content_accessible"], unique=False
        )


def downgrade() -> None:
    with op.batch_alter_table("findings", schema=None) as batch_op:
        batch_op.drop_index("ix_findings_content_accessible")
        batch_op.drop_column("content_accessible")
