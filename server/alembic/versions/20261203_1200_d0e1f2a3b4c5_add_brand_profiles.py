"""新增品牌身份基线表（brand_profiles）。

为什么需要它
------------
引擎此前只能判断“页面里有没有品牌词”，无法判断“是否复制了品牌身份”。
新增该表后，可以为每个受保护资产生成一份官方基线（模板、资源、图标哈希），
检测时与候选页面做身份证据比对。

Revision ID: 20261203_1200_d0e1f2a3b4c5
Revises: 20261110_2400_c9d0e1f2a3b4
Create Date: 2026-12-03 12:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261203_1200_d0e1f2a3b4c5"
down_revision: str | None = "20261110_2400_c9d0e1f2a3b4"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "brand_profiles",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("domain", sa.String(length=255), nullable=False),
        sa.Column("source_url", sa.String(length=1024), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("captured_at", sa.DateTime(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_brand_profiles_domain", "brand_profiles", ["domain"], unique=True)
    op.create_index("ix_brand_profiles_created_at", "brand_profiles", ["created_at"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_brand_profiles_created_at", table_name="brand_profiles")
    op.drop_index("ix_brand_profiles_domain", table_name="brand_profiles")
    op.drop_table("brand_profiles")
