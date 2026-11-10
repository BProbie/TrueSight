"""二期：命中「确定处理」字段与对外开放 API 客户端表。

为什么需要它们
--------------
* ``findings`` 增加处理状态：确认仿冒是结论，「已处理」是结论之上的动作标记，
  两者分开存，避免破坏既有状态机、清空保留规则与筛选。
* ``api_clients`` 存对外情报 Key 的 SHA-256 与作用域，明文只在创建时返回一次。

Revision ID: 20261110_1900_d4e5f6a7b8c9
Revises: 20261021_1200_c0a1b2c3d4e5
Create Date: 2026-11-10 19:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261110_1900_d4e5f6a7b8c9"
down_revision: str | None = "20261021_1200_c0a1b2c3d4e5"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("findings", schema=None) as batch_op:
        batch_op.add_column(sa.Column("processing_state", sa.String(length=16), nullable=True))
        batch_op.add_column(sa.Column("processed_at", sa.DateTime(), nullable=True))
        batch_op.add_column(sa.Column("processed_by", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("processing_trace", sa.JSON(), nullable=True))
        batch_op.create_index(
            "ix_findings_processing_state", ["processing_state"], unique=False
        )

    op.create_table(
        "api_clients",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=64), nullable=False),
        sa.Column("key_hash", sa.String(length=64), nullable=False),
        sa.Column("key_prefix", sa.String(length=16), nullable=False),
        sa.Column("scopes", sa.JSON(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("rate_limit_per_minute", sa.Integer(), nullable=False),
        sa.Column("last_used_at", sa.DateTime(), nullable=True),
        sa.Column("notes", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_api_clients"),
        sa.UniqueConstraint("name", name="uq_api_clients_name"),
    )
    op.create_index("ix_api_clients_key_hash", "api_clients", ["key_hash"], unique=True)
    op.create_index("ix_api_clients_enabled", "api_clients", ["enabled"], unique=False)
    op.create_index("ix_api_clients_created_at", "api_clients", ["created_at"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_api_clients_created_at", table_name="api_clients")
    op.drop_index("ix_api_clients_enabled", table_name="api_clients")
    op.drop_index("ix_api_clients_key_hash", table_name="api_clients")
    op.drop_table("api_clients")

    with op.batch_alter_table("findings", schema=None) as batch_op:
        batch_op.drop_index("ix_findings_processing_state")
        batch_op.drop_column("processing_trace")
        batch_op.drop_column("processed_by")
        batch_op.drop_column("processed_at")
        batch_op.drop_column("processing_state")
