"""1.1.0：用户头像与一次性恢复码。

两列都可空，旧库可由 ``create_all`` 的自动补列升级；Alembic 用于新环境与
需要显式版本管理的部署。

Revision ID: 20261110_2300_b8c9d0e1f2a3
Revises: 20261110_2200_a7b8c9d0e1f2
Create Date: 2026-11-10 23:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261110_2300_b8c9d0e1f2a3"
down_revision: str | None = "20261110_2200_a7b8c9d0e1f2"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("users", schema=None) as batch_op:
        batch_op.add_column(sa.Column("avatar", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("recovery_code_hash", sa.String(length=64), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("users", schema=None) as batch_op:
        batch_op.drop_column("recovery_code_hash")
        batch_op.drop_column("avatar")
