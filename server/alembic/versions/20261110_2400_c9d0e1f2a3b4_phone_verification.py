"""1.1.0：找回密码改为邮箱/手机验证码，移除恢复码列。

Revision ID: 20261110_2400_c9d0e1f2a3b4
Revises: 20261110_2300_b8c9d0e1f2a3
Create Date: 2026-11-10 24:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261110_2400_c9d0e1f2a3b4"
down_revision: str | None = "20261110_2300_b8c9d0e1f2a3"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("users", schema=None) as batch_op:
        batch_op.add_column(sa.Column("phone", sa.String(length=32), nullable=True))
        batch_op.drop_column("recovery_code_hash")


def downgrade() -> None:
    with op.batch_alter_table("users", schema=None) as batch_op:
        batch_op.add_column(sa.Column("recovery_code_hash", sa.String(length=64), nullable=True))
        batch_op.drop_column("phone")
