"""二期：套餐、权益版本、订阅与租户覆盖。

设计要点见 ``app/services/plans.py``：订阅是否生效完全由时间判定，
权益变更以「版本 + 生效时间」追加，历史可追溯、未来可预约。

Revision ID: 20261110_2100_f6a7b8c9d0e1
Revises: 20261110_2000_e5f6a7b8c9d0
Create Date: 2026-11-10 21:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261110_2100_f6a7b8c9d0e1"
down_revision: str | None = "20261110_2000_e5f6a7b8c9d0"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "plans",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("code", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=64), nullable=False),
        sa.Column("level", sa.Integer(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("sort_order", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_plans"),
    )
    op.create_index("ix_plans_code", "plans", ["code"], unique=True)
    op.create_index("ix_plans_level", "plans", ["level"], unique=False)
    op.create_index("ix_plans_enabled", "plans", ["enabled"], unique=False)
    op.create_index("ix_plans_created_at", "plans", ["created_at"], unique=False)

    op.create_table(
        "plan_versions",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("plan_code", sa.String(length=32), nullable=False),
        sa.Column("quota_assets", sa.Integer(), nullable=False),
        sa.Column("features", sa.JSON(), nullable=False),
        sa.Column("effective_from", sa.DateTime(), nullable=False),
        sa.Column("created_by", sa.String(length=64), nullable=False),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_plan_versions"),
        sa.UniqueConstraint(
            "plan_code", "effective_from", name="uq_plan_versions_code_effective"
        ),
    )
    op.create_index("ix_plan_versions_plan_code", "plan_versions", ["plan_code"], unique=False)
    op.create_index(
        "ix_plan_versions_effective_from", "plan_versions", ["effective_from"], unique=False
    )
    op.create_index(
        "ix_plan_versions_code_effective",
        "plan_versions",
        ["plan_code", "effective_from"],
        unique=False,
    )
    op.create_index("ix_plan_versions_created_at", "plan_versions", ["created_at"], unique=False)

    op.create_table(
        "subscriptions",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("tenant_id", sa.Integer(), nullable=False),
        sa.Column("plan_code", sa.String(length=32), nullable=False),
        sa.Column("starts_at", sa.DateTime(), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
        sa.Column("cancelled_at", sa.DateTime(), nullable=True),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("created_by", sa.String(length=64), nullable=False),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_subscriptions_tenant_id_tenants",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_subscriptions"),
    )
    op.create_index("ix_subscriptions_tenant_id", "subscriptions", ["tenant_id"], unique=False)
    op.create_index("ix_subscriptions_plan_code", "subscriptions", ["plan_code"], unique=False)
    op.create_index("ix_subscriptions_expires_at", "subscriptions", ["expires_at"], unique=False)
    op.create_index("ix_subscriptions_created_at", "subscriptions", ["created_at"], unique=False)
    op.create_index(
        "ix_subscriptions_tenant_expires",
        "subscriptions",
        ["tenant_id", "expires_at"],
        unique=False,
    )

    op.create_table(
        "tenant_overrides",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("tenant_id", sa.Integer(), nullable=False),
        sa.Column("key", sa.String(length=64), nullable=False),
        sa.Column("value", sa.JSON(), nullable=False),
        sa.Column("effective_from", sa.DateTime(), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=True),
        sa.Column("created_by", sa.String(length=64), nullable=False),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name="fk_tenant_overrides_tenant_id_tenants",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_tenant_overrides"),
        sa.UniqueConstraint(
            "tenant_id",
            "key",
            "effective_from",
            name="uq_tenant_overrides_tenant_key_effective",
        ),
    )
    op.create_index(
        "ix_tenant_overrides_tenant_id", "tenant_overrides", ["tenant_id"], unique=False
    )
    op.create_index(
        "ix_tenant_overrides_created_at", "tenant_overrides", ["created_at"], unique=False
    )
    op.create_index(
        "ix_tenant_overrides_lookup",
        "tenant_overrides",
        ["tenant_id", "key", "effective_from"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_tenant_overrides_lookup", table_name="tenant_overrides")
    op.drop_index("ix_tenant_overrides_created_at", table_name="tenant_overrides")
    op.drop_index("ix_tenant_overrides_tenant_id", table_name="tenant_overrides")
    op.drop_table("tenant_overrides")

    op.drop_index("ix_subscriptions_tenant_expires", table_name="subscriptions")
    op.drop_index("ix_subscriptions_created_at", table_name="subscriptions")
    op.drop_index("ix_subscriptions_expires_at", table_name="subscriptions")
    op.drop_index("ix_subscriptions_plan_code", table_name="subscriptions")
    op.drop_index("ix_subscriptions_tenant_id", table_name="subscriptions")
    op.drop_table("subscriptions")

    op.drop_index("ix_plan_versions_created_at", table_name="plan_versions")
    op.drop_index("ix_plan_versions_code_effective", table_name="plan_versions")
    op.drop_index("ix_plan_versions_effective_from", table_name="plan_versions")
    op.drop_index("ix_plan_versions_plan_code", table_name="plan_versions")
    op.drop_table("plan_versions")

    op.drop_index("ix_plans_created_at", table_name="plans")
    op.drop_index("ix_plans_enabled", table_name="plans")
    op.drop_index("ix_plans_level", table_name="plans")
    op.drop_index("ix_plans_code", table_name="plans")
    op.drop_table("plans")
