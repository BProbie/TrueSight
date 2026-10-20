"""ORM 基础设施：声明式基类、命名约定、通用列类型与时间戳混入。

关键决策
--------
* **不启用 SQLAlchemy 原生 Enum**：改用 :class:`StrEnumColumn`（``TypeDecorator``）
  把枚举以名字存入 ``String`` 列。原因是原生 ENUM 在 SQLite 上只是 CHECK
  约束、在 PostgreSQL 上需要 ``ALTER TYPE`` 才能扩值，对快速迭代不友好。
* **统一命名约定**：让 Alembic 自动生成的迁移脚本在 SQLite / PostgreSQL 上
  得到一致的索引与约束名。
* **时区统一 UTC**：所有 ``datetime`` 列以 UTC 写入（naive 存储，语义为 UTC），
  避免本地时区漂移导致的过期判断错误。
"""

from __future__ import annotations

import enum
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import DateTime, MetaData, String, TypeDecorator
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

#: 统一命名约定，保证跨数据库的索引/约束名可预测。
NAMING_CONVENTION: dict[str, str] = {
    "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class StrEnumColumn(TypeDecorator):
    """把任意 :class:`enum.Enum` 以成员名存入 ``String`` 列。

    选用 ``.name``（如 ``PENDING_REVIEW``）而非 ``.value``，是为了让库里读到的
    值在任何环境下都与代码常量一致；``.value`` 可能因本地化需求而变动。
    """

    impl = String
    cache_ok = True

    def __init__(self, enum_type: type[enum.Enum], *, length: int = 32, **kwargs: Any) -> None:
        self._enum_type = enum_type
        super().__init__(length=length, **kwargs)

    @property
    def enum_type(self) -> type[enum.Enum]:
        """暴露枚举类型，供 Alembic ``render_item`` 渲染迁移脚本。"""
        return self._enum_type

    @property
    def python_type(self) -> type[enum.Enum]:
        return self._enum_type

    def process_bind_param(self, value: Any, dialect: Any) -> str | None:
        if value is None:
            return None
        if isinstance(value, self._enum_type):
            return value.name
        return self._enum_type(value).name

    def process_result_value(self, value: Any, dialect: Any) -> enum.Enum | None:
        if value is None:
            return None
        if isinstance(value, self._enum_type):
            return value
        return self._enum_type[value]


class Base(DeclarativeBase):
    """全部 ORM 模型的基类。"""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


def utcnow() -> datetime:
    """当前 UTC 时间（不带时区信息，语义为 UTC）。"""
    return datetime.now(UTC).replace(tzinfo=None)


def str_enum(enum_type: type[enum.Enum], *, length: int = 32, **kwargs: Any) -> Mapped[Any]:
    """声明一个以枚举名落库的列。

    用法::

        kind: Mapped[AssetKind] = str_enum(AssetKind)
    """
    return mapped_column(StrEnumColumn(enum_type, length=length), **kwargs)


class TimestampMixin:
    """创建/更新时间戳。"""

    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=utcnow, nullable=False, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=utcnow, onupdate=utcnow, nullable=False
    )
