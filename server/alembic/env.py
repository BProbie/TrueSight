"""Alembic 迁移环境。

要点
----
* 数据库地址优先取 ``alembic.ini`` / 命令行注入的 ``sqlalchemy.url``，
  这样测试可以指向临时库；未注入时回退到应用配置。
* ``render_as_batch=True``：让 SQLite 也能执行 ALTER TABLE 类迁移。
* 显式导入 :mod:`app.db.models`，保证 ``Base.metadata`` 上注册了全部表。
"""

from __future__ import annotations

import sys
from logging.config import fileConfig
from pathlib import Path

from alembic import context
from sqlalchemy import engine_from_config, pool

SERVER_ROOT = Path(__file__).resolve().parents[1]
if str(SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVER_ROOT))

import app.db.models  # noqa: E402,F401 - 导入即注册全部模型
from app.core.config import get_settings  # noqa: E402
from app.db.base import Base, StrEnumColumn  # noqa: E402

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def render_item(type_: str, obj: object, autogen_context: object) -> str | bool:
    """自定义类型的迁移渲染。

    ``StrEnumColumn`` 是自定义 ``TypeDecorator``，Alembic 无法自动生成其表达式；
    这里统一渲染为 ``StrEnumColumn(<EnumType>, length=N)`` 并补上所需 import。
    """
    if type_ == "type" and isinstance(obj, StrEnumColumn):
        enum_type = obj.enum_type
        autogen_context.imports.add("from app.db.base import StrEnumColumn")  # type: ignore[attr-defined]
        autogen_context.imports.add(  # type: ignore[attr-defined]
            f"from app.db.enums import {enum_type.__name__}"
        )
        length = getattr(obj, "length", 32)
        return f"StrEnumColumn({enum_type.__name__}, length={length})"
    return False


def _database_url() -> str:
    """优先使用外部注入的 URL，其次读取应用配置。"""
    injected = config.get_main_option("sqlalchemy.url")
    if injected:
        return injected
    return get_settings().resolved_database_url


def _ensure_sqlite_directory(url: str) -> None:
    """SQLite 需要目标目录已存在，否则连接直接失败。"""
    if not url.startswith("sqlite"):
        return
    _, _, raw_path = url.partition(":///")
    if raw_path and raw_path != ":memory:":
        Path(raw_path).parent.mkdir(parents=True, exist_ok=True)


def run_migrations_offline() -> None:
    """离线模式：只生成 SQL，不建立连接。"""
    context.configure(
        url=_database_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        render_as_batch=True,
        compare_type=True,
        render_item=render_item,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """在线模式：连接数据库并执行迁移。"""
    configuration = config.get_section(config.config_ini_section) or {}
    database_url = _database_url()
    _ensure_sqlite_directory(database_url)
    configuration["sqlalchemy.url"] = database_url

    connectable = engine_from_config(
        configuration,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            render_as_batch=True,
            compare_type=True,
            render_item=render_item,
        )
        with context.begin_transaction():
            context.run_migrations()
    connectable.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
