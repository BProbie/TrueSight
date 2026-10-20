"""迁移脚本与 ORM 模型的一致性校验。

这是「企业级」项目里最容易被忽略、代价又最高的一类问题：
模型改了、迁移忘了改，导致新环境建不出正确的表。
"""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config as AlembicConfig
from app.core.config import SERVER_ROOT
from app.db.base import Base
from sqlalchemy import create_engine, inspect

#: Alembic 自己维护的版本表，不属于业务表。
ALEMBIC_BOOKKEEPING = {"alembic_version"}


def _alembic_config(database_url: str) -> AlembicConfig:
    config = AlembicConfig(str(SERVER_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(SERVER_ROOT / "alembic"))
    config.set_main_option("sqlalchemy.url", database_url)
    return config


def _table_names(database_url: str) -> set[str]:
    engine = create_engine(database_url)
    try:
        return set(inspect(engine).get_table_names()) - ALEMBIC_BOOKKEEPING
    finally:
        engine.dispose()


def _sqlite_url(directory: Path, name: str) -> str:
    return f"sqlite+pysqlite:///{(directory / name).as_posix()}"


def test_migrations_create_exactly_the_orm_tables(tmp_path: Path) -> None:
    database_url = _sqlite_url(tmp_path, "upgrade.db")

    command.upgrade(_alembic_config(database_url), "head")

    assert _table_names(database_url) == set(Base.metadata.tables)


def test_migrations_are_reversible(tmp_path: Path) -> None:
    database_url = _sqlite_url(tmp_path, "downgrade.db")
    config = _alembic_config(database_url)

    command.upgrade(config, "head")
    assert _table_names(database_url)

    command.downgrade(config, "base")
    assert _table_names(database_url) == set()


def test_create_all_matches_migrated_schema(tmp_path: Path) -> None:
    """ORM 建表结果必须与迁移结果同名同数，避免两条路径分叉。"""
    migrated_url = _sqlite_url(tmp_path, "migrated.db")
    command.upgrade(_alembic_config(migrated_url), "head")

    orm_url = _sqlite_url(tmp_path, "orm.db")
    engine = create_engine(orm_url)
    try:
        Base.metadata.create_all(engine)
    finally:
        engine.dispose()

    assert _table_names(orm_url) == _table_names(migrated_url)


def test_every_table_has_a_primary_key(tmp_path: Path) -> None:
    """所有业务表都必须有主键，否则无法安全更新/删除。"""
    database_url = _sqlite_url(tmp_path, "pk.db")
    command.upgrade(_alembic_config(database_url), "head")

    engine = create_engine(database_url)
    try:
        inspector = inspect(engine)
        for table in inspector.get_table_names():
            if table in ALEMBIC_BOOKKEEPING:
                continue
            assert inspector.get_pk_constraint(table)["constrained_columns"], table
    finally:
        engine.dispose()
