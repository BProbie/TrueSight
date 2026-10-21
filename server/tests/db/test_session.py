"""``app.db.session`` 的单元测试：引擎构建、PRAGMA、事务边界与错误归一化。"""

from __future__ import annotations

from pathlib import Path

import pytest
from app.core.config import Settings
from app.core.errors import ConflictError, StorageError
from app.db.models import Finding, ProtectedAsset
from app.db.session import Database, create_engine_from_settings
from sqlalchemy import select, text
from sqlalchemy.exc import SQLAlchemyError


def test_engine_created_for_sqlite_file_creates_parent_dir(tmp_path: Path) -> None:
    target = tmp_path / "nested" / "deep" / "truesight.db"
    settings = Settings(
        _env_file=None,
        database_url=f"sqlite+pysqlite:///{target.as_posix()}",
    )
    engine = create_engine_from_settings(settings)
    try:
        assert target.parent.is_dir()
    finally:
        engine.dispose()


def test_sqlite_pragmas_are_applied(tmp_path: Path) -> None:
    settings = Settings(_env_file=None, database_url="sqlite+pysqlite:///:memory:")
    engine = create_engine_from_settings(settings)
    try:
        with engine.connect() as connection:
            assert connection.execute(text("PRAGMA foreign_keys")).scalar() == 1
    finally:
        engine.dispose()


def test_dataset_uses_settings_database_url(settings: Settings) -> None:
    database = Database.from_settings(settings)
    try:
        assert "sqlite" in str(database.engine.url)
    finally:
        database.dispose()


def test_session_scope_commits(database: Database) -> None:
    with database.session_scope() as db_session:
        db_session.add(ProtectedAsset(value="commit.example"))
    with database.session_scope() as db_session:
        assert db_session.query(ProtectedAsset).count() == 1


def test_session_scope_rolls_back_and_wraps_errors(database: Database) -> None:
    with pytest.raises(StorageError) as excinfo, database.session_scope() as db_session:
        db_session.add(ProtectedAsset(value="rollback.example"))
        db_session.flush()
        raise SQLAlchemyError("模拟数据库故障")

    assert excinfo.value.code.value == "storage_error"
    assert excinfo.value.__cause__ is not None
    # 事务已回滚：数据不应落库
    with database.session_scope() as db_session:
        assert db_session.query(ProtectedAsset).count() == 0


def test_session_scope_does_not_double_wrap_storage_error(database: Database) -> None:
    original = StorageError("already normalized")
    with pytest.raises(StorageError) as excinfo, database.session_scope():
        raise original
    assert excinfo.value is original


def test_session_scope_keeps_business_error_types(database: Database) -> None:
    """业务错误（冲突 / 不存在 / 非法输入）必须保留原类型，否则 API 无法映射状态码。"""
    with pytest.raises(ConflictError) as excinfo, database.session_scope() as db_session:
        db_session.add(ProtectedAsset(value="conflict.example"))
        db_session.flush()
        raise ConflictError("重复项")

    assert excinfo.value.code.value == "conflict"
    # 事务已回滚
    with database.session_scope() as db_session:
        assert db_session.query(ProtectedAsset).count() == 0


def test_create_all_and_drop_all(tmp_path: Path) -> None:
    settings = Settings(
        _env_file=None,
        database_url=f"sqlite+pysqlite:///{(tmp_path / 'x.db').as_posix()}",
    )
    database = Database.from_settings(settings)
    try:
        database.create_all()
        database.drop_all()
    finally:
        database.dispose()


def test_create_all_backfills_new_nullable_column_on_existing_database(tmp_path: Path) -> None:
    """旧库升级：``create_all`` 必须补齐新增列，否则查询会报 no such column。

    这正是线上「每次扫描都失败 + 数据存储异常」的根因：``create_all`` 只建表、
    不改表，新增字段会让所有 SELECT 直接失败并被归一化成 StorageError。
    """
    target = tmp_path / "old.db"
    settings = Settings(
        _env_file=None,
        database_url=f"sqlite+pysqlite:///{target.as_posix()}",
    )
    database = Database.from_settings(settings)
    try:
        database.create_all()
        # 还原成升级前的旧表：先删索引，再删列（SQLite 不允许删被索引的列）。
        with database.engine.begin() as connection:
            connection.execute(text("DROP INDEX ix_findings_content_accessible"))
            connection.execute(text("ALTER TABLE findings DROP COLUMN content_accessible"))

        database.create_all()  # 模拟重启：自动补齐
        database.create_all()  # 幂等：重复启动不报错

        with database.engine.connect() as connection:
            columns = {row[1] for row in connection.execute(text("PRAGMA table_info(findings)"))}
            indexes = {row[1] for row in connection.execute(text("PRAGMA index_list(findings)"))}
        assert "content_accessible" in columns
        assert "ix_findings_content_accessible" in indexes

        # 补列之后命中查询恢复正常（不再抛 StorageError）。
        with database.session_scope() as session:
            assert session.execute(select(Finding)).scalars().all() == []
    finally:
        database.dispose()


def test_session_returns_usable_session(database: Database) -> None:
    db_session = database.session()
    try:
        db_session.add(ProtectedAsset(value="direct.example"))
        db_session.commit()
        assert db_session.query(ProtectedAsset).count() == 1
    finally:
        db_session.close()
