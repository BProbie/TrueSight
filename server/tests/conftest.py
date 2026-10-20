"""测试全局夹具。

约定
----
* 所有测试默认使用**内存 SQLite**，零文件残留、零网络。
* 每个测试独立获得一份全新的表结构，测试之间互不影响。
* 统一提供 :func:`settings` 夹具，避免各测试自行拼装配置导致行为漂移。
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from app.core.config import Settings, reset_settings_cache
from app.db.session import Database
from sqlalchemy.orm import Session


@pytest.fixture(autouse=True)
def _reset_settings_singleton() -> Iterator[None]:
    """保证每个测试前后配置单例都是干净的。"""
    reset_settings_cache()
    yield
    reset_settings_cache()


@pytest.fixture()
def settings(tmp_path: Path) -> Settings:
    """默认测试配置：内存库 + 临时数据目录 + 固定主密钥。

    ``frontend_dir`` 一并指向临时目录：测试绝不该挂载仓库里真实的前端产物，
    否则「未找到页面应返回 404」这类断言会被静态文件挂载悄悄改写。
    """
    return Settings(
        _env_file=None,
        secret_key="unit-test-master-key",
        data_dir=tmp_path,
        frontend_dir=tmp_path,
        database_url="sqlite+pysqlite:///:memory:",
    )


@pytest.fixture()
def database(settings: Settings) -> Iterator[Database]:
    """建好表结构的数据库对象。"""
    db = Database.from_settings(settings)
    db.create_all()
    try:
        yield db
    finally:
        db.dispose()


@pytest.fixture()
def session(database: Database) -> Iterator[Session]:
    """一个干净的会话；结束时回滚并关闭，避免测试之间互相污染。

    需要持久化的测试自行调用 ``session.commit()``。
    """
    db_session = database.session()
    try:
        yield db_session
    finally:
        db_session.rollback()
        db_session.close()
