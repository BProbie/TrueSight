"""数据库会话管理。

提供：
* :func:`create_engine_from_settings` —— 按配置建引擎（SQLite 自动开启外键与 WAL）。
* :func:`session_scope` —— 事务边界清晰、自动回滚的上下文管理器。
* :class:`Database` —— 把引擎与会话工厂聚合为可注入对象，便于测试替换。
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings
from app.core.errors import StorageError, TrueSightError
from app.core.logging import get_logger
from app.db.base import Base

logger = get_logger(__name__)


def _enable_sqlite_pragmas(engine: Engine) -> None:
    """为 SQLite 连接开启外键约束与 WAL，使其行为更接近生产数据库。"""

    @event.listens_for(engine, "connect")
    def _on_connect(dbapi_connection: Any, _record: Any) -> None:  # pragma: no cover - 由驱动回调
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.execute("PRAGMA busy_timeout=5000")
        finally:
            cursor.close()


def create_engine_from_settings(settings: Settings, **overrides: Any) -> Engine:
    """按配置创建数据库引擎。

    * SQLite：确保父目录存在，并注入 PRAGMA。
    * 其他数据库：直接透传 URL（不做任何隐式连接尝试）。
    """
    url = settings.resolved_database_url
    params: dict[str, Any] = {"future": True, "pool_pre_ping": True}

    if url.startswith("sqlite"):
        # 从 URL 中解析出文件路径，保证父目录存在。
        _, _, raw_path = url.partition(":///")
        if raw_path == ":memory:":
            # 内存库必须共用同一条连接，否则每个会话都会看到一张空表。
            params["poolclass"] = StaticPool
        elif raw_path:
            Path(raw_path).parent.mkdir(parents=True, exist_ok=True)
        params["connect_args"] = {"check_same_thread": False}
    else:
        params["pool_recycle"] = 1800

    params.update(overrides)
    engine = create_engine(url, **params)
    if url.startswith("sqlite"):
        _enable_sqlite_pragmas(engine)
    return engine


class Database:
    """引擎 + 会话工厂的聚合体。"""

    def __init__(self, engine: Engine) -> None:
        self.engine = engine
        self._session_factory = sessionmaker(
            bind=engine,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
            future=True,
        )

    @classmethod
    def from_settings(cls, settings: Settings, **overrides: Any) -> Database:
        return cls(create_engine_from_settings(settings, **overrides))

    def create_all(self) -> None:
        """按 ORM 模型建表（开发与测试使用；生产走 Alembic）。"""
        logger.info("创建数据库表结构")
        Base.metadata.create_all(self.engine)

    def drop_all(self) -> None:
        """删除全部表（仅测试使用）。"""
        Base.metadata.drop_all(self.engine)

    def session(self) -> Session:
        """新建一个会话（调用方负责关闭）。"""
        return self._session_factory()

    @contextmanager
    def session_scope(self) -> Iterator[Session]:
        """事务上下文：正常提交，异常回滚。

        错误归一化规则（``TrueSightError`` 原样抛出，其余包成 :class:`StorageError`）
        很关键：把所有异常统一包成存储错误，会把「重复项」「记录不存在」这类
        业务语义抹掉，API 层就再也没法把它们映射成 409 / 404。因此只对**非**项目
        异常做包装，其余一律保留原始类型。
        """
        session = self._session_factory()
        try:
            yield session
            session.commit()
        except TrueSightError:
            session.rollback()
            raise
        except Exception as exc:
            session.rollback()
            raise StorageError("数据库操作失败", cause=exc) from exc
        finally:
            session.close()

    def dispose(self) -> None:
        """释放连接池。"""
        self.engine.dispose()
