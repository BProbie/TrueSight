"""租户运行视图与注册表。

为什么需要单独一层
------------------
账号服务关心的是「能不能登录」，而业务服务关心的是「这个租户现在能用什么」：
套餐、到期时间、会话上限、资产配额（模块 8）等。把这些读模型集中到
:class:`TenantRuntime`，可以避免每个服务各自拼 SQL，也避免把 ORM 实体
带出事务（延迟加载失败、意外写回）。

缓存策略
--------
租户信息读多写少，但「停用」必须尽快生效。因此缓存 TTL 很短（默认 15 秒），
并且任何管理端修改都必须显式调用 :meth:`TenantRegistry.invalidate`。
认证路径（:class:`~app.services.accounts.AccountService`）不经过缓存，
直接读库，保证停用/停服对登录与会话校验立即生效。
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import select

from app.core.errors import NotFoundError
from app.db.base import utcnow
from app.db.enums import TenantStatus
from app.db.models import Tenant
from app.db.session import Database

#: 默认租户标识（与账号服务保持一致，避免两处各写一份常量）。
DEFAULT_TENANT_SLUG = "default"

#: 缓存有效期（秒）。故意很短：停用租户不能因为缓存而长期不生效。
DEFAULT_CACHE_TTL = 15.0


@dataclass(frozen=True, slots=True)
class TenantRuntime:
    """租户的运行期快照（只读值对象）。"""

    id: int
    slug: str
    name: str
    status: TenantStatus
    plan_code: str
    plan_expires_at: datetime | None
    max_sessions: int | None
    notes: str = ""

    @property
    def is_active(self) -> bool:
        """租户当前是否可提供服务（停用即不可用）。"""
        return self.status is TenantStatus.ACTIVE

    @property
    def plan_expired(self) -> bool:
        """套餐是否已过期（不影响登录，但会影响权益判定）。"""
        if self.plan_expires_at is None:
            return False
        return self.plan_expires_at <= utcnow()

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "slug": self.slug,
            "name": self.name,
            "status": self.status.value,
            "plan_code": self.plan_code,
            "plan_expires_at": (
                self.plan_expires_at.isoformat() + "Z" if self.plan_expires_at else None
            ),
            "max_sessions": self.max_sessions,
            "notes": self.notes,
        }


class TenantRegistry:
    """按 ID / slug 读取租户，并提供短 TTL 缓存。"""

    def __init__(
        self,
        *,
        database: Database,
        clock: Callable[[], float] = time.monotonic,
        cache_ttl_seconds: float = DEFAULT_CACHE_TTL,
    ) -> None:
        self._database = database
        self._clock = clock
        self._ttl = cache_ttl_seconds
        self._by_id: dict[int, tuple[float, TenantRuntime]] = {}
        self._by_slug: dict[str, tuple[float, TenantRuntime]] = {}
        self._lock = threading.Lock()

    # -- 读取 -------------------------------------------------------------

    def get(self, tenant_id: int, *, refresh: bool = False) -> TenantRuntime | None:
        with self._lock:
            cached = self._by_id.get(tenant_id)
            if not refresh and cached is not None and self._fresh(cached[0]):
                return cached[1]

        with self._database.session_scope() as session:
            tenant = session.get(Tenant, tenant_id)
            runtime = _to_runtime(tenant) if tenant is not None else None
        if runtime is not None:
            self._store(runtime)
        return runtime

    def by_slug(self, slug: str, *, refresh: bool = False) -> TenantRuntime | None:
        normalized = (slug or "").strip().lower()
        with self._lock:
            cached = self._by_slug.get(normalized)
            if not refresh and cached is not None and self._fresh(cached[0]):
                return cached[1]

        with self._database.session_scope() as session:
            tenant = session.scalars(select(Tenant).where(Tenant.slug == normalized)).first()
            runtime = _to_runtime(tenant) if tenant is not None else None
        if runtime is not None:
            self._store(runtime)
        return runtime

    def require(self, tenant_id: int) -> TenantRuntime:
        """取租户，不存在时抛 :class:`NotFoundError`。"""
        runtime = self.get(tenant_id)
        if runtime is None:
            raise NotFoundError("租户不存在")
        return runtime

    def default(self) -> TenantRuntime:
        runtime = self.by_slug(DEFAULT_TENANT_SLUG)
        if runtime is None:
            raise NotFoundError("默认租户尚未创建")
        return runtime

    def list_all(self) -> list[TenantRuntime]:
        """全量租户列表（A 端使用；不走缓存，保证管理视图实时）。"""
        with self._database.session_scope() as session:
            tenants = list(session.scalars(select(Tenant).order_by(Tenant.id.asc())))
            return [_to_runtime(tenant) for tenant in tenants]

    # -- 失效 -------------------------------------------------------------

    def invalidate(self, tenant_id: int | None = None) -> None:
        """清空缓存（``tenant_id`` 为空时全部清空）。"""
        with self._lock:
            if tenant_id is None:
                self._by_id.clear()
                self._by_slug.clear()
                return
            runtime = self._by_id.pop(tenant_id, None)
            if runtime is not None:
                self._by_slug.pop(runtime[1].slug, None)

    # -- 内部 -------------------------------------------------------------

    def _fresh(self, fetched_at: float) -> bool:
        return (self._clock() - fetched_at) < self._ttl

    def _store(self, runtime: TenantRuntime) -> None:
        now = self._clock()
        with self._lock:
            self._by_id[runtime.id] = (now, runtime)
            self._by_slug[runtime.slug] = (now, runtime)


def _to_runtime(tenant: Tenant) -> TenantRuntime:
    return TenantRuntime(
        id=tenant.id,
        slug=tenant.slug,
        name=tenant.name,
        status=tenant.status,
        plan_code=tenant.plan_code,
        plan_expires_at=tenant.plan_expires_at,
        max_sessions=tenant.max_sessions,
        notes=tenant.notes,
    )


__all__ = [
    "DEFAULT_CACHE_TTL",
    "DEFAULT_TENANT_SLUG",
    "TenantRegistry",
    "TenantRuntime",
]
