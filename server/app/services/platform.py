"""A 端平台管理服务（租户、成员、权益与公告）。

边界
----
* 只有 ``internal`` 构建才会装配本服务与对应路由；``business`` 构建里连
  代码都不会被引用（构建脚本会剔除 ``app/api/platform`` 与 ``/root`` 产物）。
* 平台管理员属于独立的 ``platform`` 租户，与企业租户的会话 Cookie 分离；
  鉴权在 API 层完成，本服务只接受已确认的平台操作者。
* 所有写操作都会留下结构化日志；跨租户修改不做任何「顺带」行为，避免
  一次误操作影响多个企业。
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Any

from sqlalchemy import func, select, update

from app.core.errors import InputError, NotFoundError
from app.core.logging import get_logger, log_event
from app.db.base import utcnow
from app.db.enums import (
    AnnouncementAudience,
    AnnouncementKind,
    TenantStatus,
    UserRole,
    UserStatus,
)
from app.db.models import Announcement, AuthSession, Subscription, Tenant, User
from app.db.session import Database
from app.services.accounts import (
    AccountService,
    hash_password,
    normalize_tenant_slug,
)
from app.services.announcements import announcement_view
from app.services.announcements import effective_announcements as _effective_announcements
from app.services.plans import EntitlementService
from app.services.tenancy import TenantRegistry

logger = get_logger(__name__)


class PlatformService:
    """平台运营侧的查询与管理编排。"""

    def __init__(
        self,
        *,
        database: Database,
        accounts: AccountService,
        entitlements: EntitlementService,
        tenants: TenantRegistry,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self._database = database
        self._accounts = accounts
        self._entitlements = entitlements
        self._tenants = tenants
        self._clock = clock

    # -- 总览 -------------------------------------------------------------

    def overview(self) -> dict[str, Any]:
        """平台总览：租户、成员、订阅与公告的聚合数字。"""
        now = self._clock()
        with self._database.session_scope() as session:
            tenants_total = int(session.scalar(select(func.count()).select_from(Tenant)) or 0)
            tenants_active = int(
                session.scalar(
                    select(func.count())
                    .select_from(Tenant)
                    .where(Tenant.status == TenantStatus.ACTIVE)
                )
                or 0
            )
            users_total = int(session.scalar(select(func.count()).select_from(User)) or 0)
            users_active = int(
                session.scalar(
                    select(func.count()).select_from(User).where(User.status == UserStatus.ACTIVE)
                )
                or 0
            )
            subscriptions_active = int(
                session.scalar(
                    select(func.count())
                    .select_from(Subscription)
                    .where(
                        Subscription.cancelled_at.is_(None),
                        Subscription.starts_at <= now,
                        Subscription.expires_at > now,
                    )
                )
                or 0
            )
            announcements_active = int(
                session.scalar(
                    select(func.count())
                    .select_from(Announcement)
                    .where(
                        Announcement.published.is_(True),
                        Announcement.effective_from <= now,
                        (Announcement.expires_at.is_(None)) | (Announcement.expires_at > now),
                    )
                )
                or 0
            )
            tenant_rows = list(session.scalars(select(Tenant).order_by(Tenant.id.asc())))

        distribution: dict[str, int] = {}
        for tenant in tenant_rows:
            try:
                plan_code = self._entitlements.entitlements(tenant.id).plan_code
            except NotFoundError:  # pragma: no cover - 理论上不会发生
                continue
            distribution[plan_code] = distribution.get(plan_code, 0) + 1

        return {
            "tenants": {"total": tenants_total, "active": tenants_active},
            "users": {"total": users_total, "active": users_active},
            "subscriptions": {"active": subscriptions_active},
            "announcements": {"active": announcements_active},
            "plan_distribution": distribution,
        }

    # -- 租户 -------------------------------------------------------------

    def list_tenants(self) -> list[dict[str, Any]]:
        """租户列表（含套餐、成员数与到期时间）。"""
        with self._database.session_scope() as session:
            rows = list(session.scalars(select(Tenant).order_by(Tenant.id.asc())))
            counts = dict(
                session.execute(select(User.tenant_id, func.count()).group_by(User.tenant_id)).all()
            )
        items: list[dict[str, Any]] = []
        for tenant in rows:
            snapshot = self._tenants.get(tenant.id, refresh=True)
            entitlement = self._entitlements.entitlements(tenant.id)
            items.append(
                {
                    "id": tenant.id,
                    "slug": tenant.slug,
                    "name": tenant.name,
                    "status": tenant.status.value,
                    "plan_code": tenant.plan_code,
                    "max_sessions": tenant.max_sessions,
                    "user_count": int(counts.get(tenant.id, 0)),
                    "entitlements": entitlement.as_dict(),
                    "created_at": tenant.created_at.isoformat() + "Z",
                    "runtime": snapshot.as_dict() if snapshot is not None else None,
                }
            )
        return items

    def tenant_detail(self, tenant_id: int) -> dict[str, Any]:
        """单个租户的完整视图（成员、订阅、覆盖与当前权益）。"""
        tenant = self._tenants.get(tenant_id, refresh=True)
        if tenant is None:
            raise NotFoundError("租户不存在")
        return {
            "tenant": tenant.as_dict(),
            "entitlements": self._entitlements.entitlements(tenant_id).as_dict(),
            "users": self._accounts.list_users(tenant_id),
            "subscriptions": self._entitlements.subscription_history(tenant_id),
            "overrides": self._entitlements.list_overrides(tenant_id),
        }

    def update_tenant(
        self,
        tenant_id: int,
        *,
        name: str | None = None,
        status: TenantStatus | None = None,
        max_sessions: int | None = None,
        plan_code: str | None = None,
        actor: str = "platform",
    ) -> dict[str, Any]:
        """修改租户基础属性（名称/状态/会话数/默认套餐）。"""
        if max_sessions is not None and not 1 <= max_sessions <= 50:
            raise InputError("单账号会话数必须在 1–50 之间")
        with self._database.session_scope() as session:
            tenant = session.get(Tenant, tenant_id)
            if tenant is None:
                raise NotFoundError("租户不存在")
            if name is not None:
                if not name.strip():
                    raise InputError("租户名称不能为空")
                tenant.name = name.strip()[:128]
            if status is not None:
                tenant.status = status
            if max_sessions is not None:
                tenant.max_sessions = max_sessions
            if plan_code is not None:
                tenant.plan_code = plan_code.strip()[:32]
            session.flush()
            snapshot = {
                "id": tenant.id,
                "slug": tenant.slug,
                "name": tenant.name,
                "status": tenant.status.value,
                "plan_code": tenant.plan_code,
                "max_sessions": tenant.max_sessions,
            }
        self._tenants.invalidate(tenant_id)
        log_event(
            logger,
            20,
            "平台已修改租户",
            tenant_id=tenant_id,
            actor=actor,
            status=snapshot["status"],
            plan_code=snapshot["plan_code"],
        )
        return snapshot

    def create_tenant(
        self,
        *,
        slug: str,
        name: str,
        owner_username: str,
        owner_password: str,
        actor: str = "platform",
    ) -> dict[str, Any]:
        """平台手工开通租户并创建 owner（不开放自助注册的部署使用）。"""
        normalized = normalize_tenant_slug(slug, allow_reserved=False)
        if not name.strip():
            raise InputError("组织名称不能为空")
        tenant = self._accounts.ensure_tenant(
            normalized,
            name.strip(),
            plan_code="free",
            allow_reserved=False,
        )
        user = self._accounts.create_user(
            tenant_id=int(tenant["id"]),
            username=owner_username,
            password=owner_password,
            role=UserRole.OWNER,
            display_name=owner_username,
        )
        log_event(
            logger,
            20,
            "平台已开通租户",
            tenant=normalized,
            actor=actor,
            username=user["username"],
        )
        return {"tenant": tenant, "owner": user}

    # -- 成员 -------------------------------------------------------------

    def update_user(
        self,
        tenant_id: int,
        user_id: int,
        *,
        role: UserRole | None = None,
        status: UserStatus | None = None,
        display_name: str | None = None,
        email: str | None = None,
        new_password: str | None = None,
        max_sessions: int | None = None,
        actor: str = "platform",
    ) -> dict[str, Any]:
        """平台修改任意企业成员。

        保留与租户内管理相同的安全约束：不能移除最后一个 owner；
        重置密码后强制下次改密，并撤销该成员全部会话。
        """
        if max_sessions is not None and not 1 <= max_sessions <= 50:
            raise InputError("单账号会话数必须在 1–50 之间")
        now = self._clock()
        with self._database.session_scope() as session:
            user = session.get(User, user_id)
            if user is None or user.tenant_id != tenant_id:
                raise NotFoundError("成员不存在")

            if role is not None and user.role is UserRole.OWNER and role is not UserRole.OWNER:
                self._ensure_other_owner(session, user)
            if (
                status is not None
                and user.role is UserRole.OWNER
                and status is not UserStatus.ACTIVE
            ):
                self._ensure_other_owner(session, user)

            if role is not None:
                user.role = role
            if status is not None:
                user.status = status
            if display_name is not None:
                user.display_name = display_name.strip()[:64]
            if email is not None:
                user.email = email.strip()[:255]
            if new_password is not None:
                self._accounts.validate_password(new_password, user.username)
                user.password_hash = hash_password(new_password)
                user.must_change_password = True
                user.password_changed_at = now
                user.failed_login_count = 0
                user.locked_until = None
                session.execute(
                    update(AuthSession)
                    .where(
                        AuthSession.user_id == user.id,
                        AuthSession.revoked_at.is_(None),
                    )
                    .values(revoked_at=now)
                )
            if status is UserStatus.DISABLED:
                session.execute(
                    update(AuthSession)
                    .where(
                        AuthSession.user_id == user.id,
                        AuthSession.revoked_at.is_(None),
                    )
                    .values(revoked_at=now)
                )

            session.flush()
            snapshot = {
                "id": user.id,
                "tenant_id": user.tenant_id,
                "username": user.username,
                "display_name": user.display_name,
                "email": user.email,
                "role": user.role.value,
                "status": user.status.value,
                "must_change_password": user.must_change_password,
            }

        if max_sessions is not None:
            self.update_tenant(tenant_id, max_sessions=max_sessions, actor=actor)

        log_event(
            logger,
            20,
            "平台已修改企业成员",
            tenant_id=tenant_id,
            username=snapshot["username"],
            actor=actor,
        )
        return snapshot

    @staticmethod
    def _ensure_other_owner(session: Any, user: User) -> None:
        remaining = session.scalar(
            select(func.count())
            .select_from(User)
            .where(
                User.tenant_id == user.tenant_id,
                User.id != user.id,
                User.role == UserRole.OWNER,
                User.status == UserStatus.ACTIVE,
            )
        )
        if not remaining:
            raise InputError("该租户至少需要保留一个可用的所有者")

    # -- 权益 -------------------------------------------------------------

    def set_plan_entitlement(
        self,
        plan_code: str,
        *,
        quota_assets: int,
        effective_from: datetime | None = None,
        features: Mapping[str, Any] | None = None,
        actor: str = "platform",
        note: str = "",
    ) -> dict[str, Any]:
        return self._entitlements.set_plan_entitlement(
            plan_code,
            quota_assets=quota_assets,
            effective_from=effective_from,
            features=dict(features) if features is not None else None,
            actor=actor,
            note=note,
        )

    def list_plans(self) -> list[dict[str, Any]]:
        """A 端套餐列表（含内部套餐与当前生效权益）。"""
        return self._entitlements.list_plans(include_internal=True)

    def subscribe(
        self,
        tenant_id: int,
        plan_code: str,
        *,
        duration_hours: int,
        actor: str = "platform",
    ) -> dict[str, Any]:
        """平台为租户开通/续期套餐（来源标记为 ``platform``）。"""
        return self._entitlements.subscribe(
            tenant_id,
            plan_code,
            duration_hours=duration_hours,
            actor=actor,
            source="platform",
            note="A 端手工授予",
        )

    def cancel_subscription(self, tenant_id: int, *, actor: str = "platform") -> int:
        return self._entitlements.cancel_subscription(tenant_id, actor=actor)

    def entitlements(self, tenant_id: int) -> dict[str, Any]:
        return self._entitlements.entitlements(tenant_id).as_dict()

    def set_override(
        self,
        tenant_id: int,
        key: str,
        value: Any,
        *,
        effective_from: datetime | None = None,
        expires_at: datetime | None = None,
        actor: str = "platform",
        note: str = "",
    ) -> dict[str, Any]:
        return self._entitlements.set_override(
            tenant_id,
            key,
            value,
            effective_from=effective_from,
            expires_at=expires_at,
            actor=actor,
            note=note,
        )

    # -- 公告 -------------------------------------------------------------

    def create_announcement(
        self,
        *,
        title: str,
        body: str = "",
        kind: AnnouncementKind = AnnouncementKind.NOTICE,
        audience: AnnouncementAudience = AnnouncementAudience.ALL,
        tenant_id: int | None = None,
        effective_from: datetime | None = None,
        expires_at: datetime | None = None,
        published: bool = True,
        actor: str = "platform",
    ) -> dict[str, Any]:
        """发布公告（可预约生效时间；``published=False`` 时只保存草稿）。"""
        if not title.strip():
            raise InputError("公告标题不能为空")
        if audience is AnnouncementAudience.TENANT and tenant_id is None:
            raise InputError("指定租户公告必须提供 tenant_id")
        if audience is AnnouncementAudience.ALL and tenant_id is not None:
            raise InputError("全体公告不应绑定单个租户")
        moment = effective_from or self._clock()
        if expires_at is not None and expires_at <= moment:
            raise InputError("公告失效时间必须晚于生效时间")

        with self._database.session_scope() as session:
            if tenant_id is not None and session.get(Tenant, tenant_id) is None:
                raise NotFoundError("租户不存在")
            record = Announcement(
                title=title.strip()[:200],
                body=body[:20_000],
                kind=kind,
                audience=audience,
                tenant_id=tenant_id,
                effective_from=moment,
                expires_at=expires_at,
                published=published,
                created_by=actor,
            )
            session.add(record)
            session.flush()
            snapshot = announcement_view(record)
        log_event(
            logger,
            20,
            "平台已发布公告",
            announcement_id=snapshot["id"],
            kind=snapshot["kind"],
            audience=snapshot["audience"],
            actor=actor,
        )
        return snapshot

    def update_announcement(
        self,
        announcement_id: int,
        *,
        title: str | None = None,
        body: str | None = None,
        kind: AnnouncementKind | None = None,
        published: bool | None = None,
        effective_from: datetime | None = None,
        expires_at: datetime | None = None,
        actor: str = "platform",
    ) -> dict[str, Any]:
        with self._database.session_scope() as session:
            record = session.get(Announcement, announcement_id)
            if record is None:
                raise NotFoundError("公告不存在")
            if title is not None:
                if not title.strip():
                    raise InputError("公告标题不能为空")
                record.title = title.strip()[:200]
            if body is not None:
                record.body = body[:20_000]
            if kind is not None:
                record.kind = kind
            if published is not None:
                record.published = published
            if effective_from is not None:
                record.effective_from = effective_from
            if expires_at is not None:
                if expires_at <= record.effective_from:
                    raise InputError("公告失效时间必须晚于生效时间")
                record.expires_at = expires_at
            record.created_by = actor
            session.flush()
            snapshot = announcement_view(record)
        log_event(
            logger,
            20,
            "平台已修改公告",
            announcement_id=announcement_id,
            actor=actor,
        )
        return snapshot

    def delete_announcement(self, announcement_id: int, *, actor: str = "platform") -> None:
        with self._database.session_scope() as session:
            record = session.get(Announcement, announcement_id)
            if record is None:
                raise NotFoundError("公告不存在")
            session.delete(record)
        log_event(
            logger,
            30,
            "平台已删除公告",
            announcement_id=announcement_id,
            actor=actor,
        )

    def list_announcements(self) -> list[dict[str, Any]]:
        """A 端列表：全部公告（含草稿与未来生效）。"""
        with self._database.session_scope() as session:
            rows = list(
                session.scalars(
                    select(Announcement).order_by(
                        Announcement.effective_from.desc(), Announcement.id.desc()
                    )
                )
            )
            return [announcement_view(row) for row in rows]

    def effective_announcements(self, tenant_id: int) -> list[dict[str, Any]]:
        """B 端列表：当前已发布且已生效的公告（全体 + 本租户）。"""
        return _effective_announcements(self._database, tenant_id, at=self._clock())


__all__ = ["PlatformService"]
