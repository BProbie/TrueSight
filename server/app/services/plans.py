"""套餐、订阅与权益（二期 VIP/SVIP 与资产配额）。

核心模型
--------
* **套餐（Plan）** —— 稳定代码与展示信息；
* **权益版本（PlanVersion）** —— 带 ``effective_from`` 的不可变快照。A 端改配额
  时追加一条版本，到点自动生效；B 端订阅界面只看到「当前已生效」的版本，
  未来版本不会提前泄露；
* **订阅（Subscription）** —— 租户在某个时间段内享有的套餐，是否生效完全由
  时间判定，不依赖定时任务翻转状态（进程停摆也不会出现「过期还可用」）；
* **租户覆盖（TenantOverride）** —— A 端对单个企业的例外调整，优先级最高。

配额语义
--------
``quota_assets = -1`` 表示不限（内部部署）。免费 / VIP / SVIP 默认分别为
10 / 100 / 500，对应方案要求；具体数字以版本记录为准，A 端可改。
"""

from __future__ import annotations

import math
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select

from app.core.errors import (
    ConflictError,
    InputError,
    NotFoundError,
    QuotaExceededError,
)
from app.core.logging import get_logger, log_event
from app.db.base import utcnow
from app.db.enums import TenantStatus
from app.db.models import (
    Plan,
    PlanVersion,
    ProtectedAsset,
    Subscription,
    Tenant,
    TenantOverride,
)
from app.db.session import Database

logger = get_logger(__name__)

#: 套餐代码（对外契约，不可随意更名）。
FREE_PLAN_CODE = "free"
VIP_PLAN_CODE = "vip"
SVIP_PLAN_CODE = "svip"
INTERNAL_PLAN_CODE = "internal"

#: 不限配额。
UNLIMITED_QUOTA = -1

#: 方案允许的订阅时长（小时）：1 小时、1/3/7/30/90/365 天。
SUBSCRIPTION_DURATIONS_HOURS: tuple[int, ...] = (1, 24, 72, 168, 720, 2160, 8760)

#: 订阅界面默认展示的时长（30 / 90 / 365 天）。
DEFAULT_VISIBLE_DURATIONS: tuple[int, ...] = (720, 2160, 8760)

#: 新注册租户的测试权益：365 天 SVIP（方案明确要求，A 端可改）。
DEFAULT_TRIAL_PLAN = SVIP_PLAN_CODE
DEFAULT_TRIAL_HOURS = 8760

#: 默认套餐定义：(code, name, level, quota, sort, description)。
DEFAULT_PLANS: tuple[tuple[str, str, int, int, int, str], ...] = (
    (FREE_PLAN_CODE, "免费版", 0, 10, 0, "最多 10 个受保护资产，适合小规模试用。"),
    (VIP_PLAN_CODE, "VIP", 1, 100, 10, "最多 100 个受保护资产，含完整检测与处置能力。"),
    (SVIP_PLAN_CODE, "SVIP", 2, 500, 20, "最多 500 个受保护资产，适合大型机构。"),
    (INTERNAL_PLAN_CODE, "内部部署", 90, UNLIMITED_QUOTA, 90, "自建部署，不限制资产数量。"),
)

#: 套餐默认价格与特权（A 端可在 ``features`` 中覆盖）。
#:
#: 价格只是展示值，本期不接支付；``privileges`` 是订阅页的权益清单。
DEFAULT_PLAN_FEATURES: dict[str, dict[str, Any]] = {
    FREE_PLAN_CODE: {
        "price_monthly": 0,
        "privileges": ["10 个受保护资产", "基础域名与内容检测", "人工举报通道"],
    },
    VIP_PLAN_CODE: {
        "price_monthly": 99,
        "privileges": ["100 个受保护资产", "完整检测与处置能力", "AI 研判报告"],
    },
    SVIP_PLAN_CODE: {
        "price_monthly": 199,
        "privileges": ["500 个受保护资产", "优先检测与处置", "定制化研判报告"],
    },
    INTERNAL_PLAN_CODE: {
        "price_monthly": 0,
        "privileges": ["不限受保护资产", "本地化部署", "内部运营支持"],
    },
}

#: 版本表的起始生效时间（建库时写入，保证任何时刻都能解析到版本）。
EPOCH = datetime(2020, 1, 1, 0, 0, 0)

#: 单次订阅的最大时长（10 年），防止误操作写出天文数字。
MAX_DURATION_HOURS = 24 * 365 * 10

#: 计费月按 30 天折算；升级抵扣按「完整剩余月数」计算。
BILLING_MONTH_HOURS = 24 * 30

#: 允许被覆盖的权益键及校验方式。
OVERRIDE_KEYS = frozenset({"quota.assets"})


@dataclass(frozen=True, slots=True)
class EntitlementSnapshot:
    """某租户在某时刻的权益快照。"""

    tenant_id: int
    plan_code: str
    plan_name: str
    level: int
    quota_assets: int
    features: dict[str, Any]
    source: str
    expires_at: datetime | None
    override_applied: bool = False

    @property
    def unlimited(self) -> bool:
        return self.quota_assets == UNLIMITED_QUOTA

    def as_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "plan_code": self.plan_code,
            "plan_name": self.plan_name,
            "level": self.level,
            "quota_assets": self.quota_assets,
            "unlimited": self.unlimited,
            "features": dict(self.features),
            "source": self.source,
            "expires_at": self.expires_at.isoformat() + "Z" if self.expires_at else None,
            "override_applied": self.override_applied,
        }


def _billing_months(duration_hours: int) -> int:
    """把订阅时长折算为计费月数：30 天=1、90 天=3、365 天=12。"""
    return max(1, round(duration_hours / BILLING_MONTH_HOURS))


def _monthly_price(features: dict[str, Any]) -> int:
    """从套餐权益版本里取月价；缺失或非法一律按 0 处理。"""
    price = features.get("price_monthly")
    if isinstance(price, bool) or not isinstance(price, int | float):
        return 0
    return max(0, int(price))


class EntitlementService:
    """套餐、订阅与配额的唯一裁决入口。"""

    def __init__(
        self,
        *,
        database: Database,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self._database = database
        self._clock = clock
        self._quota_lock = threading.Lock()

    # -- 套餐与版本 -------------------------------------------------------

    def ensure_default_plans(self) -> list[dict[str, Any]]:
        """幂等地写入默认套餐与初始版本（启动期调用）。"""
        with self._database.session_scope() as session:
            for code, name, level, quota, sort_order, description in DEFAULT_PLANS:
                plan = session.scalars(select(Plan).where(Plan.code == code)).first()
                if plan is None:
                    plan = Plan(
                        code=code,
                        name=name,
                        level=level,
                        description=description,
                        enabled=True,
                        sort_order=sort_order,
                    )
                    session.add(plan)
                    session.flush()
                version = session.scalars(
                    select(PlanVersion).where(PlanVersion.plan_code == code)
                ).first()
                default_features = deepcopy(DEFAULT_PLAN_FEATURES.get(code, {}))
                if version is None:
                    session.add(
                        PlanVersion(
                            plan_code=code,
                            quota_assets=quota,
                            features=default_features,
                            effective_from=EPOCH,
                            created_by="system",
                            note="默认权益",
                        )
                    )
                elif not version.features:
                    # 旧库没有价格/特权时补默认值；A 端自定义过的内容不覆盖。
                    version.features = default_features
            session.flush()
            return self._plan_rows(session, include_internal=True)

    def list_plans(
        self, *, include_internal: bool = False, at: datetime | None = None
    ) -> list[dict[str, Any]]:
        """套餐列表（只含当前已生效的权益版本）。"""
        moment = at or self._clock()
        with self._database.session_scope() as session:
            return self._plan_rows(session, include_internal=include_internal, at=moment)

    def plan_history(self, plan_code: str) -> list[dict[str, Any]]:
        """套餐的权益版本历史（A 端审计使用）。"""
        with self._database.session_scope() as session:
            rows = list(
                session.scalars(
                    select(PlanVersion)
                    .where(PlanVersion.plan_code == plan_code)
                    .order_by(PlanVersion.effective_from.asc())
                )
            )
            return [_version_view(row) for row in rows]

    def set_plan_entitlement(
        self,
        plan_code: str,
        *,
        quota_assets: int,
        effective_from: datetime | None = None,
        features: dict[str, Any] | None = None,
        actor: str = "platform",
        note: str = "",
    ) -> dict[str, Any]:
        """追加一条权益版本（同一生效时间则覆盖）。

        只允许 ``-1`` 或正整数；``0`` 会让套餐事实上不可用，属于误操作。
        """
        if quota_assets != UNLIMITED_QUOTA and quota_assets <= 0:
            raise InputError("配额必须是正整数或 -1（不限）")
        if features is not None:
            price = features.get("price_monthly")
            if price is not None and (
                isinstance(price, bool) or not isinstance(price, int) or price < 0
            ):
                raise InputError("套餐月价必须是非负整数")
            privileges = features.get("privileges")
            if privileges is not None and (
                not isinstance(privileges, list)
                or any(not isinstance(item, str) for item in privileges)
            ):
                raise InputError("套餐特权必须是字符串列表")
        moment = effective_from or self._clock()

        with self._database.session_scope() as session:
            plan = session.scalars(select(Plan).where(Plan.code == plan_code)).first()
            if plan is None:
                raise NotFoundError("套餐不存在")
            existing = session.scalars(
                select(PlanVersion).where(
                    PlanVersion.plan_code == plan_code,
                    PlanVersion.effective_from == moment,
                )
            ).first()
            if existing is None:
                existing = PlanVersion(
                    plan_code=plan_code,
                    quota_assets=quota_assets,
                    features=dict(features or {}),
                    effective_from=moment,
                    created_by=actor,
                    note=note,
                )
                session.add(existing)
            else:
                existing.quota_assets = quota_assets
                if features is not None:
                    existing.features = dict(features)
                existing.created_by = actor
                existing.note = note
            session.flush()
            log_event(
                logger,
                20,
                "套餐权益版本已更新",
                plan=plan_code,
                quota_assets=quota_assets,
                effective_from=moment.isoformat(),
                actor=actor,
            )
            return _version_view(existing)

    # -- 订阅 -------------------------------------------------------------

    def subscribe(
        self,
        tenant_id: int,
        plan_code: str,
        *,
        duration_hours: int,
        actor: str = "self_service",
        source: str = "self_service",
        note: str = "",
    ) -> dict[str, Any]:
        """为租户开通/续期套餐。

        * 同一套餐续费：在原到期时间之后追加新周期，旧周期保持有效，
          因此当前权益不会出现「新旧订阅之间空档」；
        * 切换套餐：旧订阅立即取消，新订阅从现在开始。
        """
        if duration_hours <= 0 or duration_hours > MAX_DURATION_HOURS:
            raise InputError("订阅时长不合法")
        now = self._clock()

        with self._database.session_scope() as session:
            tenant = session.get(Tenant, tenant_id)
            if tenant is None:
                raise NotFoundError("租户不存在")
            if tenant.status is TenantStatus.SUSPENDED:
                raise ConflictError("租户已停用，无法开通订阅")
            plan = session.scalars(select(Plan).where(Plan.code == plan_code)).first()
            if plan is None or not plan.enabled:
                raise NotFoundError("套餐不存在或已停用")

            active = list(
                session.scalars(
                    select(Subscription).where(
                        Subscription.tenant_id == tenant_id,
                        Subscription.cancelled_at.is_(None),
                        Subscription.starts_at <= now,
                        Subscription.expires_at > now,
                    )
                )
            )
            # 续费优先复用同套餐的订阅记录，直接把到期时间往后顺延。
            # 这样不会出现「旧记录已取消、新记录还没开始」的空档，也避免
            # 连续点击两次开通后当前套餐掉回免费版。
            same_plan = list(
                session.scalars(
                    select(Subscription).where(
                        Subscription.tenant_id == tenant_id,
                        Subscription.plan_code == plan_code,
                        Subscription.cancelled_at.is_(None),
                        Subscription.expires_at > now,
                    )
                )
            )
            if same_plan:
                record = max(same_plan, key=lambda item: item.expires_at)
                # 兼容旧版本留下的「未来才开始」记录：把它拉回当前时间，
                # 避免续费后仍有一段无权益的空档。
                if record.starts_at > now:
                    record.starts_at = now
                record.expires_at = record.expires_at + timedelta(hours=duration_hours)
                record.created_by = actor
                if note:
                    record.note = note[:2000]
                for item in same_plan:
                    if item is not record:
                        item.cancelled_at = now
            else:
                record = Subscription(
                    tenant_id=tenant_id,
                    plan_code=plan_code,
                    starts_at=now,
                    expires_at=now + timedelta(hours=duration_hours),
                    cancelled_at=None,
                    source=source,
                    created_by=actor,
                    note=note[:2000],
                )
                session.add(record)
            # 切换套餐时旧套餐立即失效；同套餐记录保留。
            for item in active:
                if item.plan_code != plan_code and item.cancelled_at is None:
                    item.cancelled_at = now

            session.flush()
            log_event(
                logger,
                20,
                "租户订阅已开通",
                tenant_id=tenant_id,
                plan=plan_code,
                duration_hours=duration_hours,
                source=source,
            )
            return _subscription_view(record)

    def quote_upgrade(
        self,
        tenant_id: int,
        plan_code: str,
        *,
        duration_hours: int,
    ) -> dict[str, Any]:
        """计算升级到目标套餐的应付金额。

        计费规则
        --------
        * 月价 × 购买月数 = 原价；
        * 仅当目标套餐等级高于当前套餐时才抵扣旧套餐；
        * 抵扣额 = min(旧套餐剩余计费月数, 购买月数) × 旧套餐月价；
        * 剩余时间向上取整：刚开通 60 天、过了几秒后仍算 2 个计费月，
          否则用户会看到「刚买完就少抵扣一个月」。

        示例：剩余 2 个月 VIP（¥99/月）升级 SVIP（¥199/月）：
        买 1 个月应付 ``199 - 99 = 100``；买 3 个月应付 ``597 - 198 = 399``。
        """
        if duration_hours <= 0 or duration_hours > MAX_DURATION_HOURS:
            raise InputError("订阅时长不合法")
        now = self._clock()
        with self._database.session_scope() as session:
            tenant = session.get(Tenant, tenant_id)
            if tenant is None:
                raise NotFoundError("租户不存在")
            plan = session.scalars(select(Plan).where(Plan.code == plan_code)).first()
            if plan is None or not plan.enabled:
                raise NotFoundError("套餐不存在或已停用")
            snapshot = self._entitlements_in_session(session, tenant_id, now)
            version = self._version_at(session, plan_code, now)
            features = dict(version.features or {}) if version is not None else {}
            plan_name = plan.name
            plan_level = plan.level

        months = _billing_months(duration_hours)
        new_monthly = _monthly_price(features)
        list_price = new_monthly * months
        upgrade = plan_level > snapshot.level
        remaining_months = 0
        if upgrade and snapshot.expires_at is not None:
            remaining_seconds = max(0.0, (snapshot.expires_at - now).total_seconds())
            # 用向上取整：刚买 60 天、过了几秒后仍应算 2 个完整计费月，
            # 否则用户会看到「刚开通就少抵扣一个月」。
            remaining_months = (
                math.ceil(remaining_seconds / (BILLING_MONTH_HOURS * 3600))
                if remaining_seconds > 0
                else 0
            )
        credit_months = min(remaining_months, months)
        current_monthly = _monthly_price(snapshot.features)
        credit = credit_months * current_monthly
        return {
            "plan_code": plan_code,
            "plan_name": plan_name,
            "duration_hours": duration_hours,
            "months": months,
            "currency": "CNY",
            "list_price": list_price,
            "credit": credit,
            "payable": max(0, list_price - credit),
            "upgrade": upgrade,
            "current_plan_code": snapshot.plan_code,
            "current_plan_name": snapshot.plan_name,
            "current_plan_level": snapshot.level,
            "current_monthly_price": current_monthly,
            "new_monthly_price": new_monthly,
            "remaining_months": remaining_months,
            "credit_months": credit_months,
        }

    def grant_trial(
        self,
        tenant_id: int,
        *,
        hours: int = DEFAULT_TRIAL_HOURS,
        actor: str = "system",
    ) -> dict[str, Any]:
        """新租户的测试权益：默认 365 天 SVIP（方案要求）。"""
        return self.subscribe(
            tenant_id,
            DEFAULT_TRIAL_PLAN,
            duration_hours=hours,
            actor=actor,
            source="trial",
            note="新注册测试权益",
        )

    def subscription_history(self, tenant_id: int) -> list[dict[str, Any]]:
        with self._database.session_scope() as session:
            rows = list(
                session.scalars(
                    select(Subscription)
                    .where(Subscription.tenant_id == tenant_id)
                    .order_by(Subscription.created_at.desc(), Subscription.id.desc())
                )
            )
            return [_subscription_view(row) for row in rows]

    def cancel_subscription(self, tenant_id: int, *, actor: str = "system") -> int:
        """取消租户当前所有未到期订阅（立即生效）。"""
        now = self._clock()
        with self._database.session_scope() as session:
            rows = list(
                session.scalars(
                    select(Subscription).where(
                        Subscription.tenant_id == tenant_id,
                        Subscription.cancelled_at.is_(None),
                        Subscription.expires_at > now,
                    )
                )
            )
            for row in rows:
                row.cancelled_at = now
                row.created_by = actor
            return len(rows)

    # -- 覆盖 -------------------------------------------------------------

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
        """设置租户级权益覆盖（目前仅支持 ``quota.assets``）。"""
        if key not in OVERRIDE_KEYS:
            raise InputError("不支持的权益覆盖项", detail={"key": key})
        if key == "quota.assets":
            if isinstance(value, bool) or not isinstance(value, int):
                raise InputError("资产配额必须是整数")
            if value != UNLIMITED_QUOTA and value <= 0:
                raise InputError("资产配额必须是正整数或 -1（不限）")
        moment = effective_from or self._clock()
        if expires_at is not None and expires_at <= moment:
            raise InputError("覆盖失效时间必须晚于生效时间")

        with self._database.session_scope() as session:
            tenant = session.get(Tenant, tenant_id)
            if tenant is None:
                raise NotFoundError("租户不存在")
            existing = session.scalars(
                select(TenantOverride).where(
                    TenantOverride.tenant_id == tenant_id,
                    TenantOverride.key == key,
                    TenantOverride.effective_from == moment,
                )
            ).first()
            if existing is None:
                existing = TenantOverride(
                    tenant_id=tenant_id,
                    key=key,
                    value=value,
                    effective_from=moment,
                    expires_at=expires_at,
                    created_by=actor,
                    note=note,
                )
                session.add(existing)
            else:
                existing.value = value
                existing.expires_at = expires_at
                existing.created_by = actor
                existing.note = note
            session.flush()
            return _override_view(existing)

    def list_overrides(self, tenant_id: int) -> list[dict[str, Any]]:
        with self._database.session_scope() as session:
            rows = list(
                session.scalars(
                    select(TenantOverride)
                    .where(TenantOverride.tenant_id == tenant_id)
                    .order_by(TenantOverride.effective_from.desc())
                )
            )
            return [_override_view(row) for row in rows]

    # -- 权益解析 ---------------------------------------------------------

    def entitlements(self, tenant_id: int, *, at: datetime | None = None) -> EntitlementSnapshot:
        """解析租户当前权益：覆盖 > 订阅 > 租户默认套餐 > 免费版。"""
        moment = at or self._clock()
        with self._database.session_scope() as session:
            return self._entitlements_in_session(session, tenant_id, moment)

    def _entitlements_in_session(
        self, session: Any, tenant_id: int, moment: datetime
    ) -> EntitlementSnapshot:
        tenant = session.get(Tenant, tenant_id)
        if tenant is None:
            raise NotFoundError("租户不存在")

        active = list(
            session.scalars(
                select(Subscription).where(
                    Subscription.tenant_id == tenant_id,
                    Subscription.cancelled_at.is_(None),
                    Subscription.starts_at <= moment,
                    Subscription.expires_at > moment,
                )
            )
        )
        plan_code = tenant.plan_code or FREE_PLAN_CODE
        expires_at: datetime | None = None
        source = "tenant"
        if active:
            ranked = sorted(
                active,
                key=lambda item: (
                    self._plan_level(session, item.plan_code),
                    item.expires_at,
                ),
                reverse=True,
            )
            plan_code = ranked[0].plan_code
            expires_at = ranked[0].expires_at
            source = "subscription"
        elif plan_code not in {code for code, *_ in DEFAULT_PLANS}:
            plan_code = FREE_PLAN_CODE
            source = "default"

        plan = session.scalars(select(Plan).where(Plan.code == plan_code)).first()
        plan_name = plan.name if plan is not None else plan_code
        level = plan.level if plan is not None else 0

        version = self._version_at(session, plan_code, moment)
        quota = version.quota_assets if version is not None else 10
        features = dict(version.features or {}) if version is not None else {}

        override = self._override_at(session, tenant_id, "quota.assets", moment)
        override_applied = override is not None
        if override is not None:
            quota = int(override.value)
            source = "override"

        return EntitlementSnapshot(
            tenant_id=tenant_id,
            plan_code=plan_code,
            plan_name=plan_name,
            level=level,
            quota_assets=quota,
            features=features,
            source=source,
            expires_at=expires_at,
            override_applied=override_applied,
        )

    def asset_limit(self, tenant_id: int, *, at: datetime | None = None) -> int:
        """当前资产上限（``-1`` 表示不限）。"""
        return self.entitlements(tenant_id, at=at).quota_assets

    def assert_asset_quota(self, tenant_id: int, used: int) -> EntitlementSnapshot:
        """校验「再新增一个资产」是否超限。

        :raises QuotaExceededError: 已达上限（错误详情含上限与当前用量，
            便于前端直接提示升级）。
        """
        return self._assert_quota(self.entitlements(tenant_id), used)

    def assert_asset_quota_in_session(
        self, session: Any, tenant_id: int, used: int
    ) -> EntitlementSnapshot:
        """在同一事务内校验配额（供写入方调用，减少「查完再写」的竞态窗口）。"""
        return self._assert_quota(
            self._entitlements_in_session(session, tenant_id, self._clock()), used
        )

    @staticmethod
    def _assert_quota(snapshot: EntitlementSnapshot, used: int) -> EntitlementSnapshot:
        if snapshot.unlimited:
            return snapshot
        if used >= snapshot.quota_assets:
            raise QuotaExceededError(
                "受保护资产数量已达当前套餐上限",
                detail={
                    "plan_code": snapshot.plan_code,
                    "limit": snapshot.quota_assets,
                    "used": used,
                },
            )
        return snapshot

    @contextmanager
    def asset_guard(self) -> Iterator[None]:
        """串行化「统计 + 插入」的配额临界区。

        为什么需要进程内锁
        ------------------
        SQLite 的默认隔离级别下，两个并发请求可能都先读到「未超限」，再先后
        写入，从而突破配额。单进程部署用一把锁即可彻底消除该窗口；多实例
        部署应改用数据库行锁（``SELECT ... FOR UPDATE``）或唯一约束兜底，
        这一点在部署文档中明确说明，不做「假装多实例也安全」的承诺。
        """
        with self._quota_lock:
            yield

    def usage(self, tenant_id: int) -> dict[str, Any]:
        """权益使用情况（B 端订阅页展示）。"""
        snapshot = self.entitlements(tenant_id)
        with self._database.session_scope() as session:
            used = int(session.scalar(select(func.count()).select_from(ProtectedAsset)) or 0)
        remaining = None if snapshot.unlimited else max(0, snapshot.quota_assets - used)
        return {
            "entitlements": snapshot.as_dict(),
            "assets": {
                "used": used,
                "limit": snapshot.quota_assets,
                "remaining": remaining,
                "unlimited": snapshot.unlimited,
            },
            "durations": list(SUBSCRIPTION_DURATIONS_HOURS),
            "default_durations": list(DEFAULT_VISIBLE_DURATIONS),
        }

    # -- 内部 -------------------------------------------------------------

    def _plan_rows(
        self,
        session: Any,
        *,
        include_internal: bool,
        at: datetime | None = None,
    ) -> list[dict[str, Any]]:
        moment = at or self._clock()
        query = select(Plan).where(Plan.enabled.is_(True))
        if not include_internal:
            query = query.where(Plan.level < 90)
        plans = list(session.scalars(query.order_by(Plan.sort_order.asc(), Plan.id.asc())))
        items: list[dict[str, Any]] = []
        for plan in plans:
            version = self._version_at(session, plan.code, moment)
            items.append(
                {
                    "code": plan.code,
                    "name": plan.name,
                    "level": plan.level,
                    "description": plan.description,
                    "sort_order": plan.sort_order,
                    "quota_assets": version.quota_assets if version is not None else 0,
                    "features": dict(version.features or {}) if version is not None else {},
                }
            )
        return items

    @staticmethod
    def _version_at(session: Any, plan_code: str, moment: datetime) -> PlanVersion | None:
        return session.scalars(
            select(PlanVersion)
            .where(
                PlanVersion.plan_code == plan_code,
                PlanVersion.effective_from <= moment,
            )
            .order_by(PlanVersion.effective_from.desc(), PlanVersion.id.desc())
        ).first()

    @staticmethod
    def _override_at(
        session: Any, tenant_id: int, key: str, moment: datetime
    ) -> TenantOverride | None:
        return session.scalars(
            select(TenantOverride)
            .where(
                TenantOverride.tenant_id == tenant_id,
                TenantOverride.key == key,
                TenantOverride.effective_from <= moment,
                (TenantOverride.expires_at.is_(None)) | (TenantOverride.expires_at > moment),
            )
            .order_by(TenantOverride.effective_from.desc(), TenantOverride.id.desc())
        ).first()

    @staticmethod
    def _plan_level(session: Any, plan_code: str) -> int:
        plan = session.scalars(select(Plan).where(Plan.code == plan_code)).first()
        return plan.level if plan is not None else 0


def _version_view(version: PlanVersion) -> dict[str, Any]:
    return {
        "id": version.id,
        "plan_code": version.plan_code,
        "quota_assets": version.quota_assets,
        "features": dict(version.features or {}),
        "effective_from": version.effective_from.isoformat() + "Z",
        "created_by": version.created_by,
        "note": version.note,
        "created_at": version.created_at.isoformat() + "Z",
    }


def _subscription_view(record: Subscription) -> dict[str, Any]:
    return {
        "id": record.id,
        "tenant_id": record.tenant_id,
        "plan_code": record.plan_code,
        "starts_at": record.starts_at.isoformat() + "Z",
        "expires_at": record.expires_at.isoformat() + "Z",
        "cancelled_at": (record.cancelled_at.isoformat() + "Z" if record.cancelled_at else None),
        "source": record.source,
        "created_by": record.created_by,
        "note": record.note,
        "active": record.cancelled_at is None,
    }


def _override_view(record: TenantOverride) -> dict[str, Any]:
    return {
        "id": record.id,
        "tenant_id": record.tenant_id,
        "key": record.key,
        "value": record.value,
        "effective_from": record.effective_from.isoformat() + "Z",
        "expires_at": record.expires_at.isoformat() + "Z" if record.expires_at else None,
        "created_by": record.created_by,
        "note": record.note,
    }


__all__ = [
    "DEFAULT_PLANS",
    "DEFAULT_PLAN_FEATURES",
    "DEFAULT_TRIAL_HOURS",
    "DEFAULT_TRIAL_PLAN",
    "DEFAULT_VISIBLE_DURATIONS",
    "FREE_PLAN_CODE",
    "INTERNAL_PLAN_CODE",
    "SUBSCRIPTION_DURATIONS_HOURS",
    "SVIP_PLAN_CODE",
    "UNLIMITED_QUOTA",
    "VIP_PLAN_CODE",
    "EntitlementService",
    "EntitlementSnapshot",
]
