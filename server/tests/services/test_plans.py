"""套餐、订阅、权益版本与资产配额测试（全部离线、可控时钟）。"""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from app.core.config import Settings
from app.core.degradation import CapabilityRegistry
from app.core.errors import (
    ConflictError,
    InputError,
    NotFoundError,
    QuotaExceededError,
)
from app.core.security import SecurityServices
from app.db.models import Tenant
from app.db.session import Database
from app.services.accounts import AccountService
from app.services.admin import AdminService
from app.services.findings import FindingRecorder
from app.services.lists import ListRepository
from app.services.plans import (
    DEFAULT_TRIAL_HOURS,
    FREE_PLAN_CODE,
    INTERNAL_PLAN_CODE,
    SVIP_PLAN_CODE,
    VIP_PLAN_CODE,
    EntitlementService,
)
from app.services.settings_store import SettingsStore


class FakeClock:
    def __init__(self) -> None:
        self.now = datetime(2026, 1, 1, 0, 0, 0)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, *, hours: float) -> None:
        self.now += timedelta(hours=hours)


@pytest.fixture()
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture()
def service(database: Database, clock: FakeClock) -> EntitlementService:
    planner = EntitlementService(database=database, clock=clock)
    planner.ensure_default_plans()
    return planner


@pytest.fixture()
def default_tenant(settings: Settings, database: Database) -> dict[str, object]:
    return AccountService(settings=settings, database=database).ensure_default_tenant()


def _make_tenant(database: Database, *, slug: str = "acme", plan_code: str = FREE_PLAN_CODE) -> int:
    with database.session_scope() as session:
        tenant = Tenant(slug=slug, name=slug, plan_code=plan_code)
        session.add(tenant)
        session.flush()
        return tenant.id


# ---------------------------------------------------------------------------
# 套餐与版本
# ---------------------------------------------------------------------------


def test_default_plans_include_price_and_privileges(service: EntitlementService) -> None:
    plans = {item["code"]: item for item in service.list_plans()}
    vip = plans[VIP_PLAN_CODE]
    assert vip["features"]["price_monthly"] == 99
    assert any("100" in item for item in vip["features"]["privileges"])
    assert plans[SVIP_PLAN_CODE]["features"]["price_monthly"] == 199
    assert plans[FREE_PLAN_CODE]["features"]["price_monthly"] == 0


def test_plan_features_can_be_updated(service: EntitlementService) -> None:
    service.set_plan_entitlement(
        VIP_PLAN_CODE,
        quota_assets=120,
        features={
            "price_monthly": 299,
            "privileges": ["120 个受保护资产", "专属支持"],
        },
    )
    vip = next(item for item in service.list_plans() if item["code"] == VIP_PLAN_CODE)
    assert vip["quota_assets"] == 120
    assert vip["features"]["price_monthly"] == 299
    assert vip["features"]["privileges"] == ["120 个受保护资产", "专属支持"]


def test_default_plans_are_seeded_once(service: EntitlementService) -> None:
    first = service.list_plans()
    service.ensure_default_plans()
    second = service.list_plans()

    assert [item["code"] for item in first] == [FREE_PLAN_CODE, VIP_PLAN_CODE, SVIP_PLAN_CODE]
    assert [item["quota_assets"] for item in first] == [10, 100, 500]
    assert [item["code"] for item in second] == [item["code"] for item in first]


def test_internal_plan_is_hidden_but_resolvable(service: EntitlementService) -> None:
    visible = service.list_plans()
    everything = service.list_plans(include_internal=True)

    assert INTERNAL_PLAN_CODE not in {item["code"] for item in visible}
    internal = next(item for item in everything if item["code"] == INTERNAL_PLAN_CODE)
    assert internal["quota_assets"] == -1


def test_plan_version_takes_effect_at_the_scheduled_time(
    service: EntitlementService, clock: FakeClock, database: Database
) -> None:
    tenant_id = _make_tenant(database, plan_code=FREE_PLAN_CODE)
    service.subscribe(tenant_id, VIP_PLAN_CODE, duration_hours=720)

    assert service.entitlements(tenant_id).quota_assets == 100

    effective = clock.now + timedelta(days=1)
    service.set_plan_entitlement(VIP_PLAN_CODE, quota_assets=120, effective_from=effective)

    # 未来版本不提前生效，B 端也看不到它。
    assert service.entitlements(tenant_id).quota_assets == 100
    assert service.list_plans()[1]["quota_assets"] == 100

    clock.advance(hours=25)
    assert service.entitlements(tenant_id).quota_assets == 120
    assert service.list_plans()[1]["quota_assets"] == 120


def test_plan_version_history_is_append_only(service: EntitlementService) -> None:
    service.set_plan_entitlement(VIP_PLAN_CODE, quota_assets=150)

    history = service.plan_history(VIP_PLAN_CODE)

    assert [item["quota_assets"] for item in history] == [100, 150]


def test_plan_entitlement_validation(service: EntitlementService) -> None:
    with pytest.raises(InputError):
        service.set_plan_entitlement(VIP_PLAN_CODE, quota_assets=0)
    with pytest.raises(NotFoundError):
        service.set_plan_entitlement("missing", quota_assets=10)


# ---------------------------------------------------------------------------
# 订阅
# ---------------------------------------------------------------------------


def test_default_tenant_is_internal_and_unlimited(
    service: EntitlementService, default_tenant: dict[str, object]
) -> None:
    snapshot = service.entitlements(int(default_tenant["id"]))

    assert snapshot.plan_code == INTERNAL_PLAN_CODE
    assert snapshot.unlimited is True


def test_subscription_changes_entitlements(service: EntitlementService, database: Database) -> None:
    tenant_id = _make_tenant(database)

    record = service.subscribe(tenant_id, VIP_PLAN_CODE, duration_hours=720)
    snapshot = service.entitlements(tenant_id)

    assert snapshot.plan_code == VIP_PLAN_CODE
    assert snapshot.quota_assets == 100
    assert snapshot.source == "subscription"
    assert snapshot.expires_at is not None
    assert record["source"] == "self_service"


def test_subscription_expires_back_to_free(
    service: EntitlementService, clock: FakeClock, database: Database
) -> None:
    tenant_id = _make_tenant(database)
    service.subscribe(tenant_id, SVIP_PLAN_CODE, duration_hours=1)

    clock.advance(hours=2)

    snapshot = service.entitlements(tenant_id)
    assert snapshot.plan_code == FREE_PLAN_CODE
    assert snapshot.quota_assets == 10


def test_renewing_same_plan_extends_expiry(
    service: EntitlementService, clock: FakeClock, database: Database
) -> None:
    tenant_id = _make_tenant(database)

    first = service.subscribe(tenant_id, VIP_PLAN_CODE, duration_hours=24)
    second = service.subscribe(tenant_id, VIP_PLAN_CODE, duration_hours=24)

    assert second["id"] == first["id"]
    assert second["starts_at"] == first["starts_at"]
    assert second["expires_at"] == "2026-01-03T00:00:00Z"
    assert service.entitlements(tenant_id).expires_at == clock.now + timedelta(hours=48)


def test_switching_plan_cancels_the_previous_one(
    service: EntitlementService, database: Database
) -> None:
    tenant_id = _make_tenant(database)
    service.subscribe(tenant_id, VIP_PLAN_CODE, duration_hours=720)
    service.subscribe(tenant_id, SVIP_PLAN_CODE, duration_hours=720)

    snapshot = service.entitlements(tenant_id)
    history = service.subscription_history(tenant_id)

    assert snapshot.plan_code == SVIP_PLAN_CODE
    assert snapshot.quota_assets == 500
    assert any(item["plan_code"] == VIP_PLAN_CODE and item["cancelled_at"] for item in history)


def test_trial_is_365_days_svip(service: EntitlementService, database: Database) -> None:
    tenant_id = _make_tenant(database)
    record = service.grant_trial(tenant_id)

    snapshot = service.entitlements(tenant_id)
    assert snapshot.plan_code == SVIP_PLAN_CODE
    assert snapshot.level == 2
    assert DEFAULT_TRIAL_HOURS == 8760
    assert record["source"] == "trial"


def test_subscription_validation(service: EntitlementService, database: Database) -> None:
    tenant_id = _make_tenant(database)

    with pytest.raises(InputError):
        service.subscribe(tenant_id, VIP_PLAN_CODE, duration_hours=0)
    with pytest.raises(NotFoundError):
        service.subscribe(tenant_id, "missing", duration_hours=24)
    with pytest.raises(NotFoundError):
        service.subscribe(9999, VIP_PLAN_CODE, duration_hours=24)


def test_cancel_subscription_falls_back(service: EntitlementService, database: Database) -> None:
    tenant_id = _make_tenant(database)
    service.subscribe(tenant_id, SVIP_PLAN_CODE, duration_hours=720)

    assert service.cancel_subscription(tenant_id) == 1

    assert service.entitlements(tenant_id).plan_code == FREE_PLAN_CODE


def test_renewing_same_plan_twice_keeps_plan_and_extends_expiry(
    service: EntitlementService, clock: FakeClock, database: Database
) -> None:
    """连续两次开通同一套餐不能出现「旧订阅已取消、新订阅未开始」的空档。"""
    tenant_id = _make_tenant(database)

    service.subscribe(tenant_id, VIP_PLAN_CODE, duration_hours=720)
    service.subscribe(tenant_id, VIP_PLAN_CODE, duration_hours=720)

    snapshot = service.entitlements(tenant_id)
    assert snapshot.plan_code == VIP_PLAN_CODE
    assert snapshot.expires_at == clock.now + timedelta(hours=1440)


def test_upgrade_quote_credits_remaining_months(
    service: EntitlementService, database: Database
) -> None:
    tenant_id = _make_tenant(database)
    service.subscribe(tenant_id, VIP_PLAN_CODE, duration_hours=1440)  # 剩余 2 个月

    one_month = service.quote_upgrade(tenant_id, SVIP_PLAN_CODE, duration_hours=720)
    assert one_month["upgrade"] is True
    assert one_month["remaining_months"] == 2
    assert one_month["credit_months"] == 1
    assert one_month["list_price"] == 199
    assert one_month["credit"] == 99
    assert one_month["payable"] == 100

    three_months = service.quote_upgrade(tenant_id, SVIP_PLAN_CODE, duration_hours=2160)
    assert three_months["remaining_months"] == 2
    assert three_months["credit_months"] == 2
    assert three_months["list_price"] == 597
    assert three_months["credit"] == 198
    assert three_months["payable"] == 399


def test_quote_does_not_credit_same_plan_or_downgrade(
    service: EntitlementService, database: Database
) -> None:
    tenant_id = _make_tenant(database)
    service.subscribe(tenant_id, SVIP_PLAN_CODE, duration_hours=720)

    renewal = service.quote_upgrade(tenant_id, SVIP_PLAN_CODE, duration_hours=720)
    assert renewal["upgrade"] is False
    assert renewal["credit"] == 0
    assert renewal["payable"] == 199

    downgrade = service.quote_upgrade(tenant_id, VIP_PLAN_CODE, duration_hours=720)
    assert downgrade["upgrade"] is False
    assert downgrade["credit"] == 0
    assert downgrade["payable"] == 99


# ---------------------------------------------------------------------------
# 租户覆盖与配额
# ---------------------------------------------------------------------------


def test_override_wins_and_can_be_scheduled(
    service: EntitlementService, clock: FakeClock, database: Database
) -> None:
    tenant_id = _make_tenant(database)

    service.set_override(tenant_id, "quota.assets", 42)
    assert service.entitlements(tenant_id).quota_assets == 42
    assert service.entitlements(tenant_id).source == "override"

    service.set_override(
        tenant_id,
        "quota.assets",
        77,
        effective_from=clock.now + timedelta(days=1),
    )
    assert service.entitlements(tenant_id).quota_assets == 42

    clock.advance(hours=25)
    assert service.entitlements(tenant_id).quota_assets == 77


def test_override_validation(service: EntitlementService, database: Database) -> None:
    tenant_id = _make_tenant(database)

    with pytest.raises(InputError):
        service.set_override(tenant_id, "unknown.key", 1)
    with pytest.raises(InputError):
        service.set_override(tenant_id, "quota.assets", 0)
    with pytest.raises(NotFoundError):
        service.set_override(9999, "quota.assets", 10)


def test_quota_assertions(service: EntitlementService, database: Database) -> None:
    tenant_id = _make_tenant(database)

    service.assert_asset_quota(tenant_id, 9)
    with pytest.raises(QuotaExceededError) as excinfo:
        service.assert_asset_quota(tenant_id, 10)
    assert excinfo.value.detail["limit"] == 10
    assert excinfo.value.detail["used"] == 10


def test_unlimited_plan_never_raises(
    service: EntitlementService, default_tenant: dict[str, object]
) -> None:
    snapshot = service.assert_asset_quota(int(default_tenant["id"]), 10_000)
    assert snapshot.unlimited is True


def test_usage_reports_limit_and_remaining(service: EntitlementService, database: Database) -> None:
    tenant_id = _make_tenant(database)
    service.set_override(tenant_id, "quota.assets", 25)

    usage = service.usage(tenant_id)

    assert usage["assets"]["limit"] == 25
    assert usage["assets"]["used"] == 0
    assert usage["assets"]["remaining"] == 25
    assert 720 in usage["default_durations"]


def test_admin_asset_creation_enforces_quota(
    service: EntitlementService, settings: Settings, database: Database
) -> None:
    tenant_id = _make_tenant(database)
    security = SecurityServices.from_settings(settings)
    admin = AdminService(
        settings=settings,
        database=database,
        security=security,
        lists=ListRepository(database),
        recorder=FindingRecorder(database),
        capability_registry=CapabilityRegistry(),
        settings_store=SettingsStore(settings=settings, database=database),
        entitlements=service,
        tenant_id=tenant_id,
    )

    for index in range(10):
        admin.add_asset(value=f"brand{index}.com")

    with pytest.raises(QuotaExceededError):
        admin.add_asset(value="overflow.example.com")


def test_subscribe_rejects_suspended_tenant(
    service: EntitlementService, database: Database
) -> None:
    from app.db.enums import TenantStatus

    tenant_id = _make_tenant(database)
    with database.session_scope() as session:
        tenant = session.get(Tenant, tenant_id)
        assert tenant is not None
        tenant.status = TenantStatus.SUSPENDED

    with pytest.raises(ConflictError):
        service.subscribe(tenant_id, VIP_PLAN_CODE, duration_hours=720)
