"""A 端平台服务测试：租户、成员、权益与公告。"""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from app.core.config import Edition, Settings
from app.core.errors import InputError, NotFoundError
from app.db.enums import (
    AnnouncementAudience,
    AnnouncementKind,
    TenantStatus,
    UserRole,
    UserStatus,
)
from app.db.models import Tenant
from app.db.session import Database
from app.services.accounts import AccountService
from app.services.announcements import effective_announcements
from app.services.plans import EntitlementService
from app.services.platform import PlatformService
from app.services.tenancy import TenantRegistry

STRONG_PASSWORD = "S3cure-Passw0rd!2026"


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
def accounts(settings: Settings, database: Database) -> AccountService:
    service = AccountService(settings=settings, database=database)
    service.ensure_default_tenant()
    return service


@pytest.fixture()
def platform(
    settings: Settings,
    database: Database,
    accounts: AccountService,
    clock: FakeClock,
) -> PlatformService:
    entitlements = EntitlementService(database=database, clock=clock)
    entitlements.ensure_default_plans()
    return PlatformService(
        database=database,
        accounts=accounts,
        entitlements=entitlements,
        tenants=TenantRegistry(database=database),
        clock=clock,
    )


# ---------------------------------------------------------------------------
# 租户
# ---------------------------------------------------------------------------


def test_platform_bootstrap_is_idempotent(accounts: AccountService) -> None:
    first = accounts.ensure_platform_admin(
        "root", STRONG_PASSWORD, tenant_slug="platform", tenant_name="平台运营"
    )
    second = accounts.ensure_platform_admin(
        "root", "An0ther-Passw0rd!2026", tenant_slug="platform", tenant_name="平台运营"
    )

    assert first is not None
    assert second is None  # 已存在管理员时绝不覆盖密码


def test_platform_bootstrap_allows_default_weak_password(accounts: AccountService) -> None:
    created = accounts.ensure_platform_admin(
        "root", "123456", tenant_slug="platform", tenant_name="平台运营"
    )

    assert created is not None
    login = accounts.authenticate("root", "123456", tenant_slug="platform")
    assert login.principal.role is UserRole.OWNER


def test_platform_full_access_promotes_existing_analyst(accounts: AccountService) -> None:
    tenant = accounts.ensure_tenant(
        "platform", "平台运营", plan_code="internal", allow_reserved=True
    )
    accounts.create_user(
        tenant_id=int(tenant["id"]),
        username="operator",
        password=STRONG_PASSWORD,
        role=UserRole.ANALYST,
    )

    promoted = accounts.ensure_platform_full_access("platform")

    assert promoted == 1
    login = accounts.authenticate("operator", STRONG_PASSWORD, tenant_slug="platform")
    assert login.principal.role is UserRole.OWNER


def test_registration_cannot_take_reserved_slug(settings: Settings, database: Database) -> None:
    settings.auth.allow_registration = True
    service = AccountService(settings=settings, database=database)
    service.ensure_default_tenant()

    with pytest.raises(InputError):
        service.register_tenant(
            slug="platform",
            name="Fake",
            username="owner",
            password=STRONG_PASSWORD,
        )


def test_create_and_update_tenant(platform: PlatformService) -> None:
    created = platform.create_tenant(
        slug="acme",
        name="Acme 金融",
        owner_username="acme_owner",
        owner_password=STRONG_PASSWORD,
    )
    tenant_id = int(created["tenant"]["id"])

    updated = platform.update_tenant(
        tenant_id,
        name="Acme 集团",
        status=TenantStatus.SUSPENDED,
        max_sessions=2,
    )
    assert updated["name"] == "Acme 集团"
    assert updated["status"] == "suspended"
    assert updated["max_sessions"] == 2

    detail = platform.tenant_detail(tenant_id)
    assert detail["tenant"]["name"] == "Acme 集团"
    assert detail["users"][0]["username"] == "acme_owner"


def test_update_tenant_validation(platform: PlatformService) -> None:
    with pytest.raises(NotFoundError):
        platform.update_tenant(9999, name="Ghost")
    tenant = platform.create_tenant(
        slug="acme",
        name="Acme",
        owner_username="acme_owner",
        owner_password=STRONG_PASSWORD,
    )
    with pytest.raises(InputError):
        platform.update_tenant(int(tenant["tenant"]["id"]), max_sessions=999)


def test_update_user_cannot_remove_last_owner(
    platform: PlatformService, accounts: AccountService
) -> None:
    created = platform.create_tenant(
        slug="acme",
        name="Acme",
        owner_username="acme_owner",
        owner_password=STRONG_PASSWORD,
    )
    tenant_id = int(created["tenant"]["id"])
    owner_id = int(created["owner"]["id"])

    with pytest.raises(InputError):
        platform.update_user(tenant_id, owner_id, role=UserRole.ADMIN)
    with pytest.raises(InputError):
        platform.update_user(tenant_id, owner_id, status=UserStatus.DISABLED)


def test_platform_password_reset_revokes_sessions(
    platform: PlatformService, accounts: AccountService
) -> None:
    created = platform.create_tenant(
        slug="acme",
        name="Acme",
        owner_username="acme_owner",
        owner_password=STRONG_PASSWORD,
    )
    tenant_id = int(created["tenant"]["id"])
    owner_id = int(created["owner"]["id"])
    session = accounts.authenticate(
        "acme_owner", STRONG_PASSWORD, tenant_slug="acme", client_hash=""
    )

    updated = platform.update_user(tenant_id, owner_id, new_password="R3set-Passw0rd!2026")

    assert updated["must_change_password"] is True
    assert accounts.resolve_session(session.session_token) is None


# ---------------------------------------------------------------------------
# 权益
# ---------------------------------------------------------------------------


def test_platform_grants_subscription_and_override(
    platform: PlatformService, accounts: AccountService
) -> None:
    created = platform.create_tenant(
        slug="acme",
        name="Acme",
        owner_username="acme_owner",
        owner_password=STRONG_PASSWORD,
    )
    tenant_id = int(created["tenant"]["id"])

    platform.subscribe(tenant_id, "vip", duration_hours=720)
    assert platform.entitlements(tenant_id)["plan_code"] == "vip"
    assert platform.entitlements(tenant_id)["quota_assets"] == 100

    platform.set_override(tenant_id, "quota.assets", 12)
    assert platform.entitlements(tenant_id)["quota_assets"] == 12

    platform.cancel_subscription(tenant_id)
    assert platform.entitlements(tenant_id)["quota_assets"] == 12


def test_plan_entitlement_is_scheduled(platform: PlatformService, clock: FakeClock) -> None:
    platform.set_plan_entitlement(
        "vip", quota_assets=150, effective_from=clock.now + timedelta(days=1)
    )

    now = next(item for item in platform.list_plans() if item["code"] == "vip")
    assert now["quota_assets"] == 100

    clock.advance(hours=25)
    later = next(item for item in platform.list_plans() if item["code"] == "vip")
    assert later["quota_assets"] == 150


# ---------------------------------------------------------------------------
# 公告
# ---------------------------------------------------------------------------


def test_announcement_effective_from_and_audience(
    platform: PlatformService, clock: FakeClock, database: Database
) -> None:
    other = _make_tenant(database, "other", "Other")
    platform.create_announcement(
        title="欢迎使用",
        body="全体公告",
        effective_from=clock.now + timedelta(hours=1),
    )
    platform.create_announcement(
        title="专属通知",
        audience=AnnouncementAudience.TENANT,
        tenant_id=other,
        kind=AnnouncementKind.BENEFIT,
    )

    assert platform.effective_announcements(1) == []

    clock.advance(hours=1)
    visible_default = platform.effective_announcements(1)
    visible_other = platform.effective_announcements(other)

    assert [item["title"] for item in visible_default] == ["欢迎使用"]
    assert {item["title"] for item in visible_other} == {"欢迎使用", "专属通知"}


def test_announcement_draft_and_expiry(platform: PlatformService, clock: FakeClock) -> None:
    draft = platform.create_announcement(title="草稿", published=False)
    platform.create_announcement(title="限时公告", expires_at=clock.now + timedelta(hours=1))

    assert draft["published"] is False
    assert [item["title"] for item in platform.effective_announcements(1)] == ["限时公告"]

    clock.advance(hours=2)
    assert platform.effective_announcements(1) == []


def test_announcement_validation_and_update(platform: PlatformService) -> None:
    with pytest.raises(InputError):
        platform.create_announcement(title="  ")
    with pytest.raises(InputError):
        platform.create_announcement(
            title="x", audience=AnnouncementAudience.TENANT, tenant_id=None
        )
    with pytest.raises(NotFoundError):
        platform.create_announcement(
            title="x", audience=AnnouncementAudience.TENANT, tenant_id=9999
        )

    created = platform.create_announcement(title="原题")
    updated = platform.update_announcement(int(created["id"]), title="新题", published=False)
    assert updated["title"] == "新题"
    assert updated["published"] is False

    platform.delete_announcement(int(created["id"]))
    with pytest.raises(NotFoundError):
        platform.update_announcement(int(created["id"]), title="again")


def test_business_platform_service_is_not_assembled(settings: Settings) -> None:
    from app.context import build_context

    business = settings.model_copy(update={"edition": Edition.BUSINESS})
    context = build_context(business)
    try:
        assert context.platform is None
    finally:
        context.close()


def _make_tenant(database: Database, slug: str, name: str) -> int:
    with database.session_scope() as session:
        tenant = Tenant(slug=slug, name=name, plan_code="free")
        session.add(tenant)
        session.flush()
        return tenant.id


def test_effective_announcements_helper_filters_by_tenant(
    platform: PlatformService, database: Database
) -> None:
    other = _make_tenant(database, "other2", "Other2")
    platform.create_announcement(title="全体", audience=AnnouncementAudience.ALL)
    platform.create_announcement(
        title="仅他租户", audience=AnnouncementAudience.TENANT, tenant_id=other
    )

    default_items = effective_announcements(database, 1)
    other_items = effective_announcements(database, other)

    assert [item["title"] for item in default_items] == ["全体"]
    assert {item["title"] for item in other_items} == {"全体", "仅他租户"}


def test_user_listing_is_tenant_scoped(platform: PlatformService) -> None:
    created = platform.create_tenant(
        slug="acme",
        name="Acme",
        owner_username="acme_owner",
        owner_password=STRONG_PASSWORD,
    )
    tenant_id = int(created["tenant"]["id"])

    detail = platform.tenant_detail(tenant_id)

    assert all(user["tenant_id"] == tenant_id for user in detail["users"])
