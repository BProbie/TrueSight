"""租户读模型与设置租户隔离测试。"""

from __future__ import annotations

import pytest
from app.core.config import Settings
from app.core.errors import InputError, NotFoundError
from app.db.enums import TenantStatus
from app.db.models import Tenant
from app.db.session import Database
from app.services.accounts import AccountService
from app.services.settings_store import SettingsStore
from app.services.tenancy import TenantRegistry


class SteppedClock:
    def __init__(self) -> None:
        self.value = 1000.0

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


@pytest.fixture()
def accounts(settings: Settings, database: Database) -> AccountService:
    service = AccountService(settings=settings, database=database)
    service.ensure_default_tenant()
    return service


def test_registry_reads_default_tenant(database: Database, accounts: AccountService) -> None:
    registry = TenantRegistry(database=database)
    runtime = registry.default()

    assert runtime.slug == "default"
    assert runtime.is_active is True
    assert registry.by_slug("DEFAULT") is not None
    assert registry.get(runtime.id) is not None


def test_registry_cache_invalidation(database: Database, accounts: AccountService) -> None:
    clock = SteppedClock()
    registry = TenantRegistry(database=database, clock=clock, cache_ttl_seconds=10)
    tenant = registry.default()

    with database.session_scope() as session:
        record = session.get(Tenant, tenant.id)
        assert record is not None
        record.name = "改名后的租户"

    # 缓存未过期：仍是旧值（避免每个请求都查库）。
    assert registry.default().name != "改名后的租户"

    registry.invalidate(tenant.id)
    assert registry.default().name == "改名后的租户"

    # TTL 到期后自动刷新。
    with database.session_scope() as session:
        record = session.get(Tenant, tenant.id)
        assert record is not None
        record.name = "第二次改名"
    clock.advance(11)
    assert registry.default().name == "第二次改名"


def test_registry_surfaces_suspension(database: Database, accounts: AccountService) -> None:
    registry = TenantRegistry(database=database)
    tenant = registry.default()

    with database.session_scope() as session:
        record = session.get(Tenant, tenant.id)
        assert record is not None
        record.status = TenantStatus.SUSPENDED
    registry.invalidate()

    assert registry.default().is_active is False


def test_registry_missing_tenant_raises(database: Database) -> None:
    registry = TenantRegistry(database=database)
    assert registry.get(9999) is None
    assert registry.by_slug("missing") is None
    with pytest.raises(NotFoundError):
        registry.require(9999)


# ---------------------------------------------------------------------------
# 设置租户隔离
# ---------------------------------------------------------------------------


def test_default_tenant_settings_still_write_back(settings: Settings, database: Database) -> None:
    store = SettingsStore(settings=settings, database=database)
    store.apply({"ui.findings_page_size": 25})

    assert settings.ui.findings_page_size == 25
    assert store.view("ui.findings_page_size").value == 25
    assert store.view("ui.findings_page_size").source == "override"


def test_non_default_tenant_overrides_are_isolated(settings: Settings, database: Database) -> None:
    default_store = SettingsStore(settings=settings, database=database)
    other_store = default_store.for_tenant(2)

    other_store.apply({"ui.findings_page_size": 40})

    # 其他租户的覆盖不影响默认租户与进程设置。
    assert settings.ui.findings_page_size == 10
    assert default_store.overrides() == {}
    assert other_store.overrides() == {"ui.findings_page_size": 40}
    assert other_store.view("ui.findings_page_size").value == 40


def test_non_default_tenant_reset_does_not_touch_global(
    settings: Settings, database: Database
) -> None:
    default_store = SettingsStore(settings=settings, database=database)
    other_store = default_store.for_tenant(2)
    default_store.apply({"ui.findings_page_size": 30})
    other_store.apply({"ui.findings_page_size": 40})

    other_store.reset(scope="ui")

    assert settings.ui.findings_page_size == 30
    assert other_store.view("ui.findings_page_size").value == 30
    assert other_store.view("ui.findings_page_size").source == "default"


def test_non_default_tenant_load_is_a_noop(settings: Settings, database: Database) -> None:
    default_store = SettingsStore(settings=settings, database=database)
    other_store = default_store.for_tenant(2)
    other_store.apply({"protection_level": 4})

    assert other_store.load() == []
    assert settings.protection_level == 2


def test_settings_store_rejects_unknown_keys_for_any_tenant(
    settings: Settings, database: Database
) -> None:
    store = SettingsStore(settings=settings, database=database).for_tenant(2)
    with pytest.raises(InputError):
        store.apply({"database_url": "sqlite:///evil.db"})
