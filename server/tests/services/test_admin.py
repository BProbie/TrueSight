"""``app.services.admin`` 的单元测试。

核心契约
--------
1. **密钥只进不出**：任何视图都不含明文或密文（只有遮蔽值与「已配置」标记）。
2. **写操作必留审计**：每次变更都落一条 ``audit_logs``（且只存客户端标识哈希）。
3. **名单改动立即生效**：资产/名单变更后快照缓存被主动失效。
4. **错误语义清晰**：重复项 → ``Conflict``，找不到 → ``NotFound``，非法输入 → ``Input``。
5. **缺能力不致命**：未装配的调度器/举报/处置只影响对应动作，其余页面照常。
"""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from app.core.config import Settings
from app.core.degradation import CapabilityRegistry
from app.core.errors import ConflictError, InputError, NotFoundError
from app.core.security import SecurityServices
from app.db.base import utcnow
from app.db.enums import (
    AssetKind,
    FindingSource,
    FindingStatus,
    Intent,
    ListEntryKind,
    ListType,
    RiskLevel,
    TaskKind,
    TaskStatus,
)
from app.db.models import (
    AbuseReportRecord,
    AuditLogRecord,
    Finding,
    FindingEvidence,
    LlmProviderRecord,
    ReportSubmission,
    TaskRecord,
)
from app.db.session import Database
from app.engine.contracts import SiteAssessment, Verdict
from app.engine.reporting import ReportingPipeline
from app.llm.assembly import encrypt_api_key
from app.services.abuse import AbuseService
from app.services.admin import (
    ACTION_ASSET_CREATE,
    ACTION_FINDING_DISPOSE,
    ACTION_FINDING_REVIEW,
    ACTION_LIST_CREATE,
    ACTION_LOG_EXPORT,
    ACTION_PROVIDER_CREATE,
    ACTION_SERVICE_TOGGLE,
    ACTION_SETTINGS_RESET,
    PURPOSE_NAMES,
    AdminService,
)
from app.services.disposition import DispositionOutcome, DispositionService
from app.services.evidence import EvidenceCollector, EvidenceStore
from app.services.findings import FindingRecorder
from app.services.lists import ListRepository
from app.services.settings_store import SettingsStore
from app.utils.ssrf import SsrfGuard
from sqlalchemy import func, select

API_KEY = "sk-secret-value-1234567890"


def make_settings() -> Settings:
    return Settings(_env_file=None, secret_key="unit-test-key")  # type: ignore[arg-type]


class StubScheduler:
    """假调度器：只实现 ``AdminService`` 用到的那几个方法。"""

    def __init__(self, *, available: bool = True) -> None:
        self.available = available
        self.started = 0
        self.shutdown_calls = 0
        self.rescheduled = 0
        self.ran: list[TaskKind] = []

    @property
    def running(self) -> bool:
        return self.started > 0 and self.shutdown_calls == 0

    def describe(self) -> dict[str, Any]:
        return {"enabled": True, "running": self.running, "jobs": []}

    def start(self) -> bool:
        self.started += 1
        self.shutdown_calls = 0
        return True

    def shutdown(self) -> None:
        self.shutdown_calls += 1

    def reschedule(self) -> list[dict[str, Any]]:
        self.rescheduled += 1
        return []

    async def run_now(
        self, kind: TaskKind, *, payload: dict[str, Any] | None = None, target_value: str = ""
    ) -> Any:
        from app.db.enums import TaskStatus
        from app.scheduler.runner import TaskOutcome

        self.ran.append(kind)
        return TaskOutcome(task_id=1, kind=kind, status=TaskStatus.SKIPPED)


def make_admin(
    database: Database,
    *,
    scheduler: Any = None,
    abuse: Any = None,
    disposition: Any = None,
    lists: ListRepository | None = None,
    settings: Settings | None = None,
) -> AdminService:
    active = settings or make_settings()
    security = SecurityServices.from_settings(active)
    return AdminService(
        settings=active,
        database=database,
        security=security,
        lists=lists or ListRepository(database),
        recorder=FindingRecorder(database),
        capability_registry=CapabilityRegistry(),
        settings_store=SettingsStore(settings=active, database=database),
        scheduler=scheduler,
        abuse=abuse,
        disposition=disposition,
    )


def _add_finding(
    database: Database,
    *,
    domain: str = "fake.example",
    score: int = 88,
    status: FindingStatus = FindingStatus.PENDING_REVIEW,
) -> int:
    finding = FindingRecorder(database).upsert(
        domain=domain,
        url=f"https://{domain}/login",
        source=FindingSource.REPORT,
        assessment=SiteAssessment(
            domain=domain,
            verdict=Verdict.DANGEROUS,
            score=score,
            risk_level=RiskLevel.HIGH,
            intent=Intent.PHISHING,
            reasons=("页面存在仿冒登录表单",),
        ),
        protected_asset="example.com",
    )
    if status is not FindingStatus.PENDING_REVIEW:
        with database.session_scope() as session:
            row = session.get(Finding, finding.id)
            assert row is not None
            row.status = status
    return finding.id


def _audit_rows(database: Database) -> list[AuditLogRecord]:
    with database.session_scope() as session:
        rows = list(session.execute(select(AuditLogRecord)).scalars())
        for row in rows:
            session.expunge(row)
        return rows


# ---------------------------------------------------------------------------
# 首页
# ---------------------------------------------------------------------------


def test_overview_reports_counts(database: Database) -> None:
    _add_finding(database)
    _add_finding(database, domain="other.example", status=FindingStatus.CONFIRMED)
    with database.session_scope() as session:
        session.add(ReportSubmission(target_domain="fake.example", submitter_hash="a" * 64))

    overview = make_admin(database).overview()

    assert overview["counts"]["findings"] == 2
    assert overview["counts"]["pending_review"] == 1
    assert overview["counts"]["confirmed"] == 1
    assert overview["counts"]["submissions"] == 1
    assert overview["by_risk"][RiskLevel.HIGH.value] == 2
    assert overview["by_intent"][Intent.PHISHING.value] == 2
    assert overview["protection_level"] == 2
    assert overview["mode"] == "local"
    assert overview["last_finding_at"] is not None


def test_overview_is_serialisable_when_empty(database: Database) -> None:
    import json

    overview = make_admin(database).overview()

    assert json.loads(json.dumps(overview, ensure_ascii=False)) == overview
    assert overview["counts"]["findings"] == 0
    assert overview["last_finding_at"] is None
    assert overview["evidence_bytes"] == 0


# ---------------------------------------------------------------------------
# 服务
# ---------------------------------------------------------------------------


def test_service_state_lists_capabilities_and_warnings(database: Database) -> None:
    state = make_admin(database).service_state()

    assert state["features"]["goto_enabled"] is True
    assert state["capabilities"]
    assert {"capability", "state", "reason"} <= set(state["capabilities"][0])
    llm = state["services"]["llm"]
    assert llm["providers"] == 0
    assert llm["enabled"] == 0
    # 没配模型时必须明确告知「哪些能力会降级」，而不是只回一个 0
    assert llm["available"] is False
    assert llm["report_ready"] is False
    assert set(llm["missing_purposes"]) == {"VISION", "SOURCE", "TEXT", "REPORT"}
    assert llm["degradation"]
    assert isinstance(state["warnings"], list)


def test_capability_state_reflects_the_registry(database: Database) -> None:
    settings = make_settings()
    registry = CapabilityRegistry()
    from app.core.degradation import Capability, CapabilityState

    registry.set_unavailable(Capability.CRAWLER, reason="管理员关闭")
    admin = AdminService(
        settings=settings,
        database=database,
        security=SecurityServices.from_settings(settings),
        lists=ListRepository(database),
        recorder=FindingRecorder(database),
        capability_registry=registry,
        settings_store=SettingsStore(settings=settings, database=database),
    )

    entry = next(item for item in admin.capabilities() if item["capability"] == "crawler")

    assert entry["state"] == CapabilityState.UNAVAILABLE.value
    assert entry["manual"] is True


def test_set_feature_toggles_and_audits(database: Database) -> None:
    admin = make_admin(database)

    result = admin.set_feature("report_enabled", False, client_key="client-1")

    assert result["enabled"] is False
    assert admin._settings.features.report_enabled is False
    assert result["setting"]["source"] == "override"
    audit = _audit_rows(database)[-1]
    assert audit.action == ACTION_SERVICE_TOGGLE
    assert audit.target == "report_enabled"
    assert audit.detail["enabled"] is False
    assert audit.actor == "local-admin"
    assert len(audit.ip_hash) == 64


def test_set_feature_rejects_unknown_keys(database: Database) -> None:
    admin = make_admin(database)
    with pytest.raises(InputError):
        admin.set_feature("nope_enabled", True)
    assert _audit_rows(database) == []


def test_schedule_toggle_starts_and_stops_the_scheduler(database: Database) -> None:
    scheduler = StubScheduler()
    admin = make_admin(database, scheduler=scheduler)

    started = admin.set_feature("schedule_enabled", True)
    assert scheduler.started == 1
    assert "已启动" in started["scheduler_note"]

    stopped = admin.set_feature("schedule_enabled", False)
    assert scheduler.shutdown_calls == 1
    assert "已停止" in stopped["scheduler_note"]


async def test_run_task_delegates_to_the_scheduler(database: Database) -> None:
    scheduler = StubScheduler()
    admin = make_admin(database, scheduler=scheduler)

    result = await admin.run_task(TaskKind.FORENSICS, payload={"limit": 5})

    assert scheduler.ran == [TaskKind.FORENSICS]
    assert result["kind"] == TaskKind.FORENSICS.value
    assert _audit_rows(database)[-1].action == "task.run"


async def test_run_task_without_scheduler_is_a_conflict(database: Database) -> None:
    admin = make_admin(database)
    with pytest.raises(ConflictError):
        await admin.run_task(TaskKind.FORENSICS)


# ---------------------------------------------------------------------------
# 模型
# ---------------------------------------------------------------------------


async def test_providers_list_masks_the_key(database: Database) -> None:
    settings = make_settings()
    box = SecurityServices.from_settings(settings).secret_box
    with database.session_scope() as session:
        session.add(
            LlmProviderRecord(
                name="siliconflow",
                base_url="https://api.siliconflow.cn/v1",
                api_key_encrypted=encrypt_api_key(box, API_KEY),
                purpose_models={"REPORT": "Qwen/Qwen2.5-7B-Instruct"},
            )
        )

    payload = await make_admin(database).providers()

    provider = payload["providers"][0]
    assert provider["key_configured"] is True
    assert provider["api_key"].startswith("sk-")
    assert provider["api_key"].endswith(API_KEY[-4:])
    blob = str(payload)
    assert API_KEY not in blob
    assert "gAAAA" not in blob  # Fernet 密文一律不外传
    assert payload["assembly"]["loaded"] == ["siliconflow"]
    assert payload["purposes"] == list(PURPOSE_NAMES)


async def test_providers_reports_unreadable_ciphertext(database: Database) -> None:
    foreign = SecurityServices.from_settings(
        Settings(_env_file=None, secret_key="another-key")  # type: ignore[arg-type]
    ).secret_box
    with database.session_scope() as session:
        session.add(
            LlmProviderRecord(
                name="broken",
                base_url="https://api.example.test/v1",
                api_key_encrypted=encrypt_api_key(foreign, API_KEY),
                purpose_models={"TEXT": "m"},
            )
        )

    payload = await make_admin(database).providers()

    assert payload["providers"][0]["api_key"] == "已配置（无法解密）"
    assert API_KEY not in str(payload)


async def test_providers_explain_every_purpose(database: Database) -> None:
    payload = await make_admin(database).providers()

    guide = {item["key"]: item for item in payload["purpose_guide"]}
    assert set(guide) == {"VISION", "SOURCE", "TEXT", "REPORT", "GENERAL"}
    # 说明必须解释「做什么」，而不是只给一个英文缩写
    assert "报告" in guide["REPORT"]["description"]
    assert "兜底" in guide["GENERAL"]["description"]
    assert guide["VISION"]["recommended"] is True


async def test_providers_guide_the_user_when_no_ai_is_configured(database: Database) -> None:
    guidance = (await make_admin(database).providers())["guidance"]

    assert guidance["configured"] is False
    assert guidance["available"] is False
    assert guidance["report_ready"] is False
    assert guidance["steps"]
    assert {item["key"] for item in guidance["features"]} == {
        "report",
        "vision",
        "source",
        "text",
    }
    assert set(guidance["missing_purposes"]) == {"VISION", "SOURCE", "TEXT", "REPORT"}


async def test_providers_report_the_purposes_that_are_still_missing(
    database: Database,
) -> None:
    admin = make_admin(database)
    admin.create_provider(
        name="siliconflow",
        base_url="https://api.siliconflow.cn/v1",
        api_key=API_KEY,
        purpose_models={"REPORT": "Qwen/Qwen2.5-7B-Instruct"},
    )

    guidance = (await admin.providers())["guidance"]

    assert guidance["configured"] is True
    assert guidance["available"] is True
    assert guidance["report_ready"] is True
    assert set(guidance["missing_purposes"]) == {"VISION", "SOURCE", "TEXT"}
    assert guidance["fallbacks"]
    assert "补上" in guidance["steps"][0]


async def test_providers_treat_general_as_a_fallback_for_every_purpose(
    database: Database,
) -> None:
    admin = make_admin(database)
    admin.create_provider(
        name="siliconflow",
        base_url="https://api.siliconflow.cn/v1",
        api_key=API_KEY,
        purpose_models={"GENERAL": "Qwen/Qwen2.5-7B-Instruct"},
    )

    guidance = (await admin.providers())["guidance"]

    assert guidance["missing_purposes"] == []
    assert guidance["report_ready"] is True


def test_service_status_uses_the_same_availability_rule(database: Database) -> None:
    """服务页的 AI 状态与模型页的装载口径必须一致，否则用户会看到两套结论。"""
    admin = make_admin(database)
    admin.create_provider(
        name="siliconflow",
        base_url="https://api.siliconflow.cn/v1",
        api_key=API_KEY,
        purpose_models={"REPORT": "m"},
    )

    llm = admin.service_state()["services"]["llm"]

    assert llm["available"] is True
    assert llm["report_ready"] is True
    assert set(llm["missing_purposes"]) == {"VISION", "SOURCE", "TEXT"}


def test_create_and_delete_provider(database: Database) -> None:
    admin = make_admin(database)
    created = admin.create_provider(
        name="siliconflow",
        base_url="https://api.siliconflow.cn/v1",
        api_key=API_KEY,
        purpose_models={"REPORT": "m1", "UNKNOWN": "m2"},
    )

    assert created["name"] == "siliconflow"
    assert created["purpose_models"] == {"REPORT": "m1"}  # 未知分工被过滤
    assert created["key_configured"] is True
    assert API_KEY not in str(created)

    with database.session_scope() as session:
        row = session.execute(select(LlmProviderRecord)).scalar_one()
        assert row.api_key_encrypted != API_KEY  # 落库的是密文
        session.expunge(row)

    with pytest.raises(ConflictError):
        admin.create_provider(
            name="siliconflow", base_url="https://x.test/v1", api_key="another-key"
        )

    assert admin.delete_provider("siliconflow")["deleted"] is True
    with pytest.raises(NotFoundError):
        admin.delete_provider("siliconflow")

    assert [row.action for row in _audit_rows(database)] == [
        ACTION_PROVIDER_CREATE,
        "provider.delete",
    ]


def test_create_provider_validates_input(database: Database) -> None:
    admin = make_admin(database)
    with pytest.raises(InputError):
        admin.create_provider(name="  ", base_url="https://x.test/v1", api_key=API_KEY)
    with pytest.raises(InputError):
        admin.create_provider(name="x", base_url="https://x.test/v1", api_key="  ")


def test_update_provider_keeps_the_key_when_omitted(database: Database) -> None:
    admin = make_admin(database)
    admin.create_provider(name="p", base_url="https://x.test/v1", api_key=API_KEY)

    with database.session_scope() as session:
        row = session.execute(select(LlmProviderRecord)).scalar_one()
        before = row.api_key_encrypted
        session.expunge(row)

    updated = admin.update_provider("p", enabled=False, priority=3)

    assert updated["enabled"] is False
    assert updated["priority"] == 3
    with database.session_scope() as session:
        row = session.execute(select(LlmProviderRecord)).scalar_one()
        assert row.api_key_encrypted == before
        session.expunge(row)

    rotated = admin.update_provider("p", api_key="sk-rotated-key-9999")
    assert rotated["key_configured"] is True
    with database.session_scope() as session:
        row = session.execute(select(LlmProviderRecord)).scalar_one()
        assert row.api_key_encrypted != before
        session.expunge(row)


def test_update_provider_rejects_unknown_name(database: Database) -> None:
    with pytest.raises(NotFoundError):
        make_admin(database).update_provider("ghost", enabled=False)


# ---------------------------------------------------------------------------
# 名单
# ---------------------------------------------------------------------------


def test_asset_lifecycle_and_cache_invalidation(database: Database) -> None:
    settings = make_settings()
    security = SecurityServices.from_settings(settings)
    lists = ListRepository(database)
    admin = AdminService(
        settings=settings,
        database=database,
        security=security,
        lists=lists,
        recorder=FindingRecorder(database),
        capability_registry=CapabilityRegistry(),
        settings_store=SettingsStore(settings=settings, database=database),
    )

    created = admin.add_asset(value="Example.COM", label="示例品牌", brand_keywords=["finance"])
    assert created["value"] == "example.com"
    assert created["locked"] is True
    # 资产即白名单成员：加入后立即生效（缓存已失效 → 重新读取能看到）
    assert lists.snapshot(force_refresh=True).is_protected("example.com") is True

    with pytest.raises(ConflictError):
        admin.add_asset(value="https://example.com/login")

    updated = admin.update_asset(created["id"], label="新标签", brand_keywords=["投资", "投资"])
    assert updated["label"] == "新标签"
    assert updated["brand_keywords"] == ["投资"]

    disabled = admin.disable_asset(created["id"])
    assert disabled["enabled"] is False
    assert lists.snapshot(force_refresh=True).is_protected("example.com") is False

    with pytest.raises(NotFoundError):
        admin.update_asset(9999, label="x")

    assert [row.action for row in _audit_rows(database)] == [
        ACTION_ASSET_CREATE,
        "asset.update",
        "asset.disable",
    ]


def test_add_asset_validates_the_value(database: Database) -> None:
    admin = make_admin(database)
    with pytest.raises(InputError):
        admin.add_asset(value="   ")


def test_delete_asset_removes_whitelist_identity_and_audits_a_snapshot(
    database: Database,
) -> None:
    settings = make_settings()
    lists = ListRepository(database)
    admin = AdminService(
        settings=settings,
        database=database,
        security=SecurityServices.from_settings(settings),
        lists=lists,
        recorder=FindingRecorder(database),
        capability_registry=CapabilityRegistry(),
        settings_store=SettingsStore(settings=settings, database=database),
    )
    created = admin.add_asset(value="example.com", label="示例品牌", brand_keywords=["投资"])

    result = admin.delete_asset(created["id"], client_key="client-1")

    assert result == {"id": created["id"], "value": "example.com", "deleted": True}
    assert admin.assets() == []
    # 删除后立即不再是白名单成员（缓存被主动失效）
    assert lists.snapshot(force_refresh=True).is_protected("example.com") is False
    # 审计保留删除前快照，误删后能据此重建
    audit = _audit_rows(database)[-1]
    assert audit.action == "asset.delete"
    assert audit.detail == {
        "kind": AssetKind.DOMAIN.value,
        "value": "example.com",
        "label": "示例品牌",
        "brand_keywords": ["投资"],
    }

    with pytest.raises(NotFoundError):
        admin.delete_asset(created["id"])


def test_list_entry_lifecycle(database: Database) -> None:
    admin = make_admin(database)

    created = admin.add_list_entry(
        list_type=ListType.BLACKLIST,
        kind=ListEntryKind.DOMAIN,
        value="Evil.Test",
        reason="已确认仿冒",
    )
    assert created["value"] == "evil.test"
    assert created["enabled"] is True

    with pytest.raises(ConflictError):
        admin.add_list_entry(
            list_type=ListType.BLACKLIST, kind=ListEntryKind.DOMAIN, value="evil.test"
        )

    updated = admin.update_list_entry(
        created["id"], enabled=False, expires_at=utcnow() + timedelta(days=1)
    )
    assert updated["enabled"] is False
    assert updated["expires_at"] is not None

    assert admin.list_entries(list_type=ListType.BLACKLIST)
    assert admin.list_entries(list_type=ListType.WHITELIST) == []

    assert admin.delete_list_entry(created["id"])["deleted"] is True

    with pytest.raises(NotFoundError):
        admin.delete_list_entry(created["id"])

    assert [row.action for row in _audit_rows(database)] == [
        ACTION_LIST_CREATE,
        "list.update",
        "list.delete",
    ]


def test_add_list_entry_validates_the_value(database: Database) -> None:
    admin = make_admin(database)
    with pytest.raises(InputError):
        admin.add_list_entry(list_type=ListType.WHITELIST, kind=ListEntryKind.DOMAIN, value=" ")


def test_update_list_entry_can_change_the_value(database: Database) -> None:
    admin = make_admin(database)
    created = admin.add_list_entry(
        list_type=ListType.BLACKLIST, kind=ListEntryKind.DOMAIN, value="evil.test"
    )
    other = admin.add_list_entry(
        list_type=ListType.BLACKLIST, kind=ListEntryKind.DOMAIN, value="third.test"
    )

    updated = admin.update_list_entry(created["id"], value="Evil2.Test")

    assert updated["value"] == "evil2.test"
    assert updated["list_type"] == ListType.BLACKLIST.value
    assert _audit_rows(database)[-1].action == "list.update"

    # 改成同类别里已存在的值 → 冲突，而不是写出一条重复条目
    with pytest.raises(ConflictError):
        admin.update_list_entry(other["id"], value="evil2.test")

    # 空白值不允许
    with pytest.raises(InputError):
        admin.update_list_entry(other["id"], value="   ")


def test_batch_list_entries_dedupe_and_skip_existing(database: Database) -> None:
    admin = make_admin(database)

    first = admin.add_list_entries_batch(
        list_type=ListType.DICTIONARY,
        kind=ListEntryKind.KEYWORD,
        values=["Brand", "brand", "", "  ", "x" * 600, "Other"],
    )

    assert first == {"added": 2, "skipped": 0, "invalid": 3, "total": 2}
    second = admin.add_list_entries_batch(
        list_type=ListType.DICTIONARY,
        kind=ListEntryKind.KEYWORD,
        values=["brand", "other", "third"],
    )
    assert second["added"] == 1
    assert second["skipped"] == 2
    entries = admin.list_entries(list_type=ListType.DICTIONARY)
    assert {item["value"] for item in entries} == {"brand", "other", "third"}
    assert _audit_rows(database)[-1].action == "list.batch_create"


def test_batch_delete_does_not_touch_protected_assets(database: Database) -> None:
    admin = make_admin(database)
    admin.add_asset(value="example.com")
    entry = admin.add_list_entry(
        list_type=ListType.DICTIONARY, kind=ListEntryKind.KEYWORD, value="brand"
    )

    result = admin.delete_list_entries_batch(ids=[entry["id"], -1, 9999])

    assert result == {"deleted": 1, "missing": 1}
    assert admin.list_entries(list_type=ListType.DICTIONARY) == []
    assert admin.assets()[0]["value"] == "example.com"
    assert _audit_rows(database)[-1].action == "list.batch_delete"


def test_import_preview_does_not_write_until_confirmed(database: Database) -> None:
    admin = make_admin(database)
    content = b"Brand\nbrand\nOther"

    preview = admin.import_list_entries(
        filename="dict.txt",
        content=content,
        list_type=ListType.DICTIONARY,
        kind=ListEntryKind.KEYWORD,
        dry_run=True,
    )

    assert preview["dry_run"] is True
    assert preview["total"] == 2
    assert preview["added"] == 2
    assert admin.list_entries(list_type=ListType.DICTIONARY) == []

    applied = admin.import_list_entries(
        filename="dict.txt",
        content=content,
        list_type=ListType.DICTIONARY,
        kind=ListEntryKind.KEYWORD,
    )

    assert applied["dry_run"] is False
    assert applied["added"] == 2
    assert {item["value"] for item in admin.list_entries(list_type=ListType.DICTIONARY)} == {
        "brand",
        "other",
    }
    assert _audit_rows(database)[-1].action == "list.import"


def test_import_rejects_unsupported_files(database: Database) -> None:
    admin = make_admin(database)
    with pytest.raises(InputError):
        admin.import_list_entries(
            filename="dict.exe",
            content=b"brand",
            list_type=ListType.DICTIONARY,
            kind=ListEntryKind.KEYWORD,
        )


def test_asset_view_exposes_every_field(database: Database) -> None:
    admin = make_admin(database)
    admin.add_asset(value="example.com")

    view = admin.assets()[0]

    assert set(view) == {
        "id",
        "kind",
        "value",
        "registrable_domain",
        "label",
        "brand_keywords",
        "enabled",
        "locked",
        "notes",
        "created_at",
    }
    assert view["kind"] == AssetKind.DOMAIN.value


# ---------------------------------------------------------------------------
# 设置
# ---------------------------------------------------------------------------


def test_settings_view_and_update(database: Database) -> None:
    admin = make_admin(database)

    listed = admin.settings_view()
    assert {item["key"] for item in listed} >= {"protection_level", "features.goto_enabled"}

    updated = admin.update_settings({"protection_level": 4, "crawler.respect_robots": False})

    assert any(item["key"] == "protection_level" and item["value"] == 4 for item in updated)
    assert admin._settings.protection_level == 4
    assert _audit_rows(database)[-1].action == "settings.update"


def test_settings_update_rejects_invalid_values(database: Database) -> None:
    admin = make_admin(database)

    with pytest.raises(InputError):
        admin.update_settings({"protection_level": 99})

    assert admin._settings.protection_level == 2
    assert _audit_rows(database) == []


def test_settings_update_can_start_the_scheduler(database: Database) -> None:
    scheduler = StubScheduler()
    admin = make_admin(database, scheduler=scheduler)

    payload = admin.update_settings({"schedule.enabled": True})

    assert scheduler.started == 1
    assert any(item["key"] == "schedule.note" for item in payload)


def test_settings_update_reschedules_a_running_scheduler(database: Database) -> None:
    scheduler = StubScheduler()
    admin = make_admin(database, scheduler=scheduler)
    admin.set_feature("schedule_enabled", True)

    payload = admin.update_settings({"schedule.forensics_seconds": 900})

    assert scheduler.rescheduled == 1
    assert admin._settings.schedule.forensics_seconds == 900
    note = next(item for item in payload if item["key"] == "schedule.note")
    assert "重建" in note["value"]


def test_settings_update_reports_new_interval_before_the_scheduler_starts(
    database: Database,
) -> None:
    scheduler = StubScheduler()
    admin = make_admin(database, scheduler=scheduler)

    payload = admin.update_settings({"schedule.forensics_seconds": 900})

    assert scheduler.rescheduled == 0
    note = next(item for item in payload if item["key"] == "schedule.note")
    assert "下次启动" in note["value"]


def test_settings_save_all_still_rebuilds_the_running_scheduler(database: Database) -> None:
    """设置页「保存全部」会一起提交 schedule.enabled，间隔变更不能被它吞掉。"""
    scheduler = StubScheduler()
    admin = make_admin(database, scheduler=scheduler)
    admin.set_feature("schedule_enabled", True)

    payload = admin.update_settings({"schedule.enabled": True, "schedule.forensics_seconds": 900})

    assert scheduler.rescheduled == 1
    note = next(item for item in payload if item["key"] == "schedule.note")
    assert "重建" in note["value"]


def test_reset_settings_restores_defaults_and_stops_the_scheduler(
    database: Database,
) -> None:
    scheduler = StubScheduler()
    admin = make_admin(database, scheduler=scheduler)
    admin.add_asset(value="example.com")
    admin.set_feature("schedule_enabled", True)
    admin.update_settings({"protection_level": 4, "schedule.forensics_seconds": 900})

    payload = admin.reset_settings(client_key="client-1")

    assert payload["reset"] == payload["total"] == len(admin.settings_view())
    assert admin._settings.protection_level == 2
    assert admin._settings.schedule.forensics_seconds == 3600
    assert admin._settings.schedule.enabled is False
    assert scheduler.shutdown_calls == 1
    assert "停止" in payload["scheduler_note"]
    assert all(item["source"] == "default" for item in payload["items"])
    # 只重置参数：业务数据（资产）不能被顺手清掉
    assert admin.assets()[0]["value"] == "example.com"
    audit = _audit_rows(database)[-1]
    assert audit.action == ACTION_SETTINGS_RESET
    assert audit.detail["count"] == payload["reset"]


# ---------------------------------------------------------------------------
# 命中与处置
# ---------------------------------------------------------------------------


def test_findings_listing_and_detail(database: Database) -> None:
    finding_id = _add_finding(database)
    with database.session_scope() as session:
        row = session.get(Finding, finding_id)
        assert row is not None
        row.report_markdown = "# 报告正文"
        session.add(
            FindingEvidence(
                finding_id=finding_id,
                kind="html",
                relative_path="a/b.html",
                sha256="b" * 64,
                size_bytes=10,
                context={"http_status": 200},
            )
        )

    admin = make_admin(database)
    listed = admin.findings()
    assert listed[0]["has_report"] is True
    assert "report_markdown" not in listed[0]  # 列表不搬运大字段

    detail = admin.finding_detail(finding_id)
    assert detail["report_markdown"] == "# 报告正文"
    assert detail["evidences"][0]["kind"] == "html"
    assert detail["evidences"][0]["sha256"] == "b" * 64

    assert admin.findings(status=FindingStatus.CONFIRMED) == []


def test_finding_detail_rejects_unknown_id(database: Database) -> None:
    with pytest.raises(NotFoundError):
        make_admin(database).finding_detail(123)


def test_findings_page_filters_and_reports_total(database: Database) -> None:
    """分页要给出**过滤后的总数**，否则前端无法算页数。"""
    _add_finding(database, domain="a.example")
    _add_finding(database, domain="b.example", status=FindingStatus.CONFIRMED)
    _add_finding(database, domain="c.test")
    admin = make_admin(database)

    page = admin.findings_page(limit=2)
    assert page["total"] == 3
    assert len(page["items"]) == 2
    assert page["limit"] == 2

    second = admin.findings_page(limit=2, offset=2)
    assert len(second["items"]) == 1

    confirmed = admin.findings_page(status=FindingStatus.CONFIRMED)
    assert confirmed["total"] == 1
    assert confirmed["items"][0]["domain"] == "b.example"

    by_risk = admin.findings_page(risk_level=RiskLevel.HIGH)
    assert by_risk["total"] == 3

    by_source = admin.findings_page(source=FindingSource.REPORT)
    assert by_source["total"] == 3

    matched = admin.findings_page(keyword="a.EXAMPLE")
    assert matched["total"] == 1
    assert matched["items"][0]["domain"] == "a.example"

    recent = admin.findings_page(window_days=1)
    assert recent["total"] == 3

    with pytest.raises(InputError):
        admin.findings_page(window_days=0)


def test_clear_findings_removes_records_evidence_and_files(
    database: Database, tmp_path: Any
) -> None:
    """清空要连证据文件一起删，并保留「投稿/留痕」记录（只置空外键）。"""
    settings = make_settings()
    admin = AdminService(
        settings=settings,
        database=database,
        security=SecurityServices.from_settings(settings),
        lists=ListRepository(database),
        recorder=FindingRecorder(database),
        capability_registry=CapabilityRegistry(),
        settings_store=SettingsStore(settings=settings, database=database),
    )
    finding_id = _add_finding(database)
    kept_id = _add_finding(database, domain="keep.example", status=FindingStatus.CONFIRMED)
    reported_id = _add_finding(database, domain="reported.example", status=FindingStatus.REPORTED)
    resolved_id = _add_finding(database, domain="resolved.example", status=FindingStatus.RESOLVED)
    with database.session_scope() as session:
        fingerprint = session.execute(
            select(Finding.fingerprint).where(Finding.id == finding_id)
        ).scalar_one()
        session.add(
            FindingEvidence(
                finding_id=finding_id,
                kind="html",
                relative_path=f"{fingerprint}/page.html",
                sha256="a" * 64,
                size_bytes=10,
            )
        )
        session.add(
            ReportSubmission(
                target_domain="fake.example", submitter_hash="c" * 64, finding_id=finding_id
            )
        )
        session.add(AbuseReportRecord(channel="dry_run", status="dry_run", finding_id=finding_id))

    evidence_dir = settings.data_path("evidence") / str(fingerprint)
    evidence_dir.mkdir(parents=True, exist_ok=True)
    (evidence_dir / "page.html").write_text("x", encoding="utf-8")

    result = admin.clear_findings(client_key="c1")

    assert result["deleted"] == 1
    # 保留三类结论记录，但 kept_confirmed 只统计「确认仿冒」，不混入已上报/已解决。
    assert result["kept_confirmed"] == 1
    assert result["evidence_rows"] == 1
    assert result["evidence_dirs_removed"] == 1
    assert result["evidence_dirs_failed"] == 0
    assert not evidence_dir.exists()
    remaining = admin.findings()
    assert {item["id"] for item in remaining} == {kept_id, reported_id, resolved_id}
    statuses = {item["id"]: item["status"] for item in remaining}
    assert statuses[kept_id] == FindingStatus.CONFIRMED.value
    assert statuses[reported_id] == FindingStatus.REPORTED.value
    assert statuses[resolved_id] == FindingStatus.RESOLVED.value

    with database.session_scope() as session:
        assert session.execute(select(func.count()).select_from(FindingEvidence)).scalar_one() == 0
        submission = session.execute(select(ReportSubmission)).scalar_one()
        assert submission.finding_id is None  # 投稿保留，只是不再指向已删命中
        record = session.execute(select(AbuseReportRecord)).scalar_one()
        assert record.finding_id is None

    audit = _audit_rows(database)[-1]
    assert audit.action == "finding.clear"
    assert audit.detail["deleted"] == 1


def test_exclude_confirmed_findings_moves_all_back(database: Database) -> None:
    """批量排除只改确认状态，不碰待处理记录与证据。"""
    admin = make_admin(database)
    first = _add_finding(database, domain="a.example", status=FindingStatus.CONFIRMED)
    second = _add_finding(database, domain="b.example", status=FindingStatus.CONFIRMED)
    pending = _add_finding(database, domain="c.example")

    result = admin.exclude_confirmed_findings(client_key="c1")

    assert result["moved"] == 2
    with database.session_scope() as session:
        rows = {row.id: row.status for row in session.execute(select(Finding)).scalars()}
    assert rows[first] is FindingStatus.DISMISSED
    assert rows[second] is FindingStatus.DISMISSED
    assert rows[pending] is FindingStatus.PENDING_REVIEW
    audit = _audit_rows(database)[-1]
    assert audit.action == "finding.review"
    assert audit.detail["count"] == 2


def test_exclude_confirmed_findings_skips_processed_records(database: Database) -> None:
    """已确定处理的记录已经产生留痕，不能被批量排除悄悄撤回。"""
    admin = make_admin(database)
    processed = _add_finding(database, domain="done.example", status=FindingStatus.CONFIRMED)
    pending = _add_finding(database, domain="todo.example", status=FindingStatus.CONFIRMED)
    with database.session_scope() as session:
        row = session.get(Finding, processed)
        assert row is not None
        row.processed_at = utcnow()
        row.processing_state = "processed"

    result = admin.exclude_confirmed_findings()

    assert result["moved"] == 1
    with database.session_scope() as session:
        assert session.get(Finding, processed).status is FindingStatus.CONFIRMED
        assert session.get(Finding, pending).status is FindingStatus.DISMISSED


def test_review_finding_updates_status(database: Database) -> None:
    finding_id = _add_finding(database)
    admin = make_admin(database)

    confirmed = admin.review_finding(finding_id, decision="confirmed", actor="reviewer")
    assert confirmed["status"] == FindingStatus.CONFIRMED.value
    assert confirmed["reviewed_by"] == "reviewer"
    assert confirmed["reviewed_at"] is not None

    dismissed = admin.review_finding(finding_id, decision="dismissed")
    assert dismissed["status"] == FindingStatus.DISMISSED.value

    with pytest.raises(InputError):
        admin.review_finding(finding_id, decision="maybe")

    assert [row.action for row in _audit_rows(database)] == [
        ACTION_FINDING_REVIEW,
        ACTION_FINDING_REVIEW,
    ]


async def test_dispose_finding_uses_the_disposition_service(
    database: Database, tmp_path: Any
) -> None:
    finding_id = _add_finding(database)
    disposition = DispositionService(
        database=database,
        reporting=ReportingPipeline(),
        evidence=EvidenceCollector(
            store=EvidenceStore(tmp_path / "evidence"),
            database=database,
            fetcher=None,
            tls=None,
            ssrf_guard=SsrfGuard(resolver=lambda _host: ("93.184.216.34",)),
        ),
    )
    admin = make_admin(database, disposition=disposition)

    payload = await admin.dispose_finding(finding_id)

    assert payload["finding_id"] == finding_id
    assert payload["report"] is not None
    assert payload["degraded"] is True  # 未配置抓取器 → 取证内部降级
    assert _audit_rows(database)[-1].action == ACTION_FINDING_DISPOSE


async def test_dispose_without_service_is_a_conflict(database: Database) -> None:
    with pytest.raises(ConflictError):
        await make_admin(database).dispose_finding(1)


class StubDisposition:
    """只记录调用的处置服务替身（不触碰网络与证据目录）。"""

    def __init__(self, outcome: Any = None, error: Exception | None = None) -> None:
        self.outcome = outcome
        self.error = error
        self.calls: list[dict[str, Any]] = []

    async def process(self, finding_id: int, **kwargs: Any) -> Any:
        self.calls.append({"finding_id": finding_id, **kwargs})
        if self.error is not None:
            raise self.error
        return self.outcome


async def test_process_confirmed_finding_marks_processed(database: Database) -> None:
    finding_id = _add_finding(database, status=FindingStatus.CONFIRMED)
    outcome = DispositionOutcome(
        finding_id=finding_id,
        skipped=("abuse",),
        notes=("举报通道未启用，已跳过",),
    )
    stub = StubDisposition(outcome)
    admin = make_admin(database, disposition=stub)

    payload = await admin.process_finding(finding_id, actor="operator", client_key="c1")

    assert payload["id"] == finding_id
    assert payload["processing_state"] == "processed"
    assert payload["processed_at"] is not None
    assert payload["processed_by"] == "operator"
    assert payload["processing"]["degraded"] is True
    assert payload["already_processed"] is False
    assert stub.calls[0]["submit_abuse"] is True
    assert stub.calls[0]["confirm_abuse"] is False
    with database.session_scope() as session:
        row = session.get(Finding, finding_id)
        assert row is not None
        assert row.processing_state == "processed"
        assert row.processed_at is not None
        assert row.processed_by == "operator"
        assert row.processing_trace["skipped"] == ["abuse"]
    assert _audit_rows(database)[-1].action == "finding.process"


async def test_process_rejects_non_confirmed_findings(database: Database) -> None:
    finding_id = _add_finding(database)
    admin = make_admin(database, disposition=StubDisposition(DispositionOutcome(1)))

    with pytest.raises(InputError):
        await admin.process_finding(finding_id)


async def test_process_is_idempotent(database: Database) -> None:
    finding_id = _add_finding(database, status=FindingStatus.CONFIRMED)
    stub = StubDisposition(DispositionOutcome(finding_id=finding_id))
    admin = make_admin(database, disposition=stub)

    first = await admin.process_finding(finding_id)
    second = await admin.process_finding(finding_id)

    assert first["already_processed"] is False
    assert second["already_processed"] is True
    assert len(stub.calls) == 1


async def test_process_without_disposition_is_a_conflict_and_leaves_state_untouched(
    database: Database,
) -> None:
    finding_id = _add_finding(database, status=FindingStatus.CONFIRMED)

    with pytest.raises(ConflictError):
        await make_admin(database).process_finding(finding_id)

    with database.session_scope() as session:
        row = session.get(Finding, finding_id)
        assert row is not None
        assert row.processing_state in (None, "none")
        assert row.processed_at is None


async def test_process_failure_is_visible_and_retryable(database: Database) -> None:
    finding_id = _add_finding(database, status=FindingStatus.CONFIRMED)
    admin = make_admin(database, disposition=StubDisposition(error=RuntimeError("boom")))

    with pytest.raises(RuntimeError):
        await admin.process_finding(finding_id)

    with database.session_scope() as session:
        row = session.get(Finding, finding_id)
        assert row is not None
        assert row.processing_state == "failed"
        assert row.processed_at is None
        assert row.processing_trace["error_type"] == "RuntimeError"


# ---------------------------------------------------------------------------
# 举报留痕
# ---------------------------------------------------------------------------


def test_abuse_records_listing(database: Database) -> None:
    with database.session_scope() as session:
        session.add(
            AbuseReportRecord(
                channel="dry_run",
                status="dry_run",
                request_body={"domain": "fake.example"},
                response_summary="演练留痕",
            )
        )
    admin = make_admin(database, abuse=AbuseService(settings=make_settings(), database=database))

    rows = admin.abuse_records()

    assert rows[0]["channel"] == "dry_run"
    assert rows[0]["request_body"]["domain"] == "fake.example"


def test_abuse_records_empty_without_service(database: Database) -> None:
    assert make_admin(database).abuse_records() == []


async def test_confirm_abuse_requires_the_service(database: Database) -> None:
    with pytest.raises(ConflictError):
        await make_admin(database).confirm_abuse(1)


# ---------------------------------------------------------------------------
# 日志
# ---------------------------------------------------------------------------


def test_logs_cover_every_kind(database: Database) -> None:
    admin = make_admin(database)
    admin.add_asset(value="example.com", client_key="c")
    with database.session_scope() as session:
        session.add(TaskRecord(kind=TaskKind.FORENSICS, status="succeeded"))
        session.add(AbuseReportRecord(channel="dry_run", status="dry_run"))
        session.add(ReportSubmission(target_domain="fake.example", submitter_hash="c" * 64))

    assert admin.logs(kind="audit")[0]["action"] == ACTION_ASSET_CREATE
    assert admin.logs(kind="tasks")[0]["kind"] == "forensics"
    assert admin.logs(kind="abuse")[0]["channel"] == "dry_run"
    assert admin.logs(kind="submissions")[0]["target_domain"] == "fake.example"


def test_logs_reject_unknown_kind(database: Database) -> None:
    with pytest.raises(InputError):
        make_admin(database).logs(kind="whatever")


def test_logs_page_supports_filters_and_pagination(database: Database) -> None:
    admin = make_admin(database)
    admin.add_asset(value="example.com", client_key="c")
    with database.session_scope() as session:
        session.add(TaskRecord(kind=TaskKind.FORENSICS, status=TaskStatus.SUCCEEDED))
        session.add(
            TaskRecord(kind=TaskKind.FORENSICS, status=TaskStatus.FAILED, target_value="a.test")
        )
        session.add(TaskRecord(kind=TaskKind.TYPOSQUAT_SCAN, status=TaskStatus.SKIPPED))
        session.add(AbuseReportRecord(channel="dry_run", status="dry_run", response_summary="演练"))
        session.add(AbuseReportRecord(channel="webhook", status="submitted"))

    tasks = admin.logs_page(kind="tasks")
    assert tasks["total"] == 3
    assert len(tasks["items"]) == 3

    paged = admin.logs_page(kind="tasks", limit=2, offset=0)
    assert len(paged["items"]) == 2 and paged["total"] == 3

    failed = admin.logs_page(kind="tasks", status="failed")
    assert failed["total"] == 1
    assert failed["items"][0]["target_value"] == "a.test"

    by_keyword = admin.logs_page(kind="tasks", keyword="A.TEST")
    assert by_keyword["total"] == 1

    recent = admin.logs_page(kind="tasks", window_days=1)
    assert recent["total"] == 3

    audit = admin.logs_page(kind="audit", action="asset.create")
    assert audit["total"] == 1
    assert audit["items"][0]["action"] == ACTION_ASSET_CREATE

    abuse = admin.logs_page(kind="abuse", channel="webhook")
    assert abuse["total"] == 1

    submissions = admin.logs_page(kind="submissions", status="received")
    assert submissions["total"] == 0


def test_logs_page_rejects_invalid_enum_filter(database: Database) -> None:
    """过滤值写错要报 400，而不是静默返回空列表。"""
    admin = make_admin(database)

    with pytest.raises(InputError):
        admin.logs_page(kind="tasks", status="nope")
    with pytest.raises(InputError):
        admin.logs_page(kind="submissions", status="nope")
    with pytest.raises(InputError):
        admin.logs_page(kind="tasks", window_days=0)


def test_export_logs_projects_away_raw_input_and_audits(database: Database) -> None:
    """导出不是「原样下载」：原始入参绝不出现，且导出动作本身要留审计。"""
    admin = make_admin(database)
    with database.session_scope() as session:
        session.add(
            TaskRecord(
                kind=TaskKind.FORENSICS,
                status=TaskStatus.SUCCEEDED,
                target_value="evil.test",
                executed_capabilities=["crawler"],
                payload={"secret": "PAYLOAD_MARK"},
            )
        )
        session.add(
            AuditLogRecord(
                actor="local-admin",
                action="settings.update",
                target="=cmd|' /C calc'!A0",
                detail={"secret": "DETAIL_MARK"},
                ip_hash="a" * 64,
            )
        )

    tasks = admin.export_logs(kind="tasks", fmt="csv", client_key="c1")

    assert tasks["rows"] == 1
    assert tasks["filename"].startswith("truesight-tasks-")
    assert tasks["media_type"].startswith("text/csv")
    assert "evil.test" in tasks["content"]
    assert "PAYLOAD_MARK" not in tasks["content"]

    audit = admin.export_logs(kind="audit", fmt="csv")
    # 公式注入被中和，审计明细不外泄
    assert "\"'=cmd" in audit["content"]
    assert "DETAIL_MARK" not in audit["content"]

    actions = [row.action for row in _audit_rows(database)]
    assert actions.count(ACTION_LOG_EXPORT) == 2
    last = _audit_rows(database)[-1]
    assert last.target == "audit"
    assert last.detail["format"] == "csv"
    assert last.detail["rows"] >= 1


def test_export_logs_rejects_unknown_kind_or_format(database: Database) -> None:
    admin = make_admin(database)

    with pytest.raises(InputError):
        admin.export_logs(kind="whatever")
    with pytest.raises(InputError):
        admin.export_logs(kind="tasks", fmt="xml")


def test_export_logs_honours_filters_and_records_them(database: Database) -> None:
    admin = make_admin(database)
    with database.session_scope() as session:
        session.add(TaskRecord(kind=TaskKind.FORENSICS, status=TaskStatus.SUCCEEDED))
        session.add(
            TaskRecord(kind=TaskKind.FORENSICS, status=TaskStatus.FAILED, target_value="old.test")
        )

    only_failed = admin.export_logs(kind="tasks", fmt="csv", status="failed")

    assert only_failed["rows"] == 1
    assert "old.test" in only_failed["content"]

    detail = _audit_rows(database)[-1].detail
    assert detail["filters"] == {"status": "failed"}
    assert "filters" in detail and "keyword" not in detail["filters"]

    with_keyword = admin.export_logs(kind="tasks", fmt="json", keyword="old")
    assert with_keyword["rows"] == 1
    # 关键词原文不写进审计，只记长度
    assert _audit_rows(database)[-1].detail["filters"]["keyword_chars"] == 3


def test_export_findings_projects_and_audits(database: Database) -> None:
    _add_finding(database, domain="fake.example")
    admin = make_admin(database)

    outcome = admin.export_findings(fmt="csv", window_days=7, keyword="fake")

    assert outcome["rows"] == 1
    assert outcome["filename"].startswith("truesight-findings-")
    assert "fake.example" in outcome["content"]
    assert "report_markdown" not in outcome["content"]  # 报告正文不导出
    detail = _audit_rows(database)[-1].detail
    assert detail["filters"]["window_days"] == 7


def test_task_view_exposes_steps(database: Database) -> None:
    with database.session_scope() as session:
        session.add(
            TaskRecord(
                kind=TaskKind.TYPOSQUAT_SCAN,
                status="skipped",
                target_value="example.com",
                executed_capabilities=["generate"],
                skipped_capabilities=["assess"],
                payload={"notes": ["未配置受保护资产"]},
            )
        )

    view = make_admin(database).logs(kind="tasks")[0]

    assert view["executed"] == ["generate"]
    assert view["skipped"] == ["assess"]
    assert view["payload"]["notes"] == ["未配置受保护资产"]


def test_audit_view_never_exposes_the_raw_identifier(database: Database) -> None:
    admin = make_admin(database)
    admin.add_asset(value="example.com", client_key="1.2.3.4-super-secret")

    view = admin.logs(kind="audit")[0]

    assert view["ip_hash_prefix"]
    assert "1.2.3.4" not in str(view)


# ---------------------------------------------------------------------------
# 检查与自检
# ---------------------------------------------------------------------------


def test_updates_page_reports_environment(database: Database) -> None:
    admin = make_admin(database)
    admin.add_asset(value="example.com")
    _add_finding(database)

    payload = admin.updates()

    assert payload["version"] == "1.1.1"
    assert payload["stage"] == "stable"
    assert payload["mode"] == "local"
    assert payload["database"]["rows"]["findings"] == 1
    assert payload["database"]["url_scheme"] == "sqlite+pysqlite"
    assert payload["evidence"]["path"]
    assert any(item["name"] == "运行模式" for item in payload["checks"])
    assert payload["notes"]


# ---------------------------------------------------------------------------
# 存储
# ---------------------------------------------------------------------------


def test_open_folder_prefers_explorer_on_windows(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Windows 上直接启动资源管理器，避免 ShellExecute 返回成功但窗口不出现。"""
    import app.services.admin as admin_module

    calls: list[list[str]] = []
    monkeypatch.setattr(admin_module.sys, "platform", "win32")
    monkeypatch.setattr(
        admin_module.subprocess, "Popen", lambda command: calls.append(list(command))
    )

    admin_module._open_folder(tmp_path)

    assert calls == [["explorer.exe", str(tmp_path)]]


def test_open_folder_falls_back_to_startfile_when_explorer_missing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """explorer 不可用时退回 os.startfile；失败信息仍由调用方转成可读提示。"""
    import app.services.admin as admin_module

    def refuse(_command: list[str]) -> None:
        raise OSError("explorer 不可用")

    opened: list[str] = []
    monkeypatch.setattr(admin_module.sys, "platform", "win32")
    monkeypatch.setattr(admin_module.subprocess, "Popen", refuse)
    monkeypatch.setattr(
        admin_module.os, "startfile", lambda target: opened.append(target), raising=False
    )

    admin_module._open_folder(tmp_path)

    assert opened == [str(tmp_path)]


def test_updates_self_check_flags_the_placeholder_secret(database: Database) -> None:
    """占位主密钥必须在自检里被明确标为「需处理」。"""
    settings = Settings(
        _env_file=None,
        secret_key="CHANGE_ME_GENERATE_YOUR_OWN_KEY",
        data_dir=make_settings().data_dir,
    )
    checks = make_admin(database, settings=settings).updates()["checks"]

    assert any(item["name"] == "配置安全" and item["ok"] is False for item in checks)
