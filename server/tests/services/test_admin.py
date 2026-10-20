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
    ACTION_PROVIDER_CREATE,
    ACTION_SERVICE_TOGGLE,
    PURPOSE_NAMES,
    AdminService,
)
from app.services.disposition import DispositionService
from app.services.evidence import EvidenceCollector, EvidenceStore
from app.services.findings import FindingRecorder
from app.services.lists import ListRepository
from app.services.settings_store import SettingsStore
from app.utils.ssrf import SsrfGuard
from sqlalchemy import select

API_KEY = "sk-secret-value-1234567890"


def make_settings() -> Settings:
    return Settings(_env_file=None, secret_key="unit-test-key")  # type: ignore[arg-type]


class StubScheduler:
    """假调度器：只实现 ``AdminService`` 用到的那几个方法。"""

    def __init__(self, *, available: bool = True) -> None:
        self.available = available
        self.started = 0
        self.shutdown_calls = 0
        self.ran: list[TaskKind] = []

    def describe(self) -> dict[str, Any]:
        return {"enabled": True, "running": self.started > 0, "jobs": []}

    def start(self) -> bool:
        self.started += 1
        return True

    def shutdown(self) -> None:
        self.shutdown_calls += 1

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
    assert state["services"]["llm"] == {"providers": 0, "enabled": 0}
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
# 更新与自检
# ---------------------------------------------------------------------------


def test_updates_page_reports_environment(database: Database) -> None:
    admin = make_admin(database)
    admin.add_asset(value="example.com")
    _add_finding(database)

    payload = admin.updates()

    assert payload["version"]
    assert payload["mode"] == "local"
    assert payload["database"]["rows"]["findings"] == 1
    assert payload["database"]["url_scheme"] == "sqlite+pysqlite"
    assert payload["evidence"]["path"]
    assert any(item["name"] == "运行模式" for item in payload["checks"])
    assert payload["notes"]


def test_updates_self_check_flags_the_placeholder_secret(database: Database) -> None:
    """占位主密钥必须在自检里被明确标为「需处理」。"""
    settings = Settings(
        _env_file=None,
        secret_key="CHANGE_ME_GENERATE_YOUR_OWN_KEY",
        data_dir=make_settings().data_dir,
    )
    checks = make_admin(database, settings=settings).updates()["checks"]

    assert any(item["name"] == "配置安全" and item["ok"] is False for item in checks)
