"""本地管理后台 API 的端到端测试（含模式门控）。

核心契约
--------
1. **本地模式八页可达**，公网模式**连路由都不存在**（404 而不是 403）。
2. **密钥只进不出**：任何响应体都不含明文或密文。
3. **错误用统一信封**：业务错误 → ``{"error": {"code": ...}}`` 与对应状态码。
4. **每个写操作留审计**：可查 ``/api/v1/admin/logs/audit``。
5. **默认不对外发送**：处置接口的 ``submit_abuse`` 默认 ``False``。
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from app.core.config import Settings
from app.db.enums import FindingSource, FindingStatus, Intent, RiskLevel, SubmissionStatus
from app.db.models import Finding, ReportSubmission
from app.engine.contracts import SiteAssessment, Verdict
from fastapi.testclient import TestClient

API_KEY = "sk-api-secret-0123456789"

ADMIN_PAGES = (
    "/api/v1/admin/home",
    "/api/v1/admin/services",
    "/api/v1/admin/models",
    "/api/v1/admin/assets",
    "/api/v1/admin/lists",
    "/api/v1/admin/settings",
    "/api/v1/admin/logs/tasks",
    "/api/v1/admin/storage",
    "/api/v1/admin/updates",
)


def local_settings(tmp_path: Path) -> Settings:
    return Settings(
        _env_file=None,
        secret_key="unit-test-master-key",
        data_dir=tmp_path,
        frontend_dir=tmp_path,
        database_url="sqlite+pysqlite:///:memory:",
    )


def public_settings(tmp_path: Path) -> Settings:
    return Settings(
        _env_file=None,
        mode="public",
        secret_key="unit-test-master-key",
        data_dir=tmp_path,
        frontend_dir=tmp_path,
        database_url="sqlite+pysqlite:///:memory:",
    )


@pytest.fixture()
def admin_client(tmp_path: Path, build_client: Callable[..., TestClient]) -> Iterator[TestClient]:
    """本地模式客户端（内存库 + 临时数据目录）。"""
    with build_client(settings_override=local_settings(tmp_path)) as client:
        yield client


@pytest.fixture()
def public_client(tmp_path: Path, build_client: Callable[..., TestClient]) -> Iterator[TestClient]:
    """公网模式客户端。"""
    with build_client(settings_override=public_settings(tmp_path)) as client:
        yield client


def _context(client: TestClient) -> Any:
    return client.app.state.context


def _seed_finding(
    client: TestClient,
    *,
    domain: str = "fake.example",
    score: int = 88,
    risk_level: RiskLevel = RiskLevel.HIGH,
    content_accessible: bool | None = None,
) -> int:
    finding = _context(client).findings.upsert(
        domain=domain,
        url=f"https://{domain}/login",
        source=FindingSource.REPORT,
        assessment=SiteAssessment(
            domain=domain,
            verdict=Verdict.DANGEROUS,
            score=score,
            risk_level=risk_level,
            intent=Intent.PHISHING,
            reasons=("页面存在仿冒登录表单",),
            content_accessible=content_accessible,
        ),
        protected_asset="example.com",
    )
    return finding.id


def _seed_submission(
    client: TestClient,
    *,
    domain: str = "reported.example",
    finding_id: int | None = None,
    status: SubmissionStatus = SubmissionStatus.PENDING_REVIEW,
    note: str = "",
) -> int:
    """直接落一条举报投稿：测试只需要状态机，不需要再跑一次初筛。"""
    with _context(client).database.session_scope() as session:
        row = ReportSubmission(
            target_domain=domain,
            target_url=f"https://{domain}/login",
            status=status,
            finding_id=finding_id,
            note=note,
        )
        session.add(row)
        session.flush()
        return row.id


def _audit_actions(client: TestClient) -> list[str]:
    response = client.get("/api/v1/admin/logs/audit")
    assert response.status_code == 200
    return [item["action"] for item in response.json()["items"]]


# ---------------------------------------------------------------------------
# 模式门控
# ---------------------------------------------------------------------------


def test_local_mode_exposes_every_admin_page(admin_client: TestClient) -> None:
    for path in ADMIN_PAGES:
        response = admin_client.get(path)
        assert response.status_code == 200, path
        assert response.json(), path


def test_public_mode_hides_admin_pages(public_client: TestClient) -> None:
    """公网模式下管理接口连路由都不存在 —— 攻击面直接消失，而不是靠开关挡。"""
    for path in ADMIN_PAGES:
        assert public_client.get(path).status_code == 404, path
    assert public_client.post("/api/v1/admin/settings/toggle").status_code == 404
    reset = public_client.post("/api/v1/admin/settings/reset", params={"confirm": "true"})
    assert reset.status_code == 404


# ---------------------------------------------------------------------------
# 首页与服务
# ---------------------------------------------------------------------------


def test_home_reports_counts_and_page_sequence(admin_client: TestClient) -> None:
    _seed_finding(admin_client)

    payload = admin_client.get("/api/v1/admin/home").json()

    assert payload["counts"]["findings"] == 1
    assert payload["counts"]["pending_review"] == 1
    assert payload["mode"] == "local"
    assert payload["sequence"][0] == "home"
    assert "storage" in payload["sequence"]
    assert payload["protection_level"] == 2


def test_services_page_lists_capabilities(admin_client: TestClient) -> None:
    payload = admin_client.get("/api/v1/admin/services").json()

    assert payload["features"]["goto_enabled"] is True
    assert {item["capability"] for item in payload["capabilities"]} >= {"crawler", "ssl_icp"}
    assert payload["services"]["scheduler"]["enabled"] is False


def test_toggle_service_writes_audit(admin_client: TestClient) -> None:
    response = admin_client.post(
        "/api/v1/admin/services/toggle", json={"key": "report_enabled", "enabled": False}
    )

    assert response.status_code == 200
    assert response.json()["enabled"] is False
    assert _context(admin_client).settings.features.report_enabled is False
    assert "service.toggle" in _audit_actions(admin_client)


def test_toggle_unknown_service_is_rejected(admin_client: TestClient) -> None:
    response = admin_client.post(
        "/api/v1/admin/services/toggle", json={"key": "nope", "enabled": True}
    )

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_input"


def test_toggle_rejects_extra_fields(admin_client: TestClient) -> None:
    """未声明字段直接报错，避免前端拼错键名被静默忽略。"""
    response = admin_client.post(
        "/api/v1/admin/services/toggle",
        json={"key": "report_enabled", "enabled": True, "typo": 1},
    )
    assert response.status_code == 422


def test_run_task_returns_the_task_record(admin_client: TestClient) -> None:
    response = admin_client.post(
        "/api/v1/admin/tasks/run", json={"kind": "forensics", "payload": {}}
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["kind"] == "forensics"
    # 没有命中记录 → 明确跳过，而不是假装执行过
    assert payload["status"] == "skipped"
    assert payload["notes"]
    assert "task.run" in _audit_actions(admin_client)


def test_run_task_rejects_unknown_kind(admin_client: TestClient) -> None:
    response = admin_client.post("/api/v1/admin/tasks/run", json={"kind": "nope"})

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_input"


# ---------------------------------------------------------------------------
# 模型
# ---------------------------------------------------------------------------


def test_models_crud_masks_the_key(admin_client: TestClient) -> None:
    created = admin_client.post(
        "/api/v1/admin/models",
        json={
            "name": "siliconflow",
            "base_url": "https://api.siliconflow.cn/v1",
            "api_key": API_KEY,
            "purpose_models": {"REPORT": "Qwen/Qwen2.5-7B-Instruct"},
        },
    )

    assert created.status_code == 200
    body = created.json()
    assert body["key_configured"] is True
    assert body["api_key"].endswith(API_KEY[-4:])
    assert API_KEY not in created.text

    listed = admin_client.get("/api/v1/admin/models").json()
    assert listed["providers"][0]["name"] == "siliconflow"
    assert listed["assembly"]["loaded"] == ["siliconflow"]
    assert API_KEY not in admin_client.get("/api/v1/admin/models").text
    assert "purposes" in listed and "REPORT" in listed["purposes"]
    # 分工说明与引导必须随页面返回，前端无需再硬编码文案
    assert {item["key"] for item in listed["purpose_guide"]} == {
        "VISION",
        "SOURCE",
        "TEXT",
        "REPORT",
        "GENERAL",
    }
    guidance = listed["guidance"]
    assert guidance["configured"] is True
    assert guidance["available"] is True
    assert guidance["report_ready"] is True
    assert "VISION" in guidance["missing_purposes"]

    updated = admin_client.put(
        "/api/v1/admin/models/siliconflow", json={"priority": 5, "enabled": False}
    )
    assert updated.status_code == 200
    assert updated.json()["priority"] == 5
    assert updated.json()["enabled"] is False

    # 编辑接口：可改地址 / 分工 / 备注；不传密钥时保持原密钥，且响应仍只含遮蔽值。
    edited = admin_client.put(
        "/api/v1/admin/models/siliconflow",
        json={
            "base_url": "https://api.example.com/v1",
            "notes": "备用线路",
            "purpose_models": {"REPORT": "Qwen/Qwen2.5-14B-Instruct"},
        },
    )
    assert edited.status_code == 200
    assert edited.json()["base_url"] == "https://api.example.com/v1"
    assert edited.json()["notes"] == "备用线路"
    assert edited.json()["purpose_models"] == {"REPORT": "Qwen/Qwen2.5-14B-Instruct"}
    assert edited.json()["key_configured"] is True
    assert API_KEY not in edited.text

    assert admin_client.delete("/api/v1/admin/models/siliconflow").json()["deleted"] is True
    assert admin_client.get("/api/v1/admin/models").json()["providers"] == []
    assert "provider.create" in _audit_actions(admin_client)


def test_models_create_rejects_conflicts(admin_client: TestClient) -> None:
    payload = {
        "name": "siliconflow",
        "base_url": "https://api.siliconflow.cn/v1",
        "api_key": API_KEY,
    }
    assert admin_client.post("/api/v1/admin/models", json=payload).status_code == 200

    conflict = admin_client.post("/api/v1/admin/models", json=payload)

    assert conflict.status_code == 409
    assert conflict.json()["error"]["code"] == "conflict"


def test_models_guide_when_nothing_is_configured(admin_client: TestClient) -> None:
    payload = admin_client.get("/api/v1/admin/models").json()

    assert payload["guidance"]["configured"] is False
    assert payload["guidance"]["steps"]
    assert payload["guidance"]["features"]
    assert payload["purpose_guide"]


def test_models_reload_switches_the_registry(admin_client: TestClient) -> None:
    _seed_provider(admin_client, name="siliconflow")

    response = admin_client.post("/api/v1/admin/models/reload")

    assert response.status_code == 200
    payload = response.json()
    assert payload["loaded"] == ["siliconflow"]
    assert payload["available"] is True


def test_models_reload_keeps_the_current_registry_when_empty(admin_client: TestClient) -> None:
    response = admin_client.post("/api/v1/admin/models/reload")

    assert response.status_code == 200
    assert response.json()["available"] is False
    # 没有可用记录时保持现有注册表不变（环境变量引导的那个仍在用）
    assert API_KEY not in response.text


def _seed_provider(client: TestClient, *, name: str) -> None:
    context = _context(client)
    with context.database.session_scope() as session:
        from app.db.models import LlmProviderRecord
        from app.llm.assembly import encrypt_api_key

        session.add(
            LlmProviderRecord(
                name=name,
                base_url="https://api.siliconflow.cn/v1",
                api_key_encrypted=encrypt_api_key(context.security.secret_box, API_KEY),
                purpose_models={"REPORT": "Qwen/Qwen2.5-7B-Instruct"},
            )
        )


# ---------------------------------------------------------------------------
# 名单
# ---------------------------------------------------------------------------


def test_asset_crud_and_whitelist_effect(admin_client: TestClient) -> None:
    created = admin_client.post(
        "/api/v1/admin/assets",
        json={"value": "Example.COM", "label": "示例品牌", "brand_keywords": ["投资"]},
    )

    assert created.status_code == 200
    asset = created.json()
    assert asset["value"] == "example.com"
    assert asset["locked"] is True
    # 资产即白名单成员：加入后立刻生效
    assert _context(admin_client).lists.snapshot(force_refresh=True).is_protected("example.com")

    listed = admin_client.get("/api/v1/admin/assets").json()
    assert listed["total"] == 1

    disabled = admin_client.post(f"/api/v1/admin/assets/{asset['id']}/disable")
    assert disabled.status_code == 200
    assert disabled.json()["enabled"] is False

    updated = admin_client.put(
        f"/api/v1/admin/assets/{asset['id']}", json={"label": "新名", "enabled": True}
    )
    assert updated.json()["label"] == "新名"
    assert "asset.create" in _audit_actions(admin_client)


def test_asset_conflict_and_missing_asset(admin_client: TestClient) -> None:
    body = {"value": "example.com"}
    assert admin_client.post("/api/v1/admin/assets", json=body).status_code == 200

    assert admin_client.post("/api/v1/admin/assets", json=body).status_code == 409
    assert admin_client.put("/api/v1/admin/assets/9999", json={"label": "x"}).status_code == 404


def test_asset_rejects_invalid_value(admin_client: TestClient) -> None:
    response = admin_client.post("/api/v1/admin/assets", json={"value": "   "})
    assert response.status_code == 400


def test_asset_delete_requires_explicit_confirmation(admin_client: TestClient) -> None:
    asset = admin_client.post("/api/v1/admin/assets", json={"value": "example.com"}).json()

    rejected = admin_client.delete(f"/api/v1/admin/assets/{asset['id']}")
    assert rejected.status_code == 400
    assert rejected.json()["error"]["code"] == "invalid_input"
    assert admin_client.get("/api/v1/admin/assets").json()["total"] == 1

    deleted = admin_client.delete(f"/api/v1/admin/assets/{asset['id']}", params={"confirm": "true"})
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True
    assert admin_client.get("/api/v1/admin/assets").json()["total"] == 0
    assert "asset.delete" in _audit_actions(admin_client)

    missing = admin_client.delete(f"/api/v1/admin/assets/{asset['id']}", params={"confirm": "true"})
    assert missing.status_code == 404


def test_list_entry_crud(admin_client: TestClient) -> None:
    created = admin_client.post(
        "/api/v1/admin/lists",
        json={"list_type": "blacklist", "kind": "domain", "value": "Evil.Test"},
    )

    assert created.status_code == 200
    entry = created.json()
    assert entry["value"] == "evil.test"

    filtered = admin_client.get("/api/v1/admin/lists", params={"list_type": "blacklist"}).json()
    assert filtered["total"] == 1
    assert (
        admin_client.get("/api/v1/admin/lists", params={"list_type": "whitelist"}).json()["total"]
        == 0
    )

    updated = admin_client.put(f"/api/v1/admin/lists/{entry['id']}", json={"enabled": False})
    assert updated.json()["enabled"] is False

    renamed = admin_client.put(
        f"/api/v1/admin/lists/{entry['id']}", json={"value": "Evil2.Test", "reason": "改名"}
    )
    assert renamed.status_code == 200
    assert renamed.json()["value"] == "evil2.test"
    assert renamed.json()["reason"] == "改名"

    assert admin_client.delete(f"/api/v1/admin/lists/{entry['id']}").json()["deleted"] is True
    assert admin_client.delete(f"/api/v1/admin/lists/{entry['id']}").status_code == 404
    assert "list.create" in _audit_actions(admin_client)


def test_batch_and_import_lists(admin_client: TestClient) -> None:
    batch = admin_client.post(
        "/api/v1/admin/lists/batch",
        json={"list_type": "dictionary", "values": ["Brand", "brand", "Other"]},
    )
    assert batch.status_code == 200
    assert batch.json()["added"] == 2
    assert batch.json()["skipped"] == 0

    listed = admin_client.get("/api/v1/admin/lists", params={"list_type": "dictionary"}).json()
    assert {item["value"] for item in listed["items"]} == {"brand", "other"}

    preview = admin_client.post(
        "/api/v1/admin/lists/import",
        files={"file": ("dict.txt", b"Third\nfourth\n", "text/plain")},
        data={"list_type": "dictionary", "dry_run": "true"},
    )
    assert preview.status_code == 200
    assert preview.json()["dry_run"] is True
    assert preview.json()["added"] == 2
    assert (
        admin_client.get("/api/v1/admin/lists", params={"list_type": "dictionary"}).json()["total"]
        == 2
    )

    applied = admin_client.post(
        "/api/v1/admin/lists/import",
        files={"file": ("dict.csv", b"value\nfifth\n", "text/csv")},
        data={"list_type": "dictionary"},
    )
    assert applied.status_code == 200
    assert applied.json()["added"] == 1

    ids = [
        item["id"]
        for item in admin_client.get(
            "/api/v1/admin/lists", params={"list_type": "dictionary"}
        ).json()["items"]
    ]
    missing_confirm = admin_client.post("/api/v1/admin/lists/batch-delete", json={"ids": ids})
    assert missing_confirm.status_code == 400
    deleted = admin_client.post(
        "/api/v1/admin/lists/batch-delete",
        json={"ids": ids},
        params={"confirm": "true"},
    )
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] == len(ids)
    assert "list.import" in _audit_actions(admin_client)


def test_import_rejects_unsupported_file(admin_client: TestClient) -> None:
    response = admin_client.post(
        "/api/v1/admin/lists/import",
        files={"file": ("dict.exe", b"brand", "application/octet-stream")},
        data={"list_type": "dictionary"},
    )

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_input"


# ---------------------------------------------------------------------------
# 设置
# ---------------------------------------------------------------------------


def test_settings_get_and_put(admin_client: TestClient) -> None:
    listed = admin_client.get("/api/v1/admin/settings").json()
    assert {item["key"] for item in listed["items"]} >= {
        "protection_level",
        "features.goto_enabled",
    }
    ticket = next(item for item in listed["items"] if item["key"] == "report.standing_ticket")
    assert ticket["secret"] is True

    saved_ticket = admin_client.put(
        "/api/v1/admin/settings",
        json={"values": {"report.standing_ticket": "operator-ticket-123"}},
    )
    assert saved_ticket.status_code == 200
    assert _context(admin_client).settings.report.standing_ticket == "operator-ticket-123"

    response = admin_client.put("/api/v1/admin/settings", json={"values": {"protection_level": 4}})

    assert response.status_code == 200
    assert _context(admin_client).settings.protection_level == 4
    assert "settings.update" in _audit_actions(admin_client)


def test_settings_reject_non_whitelisted_keys(admin_client: TestClient) -> None:
    response = admin_client.put("/api/v1/admin/settings", json={"values": {"secret_key": "hacked"}})

    assert response.status_code == 400
    assert _context(admin_client).settings.secret_key.get_secret_value() == "unit-test-master-key"


def test_settings_reject_out_of_range_values(admin_client: TestClient) -> None:
    response = admin_client.put("/api/v1/admin/settings", json={"values": {"protection_level": 9}})
    assert response.status_code == 400


def test_settings_reset_requires_confirmation_and_restores_defaults(
    admin_client: TestClient,
) -> None:
    admin_client.post("/api/v1/admin/assets", json={"value": "example.com"})
    admin_client.put(
        "/api/v1/admin/settings",
        json={"values": {"protection_level": 4, "schedule.enabled": True}},
    )
    settings = _context(admin_client).settings
    assert settings.protection_level == 4

    rejected = admin_client.post("/api/v1/admin/settings/reset")
    assert rejected.status_code == 400
    assert rejected.json()["error"]["code"] == "invalid_input"
    assert settings.protection_level == 4  # 未确认时一个字节都不改

    response = admin_client.post("/api/v1/admin/settings/reset", params={"confirm": "true"})

    assert response.status_code == 200
    body = response.json()
    assert body["reset"] == body["total"] == 34
    assert settings.protection_level == 2
    assert settings.schedule.enabled is False
    assert all(item["source"] == "default" for item in body["items"])
    # 只重置参数：资产等业务数据必须原样保留
    assert admin_client.get("/api/v1/admin/assets").json()["total"] == 1
    assert "settings.reset" in _audit_actions(admin_client)


def test_settings_reset_can_target_one_group(admin_client: TestClient) -> None:
    """设置页每个分类可以单独重置，不影响其他分组。"""
    admin_client.put(
        "/api/v1/admin/settings",
        json={"values": {"protection_level": 4, "ui.findings_page_size": 20}},
    )
    settings = _context(admin_client).settings
    assert settings.protection_level == 4

    response = admin_client.post(
        "/api/v1/admin/settings/reset", params={"confirm": "true", "scope": "basic"}
    )

    assert response.status_code == 200
    body = response.json()
    assert body["reset"] == 5  # basic 分组 5 项
    assert settings.protection_level == 2
    assert settings.ui.findings_page_size == 20  # 其他分组原样保留
    audit = admin_client.get("/api/v1/admin/logs/audit").json()["items"][0]
    assert audit["action"] == "settings.reset"
    assert audit["target"] == "basic"


def test_settings_reset_rejects_unknown_group(admin_client: TestClient) -> None:
    response = admin_client.post(
        "/api/v1/admin/settings/reset", params={"confirm": "true", "scope": "nope"}
    )
    assert response.status_code == 400


# ---------------------------------------------------------------------------
# 命中与处置
# ---------------------------------------------------------------------------


def test_findings_listing_and_review(admin_client: TestClient) -> None:
    finding_id = _seed_finding(admin_client)

    listed = admin_client.get("/api/v1/admin/findings").json()
    assert listed["total"] == 1
    assert "report_markdown" not in listed["items"][0]

    detail = admin_client.get(f"/api/v1/admin/findings/{finding_id}").json()
    assert detail["domain"] == "fake.example"
    assert detail["evidences"] == []

    reviewed = admin_client.post(
        f"/api/v1/admin/findings/{finding_id}/review", json={"decision": "confirmed"}
    )
    assert reviewed.status_code == 200
    payload = reviewed.json()
    assert payload["status"] == FindingStatus.CONFIRMED.value
    # 「确认仿冒」现在同时生成举报留痕：默认只演练；通道未启用时
    # 必须留下明确的降级说明，而不是静默少做一步。
    disposition = payload["disposition"]
    assert disposition is not None
    if disposition["abuse"] is None:
        # 通道未启用时至少要有中文说明，不能静默当作已留痕。
        assert disposition["notes"]
        assert disposition["degraded"] is True
    else:
        assert disposition["abuse"]["status"] == "dry_run"


def test_clear_keeps_confirmed_and_bulk_exclude_moves_back(admin_client: TestClient) -> None:
    """清空命中只删待处理；批量排除把确认记录退回命中列表。"""
    keep_id = _seed_finding(admin_client, domain="keep.example")
    _seed_finding(admin_client, domain="drop.example")
    admin_client.post(f"/api/v1/admin/findings/{keep_id}/review", json={"decision": "confirmed"})

    cleared = admin_client.delete("/api/v1/admin/findings", params={"confirm": "true"})
    assert cleared.status_code == 200
    assert cleared.json()["deleted"] == 1
    assert cleared.json()["kept_confirmed"] == 1
    confirmed = admin_client.get("/api/v1/admin/findings", params={"status": "confirmed"}).json()
    assert confirmed["total"] == 1

    rejected = admin_client.post("/api/v1/admin/findings/exclude-confirmed")
    assert rejected.status_code == 400
    moved = admin_client.post(
        "/api/v1/admin/findings/exclude-confirmed", params={"confirm": "true"}
    )
    assert moved.status_code == 200
    assert moved.json()["moved"] == 1

    assert (
        admin_client.get("/api/v1/admin/findings", params={"status": "confirmed"}).json()["total"]
        == 0
    )
    assert (
        admin_client.get("/api/v1/admin/findings", params={"status": "dismissed"}).json()["total"]
        == 1
    )


def test_findings_support_pagination_and_filters(admin_client: TestClient) -> None:
    _seed_finding(admin_client, domain="a.example")
    _seed_finding(admin_client, domain="b.example")

    paged = admin_client.get("/api/v1/admin/findings", params={"limit": 1, "offset": 0}).json()
    assert paged["total"] == 2
    assert len(paged["items"]) == 1

    matched = admin_client.get("/api/v1/admin/findings", params={"keyword": "b.example"}).json()
    assert matched["total"] == 1
    assert matched["items"][0]["domain"] == "b.example"

    recent = admin_client.get("/api/v1/admin/findings", params={"days": 1}).json()
    assert recent["total"] == 2

    by_risk = admin_client.get("/api/v1/admin/findings", params={"risk_level": "high"}).json()
    assert by_risk["total"] == 2

    invalid = admin_client.get("/api/v1/admin/findings", params={"risk_level": "nope"})
    assert invalid.status_code == 422


def test_settings_audit_redacts_standing_ticket(admin_client: TestClient) -> None:
    """常驻票据属于凭证：审计只记录「改过」，不得出现明文。"""
    ticket = "unit-standing-ticket-value"
    response = admin_client.put(
        "/api/v1/admin/settings",
        json={
            "values": {
                "report.standing_ticket_enabled": True,
                "report.standing_ticket": ticket,
            }
        },
    )
    assert response.status_code == 200

    from app.db.models import AuditLogRecord
    from sqlalchemy import select

    context = _context(admin_client)
    with context.database.session_scope() as session:
        rows = list(
            session.execute(
                select(AuditLogRecord)
                .where(AuditLogRecord.action == "settings.update")
                .order_by(AuditLogRecord.id.desc())
            ).scalars()
        )
        detail = rows[0].detail

    assert detail["values"]["report.standing_ticket"] == "***"
    assert ticket not in str(detail)


def test_asset_domain_can_be_edited(admin_client: TestClient) -> None:
    """受保护资产的域名本身可改，白名单视图同步更新。"""
    created = admin_client.post("/api/v1/admin/assets", json={"value": "old-asset.example"}).json()
    updated = admin_client.put(
        f"/api/v1/admin/assets/{created['id']}", json={"value": "new-asset.example"}
    )

    assert updated.status_code == 200
    assert updated.json()["value"] == "new-asset.example"

    listed = admin_client.get("/api/v1/admin/lists", params={"list_type": "whitelist"}).json()[
        "items"
    ]
    values = {item["value"] for item in listed}
    assert "new-asset.example" in values
    assert "old-asset.example" not in values


def test_asset_domain_edit_rejects_conflict(admin_client: TestClient) -> None:
    first = admin_client.post("/api/v1/admin/assets", json={"value": "first-asset.example"}).json()
    admin_client.post("/api/v1/admin/assets", json={"value": "second-asset.example"})

    response = admin_client.put(
        f"/api/v1/admin/assets/{first['id']}", json={"value": "second-asset.example"}
    )

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "conflict"


def test_protected_assets_are_visible_in_whitelist_view(admin_client: TestClient) -> None:
    """受保护资产自动成为白名单成员，名单页必须能看到（只读合成行）。"""
    created = admin_client.post(
        "/api/v1/admin/assets", json={"value": "visible-asset.example"}
    ).json()

    listed = admin_client.get("/api/v1/admin/lists", params={"list_type": "whitelist"}).json()[
        "items"
    ]
    row = next(item for item in listed if item["value"] == "visible-asset.example")

    assert row["source"] == "protected_asset"
    assert row["editable"] is False
    assert row["asset_id"] == created["id"]


def test_findings_can_be_scoped_to_a_task_result(admin_client: TestClient) -> None:
    """立即执行任务后按 id 拉取本轮成果：只返回这些命中，且仍支持分页/筛选语义。"""
    first = _seed_finding(admin_client, domain="first.example")
    second = _seed_finding(admin_client, domain="second.example")

    one = admin_client.get("/api/v1/admin/findings", params={"ids": str(second)}).json()
    assert one["total"] == 1
    assert one["items"][0]["id"] == second

    both = admin_client.get("/api/v1/admin/findings", params={"ids": f"{first},{second}"}).json()
    assert both["total"] == 2

    empty = admin_client.get("/api/v1/admin/findings", params={"ids": ""}).json()
    assert empty["total"] == 2  # 空串表示不过滤

    invalid = admin_client.get("/api/v1/admin/findings", params={"ids": "abc"})
    assert invalid.status_code == 400


def test_capability_health_has_chinese_labels(admin_client: TestClient) -> None:
    """能力健康以中文为主文案，英文值仍保留给日志排查。"""
    payload = admin_client.get("/api/v1/admin/services").json()
    by_key = {item["capability"]: item for item in payload["capabilities"]}

    assert by_key["crawler"]["label"] == "页面抓取"
    assert by_key["dga_typosquat"]["label"] == "域名形近筛查"
    assert by_key["abuse_channel"]["label"] == "对外举报通道"
    assert by_key["llm_judgement"]["label"] == "AI 研判"
    assert by_key["crawler"]["state_label"] in {"可用", "降级运行", "不可用"}


def test_findings_filter_by_page_content_availability(admin_client: TestClient) -> None:
    """「能否取得页面内容」是独立筛选维度：NULL（未尝试抓取）不应混入 true/false。"""
    _seed_finding(admin_client, domain="reachable.example", content_accessible=True)
    _seed_finding(admin_client, domain="blocked.example", content_accessible=False)
    _seed_finding(admin_client, domain="untried.example", content_accessible=None)

    ok = admin_client.get("/api/v1/admin/findings", params={"accessible": "true"}).json()
    assert ok["total"] == 1
    assert ok["items"][0]["domain"] == "reachable.example"
    assert ok["items"][0]["content_accessible"] is True

    failed = admin_client.get("/api/v1/admin/findings", params={"accessible": "false"}).json()
    assert failed["total"] == 1
    assert failed["items"][0]["domain"] == "blocked.example"
    assert failed["items"][0]["content_accessible"] is False

    everything = admin_client.get("/api/v1/admin/findings").json()
    assert everything["total"] == 3


def test_findings_support_field_sorting(admin_client: TestClient) -> None:
    """风险等级按业务权重排序：升序 = 低 → 高，降序 = 高 → 低。"""
    _seed_finding(admin_client, domain="low.example", score=20, risk_level=RiskLevel.LOW)
    _seed_finding(admin_client, domain="critical.example", score=95, risk_level=RiskLevel.CRITICAL)
    _seed_finding(admin_client, domain="medium.example", score=60, risk_level=RiskLevel.MEDIUM)

    by_score = admin_client.get(
        "/api/v1/admin/findings", params={"sort_by": "score", "sort_order": "desc"}
    ).json()
    assert [item["score"] for item in by_score["items"]] == [95, 60, 20]

    by_risk = admin_client.get(
        "/api/v1/admin/findings", params={"sort_by": "risk_level", "sort_order": "asc"}
    ).json()
    assert [item["risk_level"] for item in by_risk["items"]] == [
        RiskLevel.LOW.value,
        RiskLevel.MEDIUM.value,
        RiskLevel.CRITICAL.value,
    ]
    by_risk_desc = admin_client.get(
        "/api/v1/admin/findings", params={"sort_by": "risk_level", "sort_order": "desc"}
    ).json()
    assert [item["risk_level"] for item in by_risk_desc["items"]] == [
        RiskLevel.CRITICAL.value,
        RiskLevel.MEDIUM.value,
        RiskLevel.LOW.value,
    ]

    by_domain = admin_client.get(
        "/api/v1/admin/findings", params={"sort_by": "domain", "sort_order": "asc"}
    ).json()
    assert [item["domain"] for item in by_domain["items"]] == [
        "critical.example",
        "low.example",
        "medium.example",
    ]

    # 未知排序字段不报错，退回默认「最近发现」倒序，避免前端少量拼写错误就 400。
    fallback = admin_client.get("/api/v1/admin/findings", params={"sort_by": "nope"}).json()
    assert fallback["total"] == 3

    invalid_order = admin_client.get("/api/v1/admin/findings", params={"sort_order": "sideways"})
    assert invalid_order.status_code == 422


def test_findings_sort_by_last_seen_uses_full_datetime(admin_client: TestClient) -> None:
    """「最近发现」按完整日期时间排序，不能只比较时分秒。"""
    older_id = _seed_finding(admin_client, domain="older.example")
    newer_id = _seed_finding(admin_client, domain="newer.example")
    with _context(admin_client).database.session_scope() as session:
        older = session.get(Finding, older_id)
        newer = session.get(Finding, newer_id)
        assert older is not None and newer is not None
        # 时间上「更晚」但日期上「更早」，只比较时分秒会排错。
        older.last_seen_at = datetime(2025, 12, 31, 23, 50)
        newer.last_seen_at = datetime(2026, 1, 1, 0, 10)

    desc = admin_client.get(
        "/api/v1/admin/findings", params={"sort_by": "last_seen_at", "sort_order": "desc"}
    ).json()
    assert [item["domain"] for item in desc["items"]] == ["newer.example", "older.example"]

    asc = admin_client.get(
        "/api/v1/admin/findings", params={"sort_by": "last_seen_at", "sort_order": "asc"}
    ).json()
    assert [item["domain"] for item in asc["items"]] == ["older.example", "newer.example"]


def test_findings_can_exclude_confirmed_status(admin_client: TestClient) -> None:
    """主命中列表可排除已确认仿冒，确认列表则只显示这些条目。"""
    _seed_finding(admin_client, domain="active.example")
    confirmed_id = _seed_finding(admin_client, domain="confirmed.example")
    admin_client.post(
        f"/api/v1/admin/findings/{confirmed_id}/review",
        json={"decision": "confirmed", "generate_abuse_trace": False},
    )

    active = admin_client.get(
        "/api/v1/admin/findings", params={"exclude_status": "confirmed"}
    ).json()
    assert active["total"] == 1
    assert active["items"][0]["domain"] == "active.example"

    confirmed = admin_client.get("/api/v1/admin/findings", params={"status": "confirmed"}).json()
    assert confirmed["total"] == 1
    assert confirmed["items"][0]["domain"] == "confirmed.example"


def test_submission_review_accepts_and_rejects(admin_client: TestClient) -> None:
    """举报投稿支持采纳（同步确认关联命中）与排除，并各写一条审计。"""
    finding_id = _seed_finding(admin_client, domain="reported.example")
    accepted_id = _seed_submission(admin_client, domain="reported.example", finding_id=finding_id)
    rejected_id = _seed_submission(admin_client, domain="noise.example")

    accepted = admin_client.post(
        f"/api/v1/admin/submissions/{accepted_id}/review", json={"decision": "accepted"}
    )
    assert accepted.status_code == 200
    accepted_payload = accepted.json()
    assert accepted_payload["status"] == SubmissionStatus.ACCEPTED.value
    assert accepted_payload["reviewed_by"] == "local-admin"
    assert accepted_payload["finding"]["status"] == FindingStatus.CONFIRMED.value

    rejected = admin_client.post(
        f"/api/v1/admin/submissions/{rejected_id}/review", json={"decision": "rejected"}
    )
    assert rejected.status_code == 200
    assert rejected.json()["status"] == SubmissionStatus.REJECTED.value
    assert rejected.json()["finding"] is None

    invalid = admin_client.post(
        f"/api/v1/admin/submissions/{rejected_id}/review", json={"decision": "maybe"}
    )
    assert invalid.status_code == 422

    actions = _audit_actions(admin_client)
    assert actions.count("submission.review") == 2


def test_submission_note_and_accept_without_finding_creates_confirmed(
    admin_client: TestClient,
) -> None:
    """投稿补充说明可见；无关联命中时采纳也要落一条确认仿冒，并从待处理列表移出。"""
    submission_id = _seed_submission(
        admin_client,
        domain="no-link.example",
        note="冒充银行登录页，要求输入卡号与密码",
    )

    listing = admin_client.get("/api/v1/admin/logs/submissions", params={"open_only": "true"})
    assert listing.status_code == 200
    item = listing.json()["items"][0]
    assert item["note"] == "冒充银行登录页，要求输入卡号与密码"

    accepted = admin_client.post(
        f"/api/v1/admin/submissions/{submission_id}/review", json={"decision": "accepted"}
    )
    assert accepted.status_code == 200
    payload = accepted.json()
    assert payload["status"] == SubmissionStatus.ACCEPTED.value
    assert payload["finding"] is not None
    assert payload["finding"]["status"] == FindingStatus.CONFIRMED.value
    assert payload["finding"]["domain"] == "no-link.example"
    assert payload["finding"]["source"] == FindingSource.REPORT.value

    confirmed = admin_client.get("/api/v1/admin/findings", params={"status": "confirmed"})
    assert confirmed.status_code == 200
    assert any(row["domain"] == "no-link.example" for row in confirmed.json()["items"])

    # 默认只看待处理：已采纳的投稿不再出现在列表里，但显式查全部仍能看到留痕。
    open_only = admin_client.get("/api/v1/admin/logs/submissions", params={"open_only": "true"})
    assert open_only.json()["total"] == 0
    all_items = admin_client.get("/api/v1/admin/logs/submissions")
    assert all_items.json()["total"] == 1
    assert all_items.json()["items"][0]["status"] == SubmissionStatus.ACCEPTED.value


def test_findings_export_honours_filters_and_sorting(admin_client: TestClient) -> None:
    _seed_finding(admin_client, domain="reachable.example", content_accessible=True, score=30)
    _seed_finding(admin_client, domain="blocked.example", content_accessible=False, score=90)

    export = admin_client.get(
        "/api/v1/admin/findings/export",
        params={
            "format": "csv",
            "accessible": "false",
            "sort_by": "score",
            "sort_order": "desc",
        },
    )

    assert export.status_code == 200
    text = export.content.decode("utf-8-sig")
    assert "blocked.example" in text
    assert "reachable.example" not in text
    assert "页面可访问" in text.splitlines()[0]


def test_storage_stats_open_and_clean(admin_client: TestClient, tmp_path: Path) -> None:
    """存储页：统计可读、只允许白名单目录、清理只作用于日志与临时文件。"""
    context = _context(admin_client)
    stats = admin_client.get("/api/v1/admin/storage").json()
    assert stats["data_dir"]
    assert {item["key"] for item in stats["scopes"]} == {"db", "evidence", "logs", "runtime"}
    assert stats["cleanable"] == ["logs", "runtime"]
    assert stats["disk"]["total_bytes"] >= stats["disk"]["free_bytes"]

    # 注入假 opener：测试不真的拉起文件管理器。
    opened: list[Path] = []
    context.admin._folder_opener = opened.append
    response = admin_client.post("/api/v1/admin/storage/open", json={"target": "logs"})
    assert response.status_code == 200
    assert response.json()["opened"] is True
    assert opened and opened[0] == tmp_path / "logs"

    rejected = admin_client.post("/api/v1/admin/storage/open", json={"target": "../etc"})
    assert rejected.status_code == 400
    assert rejected.json()["error"]["code"] == "invalid_input"

    log_file = tmp_path / "logs" / "runtime.log"
    log_file.parent.mkdir(parents=True, exist_ok=True)
    log_file.write_text("x" * 128, encoding="utf-8")
    cleaned = admin_client.post("/api/v1/admin/storage/clean", json={"target": "logs"})
    assert cleaned.status_code == 200
    outcome = cleaned.json()
    assert not log_file.exists()
    assert outcome["deleted"] >= 1
    assert outcome["bytes_freed"] >= 128
    # 正在被日志系统占用的文件在 Windows 上删不掉，必须如实计入 failed 而不是静默忽略。
    assert outcome["deleted"] + outcome["failed"] >= 1
    assert log_file.parent.exists()  # 目录本身保留，日志系统继续写入

    protected = admin_client.post("/api/v1/admin/storage/clean", json={"target": "db"})
    assert protected.status_code == 400
    assert "storage.open" in _audit_actions(admin_client)
    assert "storage.clean" in _audit_actions(admin_client)


def test_findings_export_and_clear_require_confirmation(admin_client: TestClient) -> None:
    _seed_finding(admin_client)

    export = admin_client.get("/api/v1/admin/findings/export", params={"format": "csv"})
    assert export.status_code == 200
    assert export.headers["content-disposition"].startswith("attachment;")
    assert "fake.example" in export.content.decode("utf-8-sig")
    assert "log.export" in _audit_actions(admin_client)

    rejected = admin_client.delete("/api/v1/admin/findings")
    assert rejected.status_code == 400
    assert admin_client.get("/api/v1/admin/findings").json()["total"] == 1

    cleared = admin_client.delete("/api/v1/admin/findings", params={"confirm": "true"})
    assert cleared.status_code == 200
    assert cleared.json()["deleted"] == 1
    assert admin_client.get("/api/v1/admin/findings").json()["total"] == 0
    assert "finding.clear" in _audit_actions(admin_client)
    # 清空后按状态过滤也不会再有数据
    assert (
        admin_client.get("/api/v1/admin/findings", params={"status": "confirmed"}).json()["total"]
        == 0
    )


def test_findings_review_rejects_unknown_decision(admin_client: TestClient) -> None:
    finding_id = _seed_finding(admin_client)
    response = admin_client.post(
        f"/api/v1/admin/findings/{finding_id}/review", json={"decision": "maybe"}
    )
    assert response.status_code == 422


def test_findings_detail_missing(admin_client: TestClient) -> None:
    response = admin_client.get("/api/v1/admin/findings/4321")

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"


def test_dispose_finding_generates_a_template_report(admin_client: TestClient) -> None:
    finding_id = _seed_finding(admin_client)

    response = admin_client.post(
        f"/api/v1/admin/findings/{finding_id}/dispose",
        json={"create_report": True, "collect_evidence": False, "submit_abuse": False},
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["finding_id"] == finding_id
    assert payload["report"]["llm"] is False  # 未配置大模型 → 规则模板兜底
    assert payload["abuse"] is None  # 默认不生成举报留痕

    detail = admin_client.get(f"/api/v1/admin/findings/{finding_id}").json()
    assert "# 仿冒研判报告" in detail["report_markdown"]
    assert "finding.dispose" in _audit_actions(admin_client)


def test_dispose_finding_can_generate_abuse_dry_run(admin_client: TestClient) -> None:
    finding_id = _seed_finding(admin_client)
    # 举报通道默认是关闭的（需管理员在「服务」页开启），先打开开关
    admin_client.post(
        "/api/v1/admin/services/toggle",
        json={"key": "abuse_channel_enabled", "enabled": True},
    )

    response = admin_client.post(
        f"/api/v1/admin/findings/{finding_id}/dispose",
        json={"create_report": False, "collect_evidence": False, "submit_abuse": True},
    )

    assert response.status_code == 200
    assert response.json()["abuse"]["dry_run"] is True

    records = admin_client.get("/api/v1/admin/abuse").json()
    assert records["total"] == 1
    assert records["items"][0]["status"] == "dry_run"


def test_dispose_without_the_abuse_switch_degrades(admin_client: TestClient) -> None:
    """通道未启用时处置仍要完成，只是如实记录「举报这一步没做成」。"""
    finding_id = _seed_finding(admin_client)

    response = admin_client.post(
        f"/api/v1/admin/findings/{finding_id}/dispose",
        json={"create_report": False, "collect_evidence": False, "submit_abuse": True},
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["abuse"] is None
    assert any("举报" in note for note in payload["notes"])


def test_process_confirmed_finding_runs_disposition_and_marks_processed(
    admin_client: TestClient,
) -> None:
    """确认仿冒后才能「确定处理」；必须显式确认，重复调用幂等。"""
    finding_id = _seed_finding(admin_client)
    admin_client.post(f"/api/v1/admin/findings/{finding_id}/review", json={"decision": "confirmed"})

    missing_confirm = admin_client.post(f"/api/v1/admin/findings/{finding_id}/process")
    assert missing_confirm.status_code == 400

    response = admin_client.post(
        f"/api/v1/admin/findings/{finding_id}/process", params={"confirm": "true"}
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["processing_state"] == "processed"
    assert payload["processed_at"] is not None
    assert payload["already_processed"] is False
    assert payload["processing"]["report"] is not None

    again = admin_client.post(
        f"/api/v1/admin/findings/{finding_id}/process", params={"confirm": "true"}
    )
    assert again.status_code == 200
    assert again.json()["already_processed"] is True

    detail = admin_client.get(f"/api/v1/admin/findings/{finding_id}").json()
    assert detail["processing_state"] == "processed"
    assert detail["processing_trace"]["finding_id"] == finding_id
    assert "finding.process" in _audit_actions(admin_client)


def test_process_rejects_a_pending_finding(admin_client: TestClient) -> None:
    finding_id = _seed_finding(admin_client)

    response = admin_client.post(
        f"/api/v1/admin/findings/{finding_id}/process", params={"confirm": "true"}
    )

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_input"


def test_abuse_confirm_on_unknown_record(admin_client: TestClient) -> None:
    response = admin_client.post("/api/v1/admin/abuse/999/confirm")

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"


def test_logs_reject_unknown_kind(admin_client: TestClient) -> None:
    response = admin_client.get("/api/v1/admin/logs/nope")

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_input"


def test_logs_export_csv_is_attachment_and_projected(admin_client: TestClient) -> None:
    # 任务入参里埋一个标记：导出必须看不到它
    admin_client.post(
        "/api/v1/admin/tasks/run",
        json={
            "kind": "forensics",
            "payload": {"secret": "PAYLOAD_MARK"},
            "target_value": "evil.test",
        },
    )

    response = admin_client.get("/api/v1/admin/logs/tasks/export", params={"format": "csv"})

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert response.headers["x-content-type-options"] == "nosniff"
    disposition = response.headers["content-disposition"]
    assert disposition.startswith("attachment;")
    assert ".csv" in disposition
    assert response.content.startswith("\ufeff".encode())  # UTF-8 BOM（Excel）
    text = response.content.decode("utf-8-sig")
    assert "任务" in text and "evil.test" in text
    assert "PAYLOAD_MARK" not in text
    assert "payload" not in text.lower()
    assert "log.export" in _audit_actions(admin_client)


def test_logs_export_json_only_exposes_whitelisted_columns(admin_client: TestClient) -> None:
    admin_client.post("/api/v1/admin/assets", json={"value": "example.com"})

    response = admin_client.get("/api/v1/admin/logs/audit/export", params={"format": "json"})

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    rows = response.json()
    assert rows
    assert set(rows[0]) == {
        "id",
        "actor",
        "action",
        "target",
        "ip_hash_prefix",
        "created_at",
    }
    assert all("detail" not in row for row in rows)


def test_logs_export_validates_kind_format_and_limit(admin_client: TestClient) -> None:
    assert admin_client.get("/api/v1/admin/logs/nope/export").status_code == 400
    invalid_format = admin_client.get("/api/v1/admin/logs/audit/export", params={"format": "xml"})
    assert invalid_format.status_code == 400
    over_limit = admin_client.get("/api/v1/admin/logs/audit/export", params={"limit": 10_001})
    assert over_limit.status_code == 422


def test_logs_support_pagination_and_filters(admin_client: TestClient) -> None:
    admin_client.post("/api/v1/admin/assets", json={"value": "example.com"})
    admin_client.post(
        "/api/v1/admin/tasks/run", json={"kind": "forensics", "target_value": "a.test"}
    )
    admin_client.post("/api/v1/admin/tasks/run", json={"kind": "abuse_report"})

    page = admin_client.get("/api/v1/admin/logs/tasks", params={"limit": 1}).json()
    assert page["total"] == 2
    assert len(page["items"]) == 1
    assert set(page) >= {"items", "total", "limit", "offset", "kind", "kinds"}

    by_keyword = admin_client.get("/api/v1/admin/logs/tasks", params={"keyword": "a.test"}).json()
    assert by_keyword["total"] == 1

    by_status = admin_client.get("/api/v1/admin/logs/tasks", params={"status": "skipped"}).json()
    assert by_status["total"] == 2

    recent = admin_client.get("/api/v1/admin/logs/tasks", params={"days": 1}).json()
    assert recent["total"] == 2

    audit = admin_client.get("/api/v1/admin/logs/audit", params={"action": "asset.create"}).json()
    assert audit["total"] == 1

    bad_filter = admin_client.get("/api/v1/admin/logs/tasks", params={"status": "nope"})
    assert bad_filter.status_code == 400
    assert bad_filter.json()["error"]["code"] == "invalid_input"


def test_logs_export_honours_filters(admin_client: TestClient) -> None:
    admin_client.post("/api/v1/admin/assets", json={"value": "example.com"})
    admin_client.post("/api/v1/admin/assets", json={"value": "other.example"})

    filtered = admin_client.get(
        "/api/v1/admin/logs/audit/export",
        params={"format": "json", "action": "asset.create", "limit": 1},
    )

    assert filtered.status_code == 200
    rows = filtered.json()
    assert len(rows) == 1
    assert rows[0]["action"] == "asset.create"


def test_public_mode_hides_log_export(public_client: TestClient) -> None:
    assert public_client.get("/api/v1/admin/logs/audit/export").status_code == 404


def test_updates_reports_self_checks(admin_client: TestClient) -> None:
    payload = admin_client.get("/api/v1/admin/updates").json()

    assert payload["version"] == "1.1.1"
    assert payload["stage"] == "stable"
    assert payload["mode"] == "local"
    assert payload["checks"]
    # 证据目录由启动流程确保存在
    assert any(item["name"] == "证据目录" and item["ok"] is True for item in payload["checks"])
