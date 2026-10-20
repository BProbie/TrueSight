"""本地管理后台 API 的端到端测试（含模式门控）。

核心契约
--------
1. **本地模式七页可达**，公网模式**连路由都不存在**（404 而不是 403）。
2. **密钥只进不出**：任何响应体都不含明文或密文。
3. **错误用统一信封**：业务错误 → ``{"error": {"code": ...}}`` 与对应状态码。
4. **每个写操作留审计**：可查 ``/api/v1/admin/logs/audit``。
5. **默认不对外发送**：处置接口的 ``submit_abuse`` 默认 ``False``。
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from app.core.config import Settings
from app.db.enums import FindingSource, FindingStatus, Intent, RiskLevel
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


def _seed_finding(client: TestClient, *, domain: str = "fake.example") -> int:
    finding = _context(client).findings.upsert(
        domain=domain,
        url=f"https://{domain}/login",
        source=FindingSource.REPORT,
        assessment=SiteAssessment(
            domain=domain,
            verdict=Verdict.DANGEROUS,
            score=88,
            risk_level=RiskLevel.HIGH,
            intent=Intent.PHISHING,
            reasons=("页面存在仿冒登录表单",),
        ),
        protected_asset="example.com",
    )
    return finding.id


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


# ---------------------------------------------------------------------------
# 设置
# ---------------------------------------------------------------------------


def test_settings_get_and_put(admin_client: TestClient) -> None:
    listed = admin_client.get("/api/v1/admin/settings").json()
    assert {item["key"] for item in listed["items"]} >= {
        "protection_level",
        "features.goto_enabled",
    }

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
    assert body["reset"] == body["total"] == 26
    assert settings.protection_level == 2
    assert settings.schedule.enabled is False
    assert all(item["source"] == "default" for item in body["items"])
    # 只重置参数：资产等业务数据必须原样保留
    assert admin_client.get("/api/v1/admin/assets").json()["total"] == 1
    assert "settings.reset" in _audit_actions(admin_client)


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
    assert reviewed.json()["status"] == FindingStatus.CONFIRMED.value

    filtered = admin_client.get("/api/v1/admin/findings", params={"status": "confirmed"}).json()
    assert filtered["total"] == 1
    assert "finding.review" in _audit_actions(admin_client)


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


def test_public_mode_hides_log_export(public_client: TestClient) -> None:
    assert public_client.get("/api/v1/admin/logs/audit/export").status_code == 404


def test_updates_reports_self_checks(admin_client: TestClient) -> None:
    payload = admin_client.get("/api/v1/admin/updates").json()

    assert payload["version"] == "1.0.0-MVP"
    assert payload["stage"] == "MVP"
    assert payload["mode"] == "local"
    assert payload["checks"]
    # 证据目录由启动流程确保存在
    assert any(item["name"] == "证据目录" and item["ok"] is True for item in payload["checks"])
