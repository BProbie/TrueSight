"""B 端订阅 API 测试：权益展示、开通/取消、权限与 CSRF。"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from app.core.config import Settings
from fastapi.testclient import TestClient

STRONG_PASSWORD = "S3cure-Passw0rd!2026"


def _settings(
    tmp_path: Path,
    *,
    require_login: bool = False,
    allow_registration: bool = False,
) -> Settings:
    settings = Settings(
        _env_file=None,
        secret_key="unit-test-master-key",
        data_dir=tmp_path,
        frontend_dir=tmp_path,
        database_url="sqlite+pysqlite:///:memory:",
    )
    settings.auth.require_login = require_login
    settings.auth.allow_registration = allow_registration
    return settings


@pytest.fixture()
def open_client(tmp_path: Path, build_client: Callable[..., TestClient]) -> Iterator[TestClient]:
    """单机模式：无需登录（沿用一期语义）。"""
    with build_client(settings_override=_settings(tmp_path)) as client:
        yield client


def _setup(client: TestClient) -> dict[str, Any]:
    response = client.post(
        "/api/v1/auth/setup",
        json={"username": "owner", "password": STRONG_PASSWORD},
    )
    assert response.status_code == 200, response.text
    return response.json()


def _csrf(payload: dict[str, Any]) -> str:
    return str(payload["user"]["csrf_token"])


def test_overview_lists_plans_and_entitlements(open_client: TestClient) -> None:
    response = open_client.get("/api/v1/admin/subscription")

    assert response.status_code == 200
    payload = response.json()
    assert payload["entitlements"]["plan_code"] == "internal"
    assert payload["entitlements"]["unlimited"] is True
    assert [plan["code"] for plan in payload["plans"]] == ["free", "vip", "svip"]
    assert payload["default_durations"] == [720, 2160, 8760]


def test_subscribe_and_cancel(open_client: TestClient) -> None:
    subscribed = open_client.post(
        "/api/v1/admin/subscription",
        json={"plan_code": "vip", "duration_hours": 720},
    )
    assert subscribed.status_code == 200, subscribed.text
    assert subscribed.json()["entitlements"]["entitlements"]["plan_code"] == "vip"
    assert subscribed.json()["entitlements"]["entitlements"]["quota_assets"] == 100

    cancelled = open_client.post("/api/v1/admin/subscription/cancel")
    assert cancelled.status_code == 200
    assert cancelled.json()["entitlements"]["entitlements"]["plan_code"] == "internal"


def test_renewing_same_plan_twice_keeps_current_plan(open_client: TestClient) -> None:
    """回归：连续两次开通同一套餐后，当前套餐不能错误回落到免费版。"""
    for _ in range(2):
        response = open_client.post(
            "/api/v1/admin/subscription",
            json={"plan_code": "vip", "duration_hours": 720},
        )
        assert response.status_code == 200, response.text

    overview = open_client.get("/api/v1/admin/subscription").json()
    assert overview["entitlements"]["plan_code"] == "vip"
    assert overview["entitlements"]["plan_name"] == "VIP"


def test_upgrade_quote_credits_remaining_months(open_client: TestClient) -> None:
    open_client.post(
        "/api/v1/admin/subscription",
        json={"plan_code": "vip", "duration_hours": 1440},
    )

    one_month = open_client.get(
        "/api/v1/admin/subscription/quote",
        params={"plan_code": "svip", "duration_hours": 720},
    )
    assert one_month.status_code == 200, one_month.text
    assert one_month.json()["payable"] == 100
    assert one_month.json()["credit"] == 99
    assert one_month.json()["credit_months"] == 1

    three_months = open_client.get(
        "/api/v1/admin/subscription/quote",
        params={"plan_code": "svip", "duration_hours": 2160},
    )
    assert three_months.status_code == 200, three_months.text
    assert three_months.json()["payable"] == 399
    assert three_months.json()["credit"] == 198
    assert three_months.json()["credit_months"] == 2


def test_invalid_plan_returns_404(open_client: TestClient) -> None:
    response = open_client.post(
        "/api/v1/admin/subscription",
        json={"plan_code": "missing", "duration_hours": 720},
    )

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"


def test_formal_service_blocks_self_service_changes(open_client: TestClient) -> None:
    """正式服务没有在线支付，自助开通/降级/取消都必须明确拒绝。"""
    context = open_client.app.state.context
    context.test_mode.update(enabled=False, actor="test")

    overview = open_client.get("/api/v1/admin/subscription").json()
    assert overview["test_mode"] == {
        "enabled": False,
        "default_enabled": True,
        "source": "explicit",
    }

    blocked = open_client.post(
        "/api/v1/admin/subscription",
        json={"plan_code": "vip", "duration_hours": 720},
    )
    assert blocked.status_code == 403
    assert blocked.json()["error"]["code"] == "feature_disabled"
    assert "平台运营" in blocked.json()["error"]["message"]

    cancelled = open_client.post("/api/v1/admin/subscription/cancel")
    assert cancelled.status_code == 403
    assert "平台运营" in cancelled.json()["error"]["message"]


def test_status_reports_effective_verification_mode_after_switch(
    open_client: TestClient,
) -> None:
    """测试模式关闭后，状态接口必须告诉前端当前是 strict，而不是配置里的 stub。"""
    context = open_client.app.state.context
    assert open_client.get("/api/v1/auth/status").json()["verification_mode"] == "stub"

    context.test_mode.update(enabled=False, actor="test")
    status = open_client.get("/api/v1/auth/status").json()
    assert status["verification_mode"] == "strict"


def test_login_required_when_enabled(
    tmp_path: Path, build_client: Callable[..., TestClient]
) -> None:
    settings = _settings(tmp_path, require_login=True)
    with build_client(settings_override=settings) as client:
        response = client.get("/api/v1/admin/subscription")
        assert response.status_code == 401
        assert response.json()["error"]["code"] == "auth_failed"


def test_owner_write_requires_csrf(tmp_path: Path, build_client: Callable[..., TestClient]) -> None:
    settings = _settings(tmp_path, require_login=True)
    with build_client(settings_override=settings) as client:
        payload = _setup(client)

        rejected = client.post(
            "/api/v1/admin/subscription",
            json={"plan_code": "vip", "duration_hours": 720},
        )
        assert rejected.status_code == 403
        assert rejected.json()["error"]["code"] == "csrf_invalid"

        accepted = client.post(
            "/api/v1/admin/subscription",
            json={"plan_code": "vip", "duration_hours": 720},
            headers={"X-CSRF-Token": _csrf(payload)},
        )
        assert accepted.status_code == 200


def test_non_owner_cannot_change_subscription(
    tmp_path: Path, build_client: Callable[..., TestClient]
) -> None:
    settings = _settings(tmp_path, require_login=True)
    with build_client(settings_override=settings) as client:
        payload = _setup(client)
        csrf = _csrf(payload)
        client.post(
            "/api/v1/admin/users",
            json={
                "username": "analyst",
                "password": "Ana-Passw0rd!2026",
                "role": "analyst",
            },
            headers={"X-CSRF-Token": csrf},
        )
        login = client.post(
            "/api/v1/auth/login",
            json={"username": "analyst", "password": "Ana-Passw0rd!2026"},
        )
        assert login.status_code == 200
        analyst_csrf = login.json()["user"]["csrf_token"]

        response = client.post(
            "/api/v1/admin/subscription",
            json={"plan_code": "vip", "duration_hours": 720},
            headers={"X-CSRF-Token": analyst_csrf},
        )
        assert response.status_code == 403
        assert response.json()["error"]["code"] == "forbidden"


def test_registration_grants_360_day_svip(
    tmp_path: Path, build_client: Callable[..., TestClient]
) -> None:
    settings = _settings(tmp_path, require_login=True, allow_registration=True)
    with build_client(settings_override=settings) as client:
        registered = client.post(
            "/api/v1/auth/register",
            json={
                "slug": "acme",
                "name": "Acme 金融",
                "username": "owner",
                "password": STRONG_PASSWORD,
                "email": "owner@example.com",
                "email_code": "000000",
                "phone": "13800138000",
                "phone_code": "000000",
            },
        )
        assert registered.status_code == 200, registered.text

        overview = client.get("/api/v1/admin/subscription").json()
        assert overview["entitlements"]["plan_code"] == "svip"
        assert overview["entitlements"]["quota_assets"] == 500
        assert overview["history"][0]["source"] == "trial"
