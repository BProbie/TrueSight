"""A 端平台 API 测试：登录、租户管理、CSRF、公告与构建隔离。"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from app.core.config import Edition, Settings
from fastapi.testclient import TestClient
from pydantic import SecretStr

STRONG_PASSWORD = "S3cure-Passw0rd!2026"
PLATFORM_PASSWORD = "Pl4tform-Passw0rd!2026"


def _platform_register_payload(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "username": "operator",
        "password": STRONG_PASSWORD,
        "email": "operator@example.com",
        "email_code": "000000",
        "phone": "13700137000",
        "phone_code": "000000",
    }
    payload.update(overrides)
    return payload


def _settings(
    tmp_path: Path,
    *,
    edition: Edition = Edition.INTERNAL,
    platform_password: str | None = PLATFORM_PASSWORD,
    registration_token: str | None = None,
) -> Settings:
    settings = Settings(
        _env_file=None,
        secret_key="unit-test-master-key",
        data_dir=tmp_path,
        frontend_dir=tmp_path,
        database_url="sqlite+pysqlite:///:memory:",
    )
    settings.edition = edition
    settings.platform.bootstrap_username = "root"
    settings.platform.bootstrap_password = (
        SecretStr(platform_password) if platform_password else None
    )
    settings.platform.registration_token = (
        SecretStr(registration_token) if registration_token else None
    )
    return settings


@pytest.fixture()
def internal_client(
    tmp_path: Path, build_client: Callable[..., TestClient]
) -> Iterator[TestClient]:
    with build_client(settings_override=_settings(tmp_path)) as client:
        yield client


def _login_platform(client: TestClient, password: str = PLATFORM_PASSWORD) -> dict[str, Any]:
    response = client.post(
        "/root/api/v1/platform/auth/login",
        json={"username": "root", "password": password},
    )
    assert response.status_code == 200, response.text
    return response.json()


def _csrf(payload: dict[str, Any]) -> str:
    return str(payload["user"]["csrf_token"])


def _setup_enterprise(client: TestClient) -> dict[str, Any]:
    response = client.post(
        "/api/v1/auth/setup",
        json={"username": "owner", "password": STRONG_PASSWORD},
    )
    assert response.status_code == 200, response.text
    return response.json()


# ---------------------------------------------------------------------------
# 登录与守卫
# ---------------------------------------------------------------------------


def test_platform_status_and_login(internal_client: TestClient) -> None:
    status = internal_client.get("/root/api/v1/platform/auth/status").json()
    assert status["enabled"] is True
    assert status["authenticated"] is False

    unauthorized = internal_client.get("/root/api/v1/platform/overview")
    assert unauthorized.status_code == 401
    assert unauthorized.json()["error"]["code"] == "auth_failed"

    payload = _login_platform(internal_client)
    assert payload["user"]["tenant"]["slug"] == "platform"
    cookie = internal_client.cookies.get("ts_root_session")
    assert cookie

    assert internal_client.get("/root/api/v1/platform/auth/me").status_code == 200
    assert internal_client.get("/root/api/v1/platform/overview").status_code == 200


def test_platform_login_rejects_wrong_password(internal_client: TestClient) -> None:
    response = internal_client.post(
        "/root/api/v1/platform/auth/login",
        json={"username": "root", "password": "wrong-password"},
    )

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "auth_failed"


def test_enterprise_account_cannot_login_to_platform(internal_client: TestClient) -> None:
    _setup_enterprise(internal_client)

    response = internal_client.post(
        "/root/api/v1/platform/auth/login",
        json={"username": "owner", "password": STRONG_PASSWORD},
    )

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "auth_failed"


def test_enterprise_session_is_not_accepted_by_platform(
    internal_client: TestClient,
) -> None:
    _setup_enterprise(internal_client)
    internal_client.cookies.clear()

    response = internal_client.get("/root/api/v1/platform/overview")

    assert response.status_code == 401


# ---------------------------------------------------------------------------
# 租户管理
# ---------------------------------------------------------------------------


def test_tenant_management_flow(internal_client: TestClient) -> None:
    payload = _login_platform(internal_client)
    csrf = _csrf(payload)

    created = internal_client.post(
        "/root/api/v1/platform/tenants",
        json={
            "slug": "acme",
            "name": "Acme 金融",
            "owner_username": "acme_owner",
            "owner_password": STRONG_PASSWORD,
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert created.status_code == 200, created.text
    tenant_id = created.json()["tenant"]["id"]

    listed = internal_client.get("/root/api/v1/platform/tenants")
    assert listed.status_code == 200
    assert {item["slug"] for item in listed.json()["items"]} >= {"acme", "platform"}

    subscribed = internal_client.post(
        f"/root/api/v1/platform/tenants/{tenant_id}/subscription",
        json={"plan_code": "vip", "duration_hours": 720},
        headers={"X-CSRF-Token": csrf},
    )
    assert subscribed.status_code == 200
    assert subscribed.json()["entitlements"]["plan_code"] == "vip"

    override = internal_client.post(
        f"/root/api/v1/platform/tenants/{tenant_id}/overrides",
        json={"key": "quota.assets", "value": 15},
        headers={"X-CSRF-Token": csrf},
    )
    assert override.status_code == 200
    assert override.json()["value"] == 15

    detail = internal_client.get(f"/root/api/v1/platform/tenants/{tenant_id}").json()
    assert detail["entitlements"]["quota_assets"] == 15
    assert detail["users"][0]["username"] == "acme_owner"


def test_platform_write_requires_csrf(internal_client: TestClient) -> None:
    _login_platform(internal_client)

    response = internal_client.post(
        "/root/api/v1/platform/tenants",
        json={
            "slug": "acme",
            "name": "Acme",
            "owner_username": "acme_owner",
            "owner_password": STRONG_PASSWORD,
        },
    )

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "csrf_invalid"


# ---------------------------------------------------------------------------
# 公告
# ---------------------------------------------------------------------------


def test_announcements_reach_business_endpoint(internal_client: TestClient) -> None:
    payload = _login_platform(internal_client)
    csrf = _csrf(payload)

    created = internal_client.post(
        "/root/api/v1/platform/announcements",
        json={"title": "系统维护", "body": "今晚 22:00", "kind": "maintenance"},
        headers={"X-CSRF-Token": csrf},
    )
    assert created.status_code == 200, created.text

    enterprise = internal_client.get("/api/v1/admin/announcements")
    assert enterprise.status_code == 200
    assert [item["title"] for item in enterprise.json()["items"]] == ["系统维护"]


def test_analyst_can_publish_announcements_but_not_delete(
    tmp_path: Path, build_client: Callable[..., TestClient]
) -> None:
    with build_client(settings_override=_settings(tmp_path)) as client:
        created = client.post(
            "/root/api/v1/platform/auth/register",
            json=_platform_register_payload(),
        )
        assert created.status_code == 200, created.text
        login = client.post(
            "/root/api/v1/platform/auth/login",
            json={"username": "operator", "password": STRONG_PASSWORD},
        )
        assert login.status_code == 200, login.text
        csrf = _csrf(login.json())

        published = client.post(
            "/root/api/v1/platform/announcements",
            json={"title": "分析师公告", "body": "内容"},
            headers={"X-CSRF-Token": csrf},
        )
        assert published.status_code == 200, published.text
        announcement_id = published.json()["id"]

        denied = client.delete(
            f"/root/api/v1/platform/announcements/{announcement_id}",
            headers={"X-CSRF-Token": csrf},
        )
        assert denied.status_code == 403


def test_future_announcement_is_hidden_until_effective(
    internal_client: TestClient,
) -> None:
    payload = _login_platform(internal_client)
    csrf = _csrf(payload)
    internal_client.post(
        "/root/api/v1/platform/announcements",
        json={
            "title": "未来公告",
            "effective_from": "2099-01-01T00:00:00Z",
        },
        headers={"X-CSRF-Token": csrf},
    )

    assert internal_client.get("/api/v1/admin/announcements").json()["items"] == []
    listed = internal_client.get("/root/api/v1/platform/announcements").json()
    assert listed["items"][0]["title"] == "未来公告"


# ---------------------------------------------------------------------------
# 构建隔离
# ---------------------------------------------------------------------------


def test_business_build_has_no_platform_routes(
    tmp_path: Path, build_client: Callable[..., TestClient]
) -> None:
    settings = _settings(tmp_path, edition=Edition.BUSINESS)
    with build_client(settings_override=settings) as client:
        assert client.get("/root/api/v1/platform/auth/status").status_code == 404
        assert client.get("/root/api/v1/platform/overview").status_code == 404


def test_business_build_forces_login_and_disables_setup(
    tmp_path: Path, build_client: Callable[..., TestClient]
) -> None:
    settings = _settings(tmp_path, edition=Edition.BUSINESS)
    with build_client(settings_override=settings) as client:
        status = client.get("/api/v1/auth/status").json()
        assert status["edition"] == "business"
        assert status["require_login"] is True
        assert status["setup_allowed"] is False
        assert status["setup_required"] is False

        assert client.get("/api/v1/admin/settings").status_code == 401
        setup = client.post(
            "/api/v1/auth/setup",
            json={"username": "owner", "password": STRONG_PASSWORD},
        )
        assert setup.status_code == 403
        assert setup.json()["error"]["code"] == "feature_disabled"


def test_internal_build_without_platform_password_is_degraded(
    tmp_path: Path, build_client: Callable[..., TestClient]
) -> None:
    settings = _settings(tmp_path, platform_password=None)
    with build_client(settings_override=settings) as client:
        status = client.get("/root/api/v1/platform/auth/status").json()
        assert status["enabled"] is True
        assert status["authenticated"] is False

        response = client.post(
            "/root/api/v1/platform/auth/login",
            json={"username": "root", "password": PLATFORM_PASSWORD},
        )
        assert response.status_code == 401


# ---------------------------------------------------------------------------
# 平台注册、验证码找回与个人资料（1.1.0）
# ---------------------------------------------------------------------------

ROOT_INVITE = "ROOT-INVITE-2026"


def test_platform_registration_is_open_by_default(
    tmp_path: Path, build_client: Callable[..., TestClient]
) -> None:
    with build_client(settings_override=_settings(tmp_path)) as client:
        created = client.post(
            "/root/api/v1/platform/auth/register",
            json=_platform_register_payload(),
        )

        assert created.status_code == 200, created.text
        assert created.json()["user"]["role"] == "analyst"


def test_platform_registration_can_be_closed(
    tmp_path: Path, build_client: Callable[..., TestClient]
) -> None:
    settings = _settings(tmp_path)
    settings.platform.allow_registration = False
    with build_client(settings_override=settings) as client:
        response = client.post(
            "/root/api/v1/platform/auth/register",
            json=_platform_register_payload(),
        )

        assert response.status_code == 403
        assert response.json()["error"]["code"] == "feature_disabled"


def test_platform_registration_creates_analyst_only(
    tmp_path: Path, build_client: Callable[..., TestClient]
) -> None:
    settings = _settings(tmp_path, registration_token=ROOT_INVITE)
    with build_client(settings_override=settings) as client:
        rejected = client.post(
            "/root/api/v1/platform/auth/register",
            json=_platform_register_payload(token="wrong-token"),
        )
        assert rejected.status_code == 403

        created = client.post(
            "/root/api/v1/platform/auth/register",
            json=_platform_register_payload(token=ROOT_INVITE),
        )
        assert created.status_code == 200, created.text
        payload = created.json()
        assert payload["user"]["role"] == "analyst"

        login = client.post(
            "/root/api/v1/platform/auth/login",
            json={"username": "operator", "password": STRONG_PASSWORD},
        )
        assert login.status_code == 200
        # 分析员可以只读，但不能执行平台写操作。
        assert client.get("/root/api/v1/platform/overview").status_code == 200
        forbidden = client.post(
            "/root/api/v1/platform/tenants",
            json={
                "slug": "acme",
                "name": "Acme",
                "owner_username": "acme_owner",
                "owner_password": STRONG_PASSWORD,
            },
            headers={"X-CSRF-Token": login.json()["user"]["csrf_token"]},
        )
        assert forbidden.status_code == 403


def test_platform_and_business_contacts_are_independent(
    tmp_path: Path, build_client: Callable[..., TestClient]
) -> None:
    with build_client(settings_override=_settings(tmp_path)) as client:
        platform_account = client.post(
            "/root/api/v1/platform/auth/register",
            json=_platform_register_payload(),
        )
        assert platform_account.status_code == 200, platform_account.text

        # 同一个邮箱/手机号可以再注册企业账号：A/B 两端账号空间独立。
        business = client.post(
            "/api/v1/auth/register",
            json={
                "slug": "acme",
                "name": "Acme",
                "username": "owner",
                "password": STRONG_PASSWORD,
                "email": "operator@example.com",
                "email_code": "000000",
                "phone": "13700137000",
                "phone_code": "000000",
            },
        )
        assert business.status_code == 200, business.text
        assert business.json()["user"]["tenant"]["slug"] == "acme"

        client.post("/api/v1/auth/logout")
        business_login = client.post(
            "/api/v1/auth/login",
            json={"username": "operator@example.com", "password": STRONG_PASSWORD},
        )
        assert business_login.status_code == 200, business_login.text
        assert business_login.json()["user"]["tenant"]["slug"] == "acme"

        client.post("/api/v1/auth/logout")
        platform_login = client.post(
            "/root/api/v1/platform/auth/login",
            json={"username": "operator@example.com", "password": STRONG_PASSWORD},
        )
        assert platform_login.status_code == 200, platform_login.text
        assert platform_login.json()["user"]["tenant"]["slug"] == "platform"


def test_platform_only_contact_cannot_login_on_business_endpoint(
    tmp_path: Path, build_client: Callable[..., TestClient]
) -> None:
    with build_client(settings_override=_settings(tmp_path)) as client:
        created = client.post(
            "/root/api/v1/platform/auth/register",
            json=_platform_register_payload(
                username="ops2",
                email="platform-only@example.com",
                phone="13700137002",
            ),
        )
        assert created.status_code == 200, created.text

        denied = client.post(
            "/api/v1/auth/login",
            json={"username": "platform-only@example.com", "password": STRONG_PASSWORD},
        )
        assert denied.status_code == 401


def test_platform_profile_and_password(
    tmp_path: Path, build_client: Callable[..., TestClient]
) -> None:
    with build_client(settings_override=_settings(tmp_path)) as client:
        payload = _login_platform(client)
        csrf = _csrf(payload)

        updated = client.patch(
            "/root/api/v1/platform/auth/profile",
            json={
                "display_name": "平台运营负责人",
                "email": "ops@example.com",
                "email_code": "000000",
            },
            headers={"X-CSRF-Token": csrf},
        )
        assert updated.status_code == 200, updated.text
        assert updated.json()["user"]["display_name"] == "平台运营负责人"

        rejected = client.patch(
            "/root/api/v1/platform/auth/profile",
            json={"display_name": "无 CSRF"},
        )
        assert rejected.status_code == 403
        assert rejected.json()["error"]["code"] == "csrf_invalid"

        changed = client.post(
            "/root/api/v1/platform/auth/password",
            json={
                "current_password": PLATFORM_PASSWORD,
                "new_password": "N3w-Pl4tform!2027",
            },
            headers={"X-CSRF-Token": csrf},
        )
        assert changed.status_code == 200


def test_platform_recovery_via_verification_code(
    tmp_path: Path, build_client: Callable[..., TestClient]
) -> None:
    settings = _settings(tmp_path, registration_token=ROOT_INVITE)
    with build_client(settings_override=settings) as client:
        client.post(
            "/root/api/v1/platform/auth/register",
            json=_platform_register_payload(token=ROOT_INVITE),
        )
        sent = client.post(
            "/root/api/v1/platform/auth/verification",
            json={"channel": "email", "target": "operator@example.com"},
        )
        assert sent.status_code == 200, sent.text

        recovered = client.post(
            "/root/api/v1/platform/auth/recover",
            json={
                "username": "operator",
                "channel": "email",
                "target": "operator@example.com",
                "code": "任意验证码",
                "new_password": "N3w-Account!2027",
            },
        )
        assert recovered.status_code == 200, recovered.text

        login = client.post(
            "/root/api/v1/platform/auth/login",
            json={"username": "operator", "password": "N3w-Account!2027"},
        )
        assert login.status_code == 200
