"""账号 API 端到端测试：初始化、登录、CSRF、权限与单设备。

所有用例离线运行（内存库 + 临时目录），不访问真实网络。
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from app.core.config import Settings
from fastapi.testclient import TestClient

STRONG_PASSWORD = "S3cure-Passw0rd!2026"


def _settings(
    tmp_path: Path,
    *,
    require_login: bool = True,
    allow_registration: bool = False,
    enabled: bool = True,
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
    settings.auth.enabled = enabled
    return settings


@pytest.fixture()
def auth_client(tmp_path: Path, build_client: Callable[..., TestClient]) -> Iterator[TestClient]:
    with build_client(settings_override=_settings(tmp_path)) as client:
        yield client


def _setup(client: TestClient, *, username: str = "owner") -> dict[str, object]:
    response = client.post(
        "/api/v1/auth/setup",
        json={"username": username, "password": STRONG_PASSWORD},
    )
    assert response.status_code == 200, response.text
    return response.json()


def _csrf(payload: dict[str, object]) -> str:
    user = payload["user"]
    assert isinstance(user, dict)
    return str(user["csrf_token"])


def _login(client: TestClient, username: str, password: str = STRONG_PASSWORD) -> dict[str, object]:
    response = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return response.json()


def _register_payload(**overrides: object) -> dict[str, object]:
    """注册请求的完整主字段；高级字段（组织名称/标识）按需覆盖。"""
    payload: dict[str, object] = {
        "slug": "acme",
        "name": "Acme 集团",
        "username": "owner",
        "password": STRONG_PASSWORD,
        "email": "owner@example.com",
        "email_code": "000000",
        "phone": "13800138000",
        "phone_code": "000000",
    }
    payload.update(overrides)
    return payload


# ---------------------------------------------------------------------------
# 初始化与状态
# ---------------------------------------------------------------------------


def test_fresh_installation_requires_setup(auth_client: TestClient) -> None:
    response = auth_client.get("/api/v1/auth/status")

    assert response.status_code == 200
    payload = response.json()
    assert payload["setup_required"] is True
    assert payload["authenticated"] is False
    assert payload["auth_enabled"] is True
    assert payload["require_login"] is True


def test_setup_creates_owner_and_logs_in(auth_client: TestClient) -> None:
    payload = _setup(auth_client)

    assert payload["authenticated"] is True
    user = payload["user"]
    assert user["role"] == "owner"
    assert auth_client.cookies.get("ts_session")

    status = auth_client.get("/api/v1/auth/status").json()
    assert status["setup_required"] is False
    assert status["authenticated"] is True
    assert status["user"]["username"] == "owner"

    me = auth_client.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert me.json()["user"]["tenant"]["slug"] == "default"


def test_setup_can_only_run_once(auth_client: TestClient) -> None:
    _setup(auth_client)

    second = auth_client.post(
        "/api/v1/auth/setup",
        json={"username": "another", "password": STRONG_PASSWORD},
    )

    assert second.status_code == 409
    assert second.json()["error"]["code"] == "conflict"


def test_cookie_is_httponly_and_samesite_lax(auth_client: TestClient) -> None:
    response = auth_client.post(
        "/api/v1/auth/setup",
        json={"username": "owner", "password": STRONG_PASSWORD},
    )

    cookie = response.headers.get("set-cookie", "")
    assert "HttpOnly" in cookie
    assert "SameSite=lax" in cookie or "SameSite=Lax" in cookie


# ---------------------------------------------------------------------------
# 登录守卫与 CSRF
# ---------------------------------------------------------------------------


def test_admin_api_requires_login_when_enabled(auth_client: TestClient) -> None:
    response = auth_client.get("/api/v1/admin/settings")

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "auth_failed"


def test_admin_api_is_reachable_after_setup(auth_client: TestClient) -> None:
    _setup(auth_client)

    response = auth_client.get("/api/v1/admin/settings")

    assert response.status_code == 200
    assert response.json()["items"]


def test_write_requires_csrf_token(auth_client: TestClient) -> None:
    payload = _setup(auth_client)

    rejected = auth_client.put("/api/v1/admin/settings", json={"values": {"protection_level": 3}})
    assert rejected.status_code == 403
    assert rejected.json()["error"]["code"] == "csrf_invalid"

    accepted = auth_client.put(
        "/api/v1/admin/settings",
        json={"values": {"protection_level": 3}},
        headers={"X-CSRF-Token": _csrf(payload)},
    )
    assert accepted.status_code == 200
    context = auth_client.app.state.context
    assert context.settings.protection_level == 3


def test_logout_revokes_session(auth_client: TestClient) -> None:
    _setup(auth_client)

    assert auth_client.post("/api/v1/auth/logout").status_code == 200
    assert auth_client.get("/api/v1/auth/me").status_code == 401
    assert auth_client.get("/api/v1/admin/settings").status_code == 401


# ---------------------------------------------------------------------------
# 登录失败与单设备
# ---------------------------------------------------------------------------


def test_login_rejects_wrong_password_without_leaking_detail(
    auth_client: TestClient,
) -> None:
    _setup(auth_client)
    auth_client.post("/api/v1/auth/logout")

    response = auth_client.post(
        "/api/v1/auth/login", json={"username": "owner", "password": "wrong-password"}
    )

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "auth_failed"
    assert "owner" not in response.json()["error"]["message"]


def test_second_login_invalidates_the_first_device(auth_client: TestClient) -> None:
    _setup(auth_client)
    first_token = auth_client.cookies.get("ts_session")

    _login(auth_client, "owner")
    second_token = auth_client.cookies.get("ts_session")

    assert first_token and second_token
    assert first_token != second_token
    context = auth_client.app.state.context
    assert context.accounts.resolve_session(first_token) is None
    assert context.accounts.resolve_session(second_token) is not None


# ---------------------------------------------------------------------------
# 成员管理与权限
# ---------------------------------------------------------------------------


def test_member_management_requires_admin_role(auth_client: TestClient) -> None:
    payload = _setup(auth_client)
    csrf = _csrf(payload)

    created = auth_client.post(
        "/api/v1/admin/users",
        json={
            "username": "analyst",
            "password": "Ana-Passw0rd!2026",
            "role": "analyst",
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert created.status_code == 200, created.text

    _login(auth_client, "analyst", "Ana-Passw0rd!2026")
    forbidden = auth_client.get("/api/v1/admin/users")
    assert forbidden.status_code == 403
    assert forbidden.json()["error"]["code"] == "forbidden"


def test_owner_can_promote_and_demote_members(auth_client: TestClient) -> None:
    payload = _setup(auth_client)
    csrf = _csrf(payload)

    created = auth_client.post(
        "/api/v1/admin/users",
        json={
            "username": "analyst",
            "password": "Ana-Passw0rd!2026",
            "role": "analyst",
        },
        headers={"X-CSRF-Token": csrf},
    ).json()

    promoted = auth_client.patch(
        f"/api/v1/admin/users/{created['id']}",
        json={"role": "admin"},
        headers={"X-CSRF-Token": csrf},
    )
    assert promoted.status_code == 200
    assert promoted.json()["role"] == "admin"

    _login(auth_client, "analyst", "Ana-Passw0rd!2026")
    assert auth_client.get("/api/v1/admin/users").status_code == 200


def test_password_change_takes_effect(auth_client: TestClient) -> None:
    payload = _setup(auth_client)
    csrf = _csrf(payload)

    changed = auth_client.post(
        "/api/v1/auth/password",
        json={"current_password": STRONG_PASSWORD, "new_password": "N3w-Passw0rd!2027"},
        headers={"X-CSRF-Token": csrf},
    )
    assert changed.status_code == 200

    auth_client.post("/api/v1/auth/logout")
    assert (
        auth_client.post(
            "/api/v1/auth/login", json={"username": "owner", "password": STRONG_PASSWORD}
        ).status_code
        == 401
    )
    assert (
        auth_client.post(
            "/api/v1/auth/login",
            json={"username": "owner", "password": "N3w-Passw0rd!2027"},
        ).status_code
        == 200
    )


# ---------------------------------------------------------------------------
# 注册开关与关闭账号体系
# ---------------------------------------------------------------------------


def test_registration_is_closed_by_default(auth_client: TestClient) -> None:
    response = auth_client.post(
        "/api/v1/auth/register",
        json=_register_payload(),
    )

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "forbidden"


def test_registration_creates_a_new_tenant(
    tmp_path: Path, build_client: Callable[..., TestClient]
) -> None:
    settings = _settings(tmp_path, require_login=True, allow_registration=True)
    with build_client(settings_override=settings) as client:
        response = client.post(
            "/api/v1/auth/register",
            json=_register_payload(),
        )
        assert response.status_code == 200, response.text
        assert response.json()["user"]["tenant"]["slug"] == "acme"
        assert response.json()["user"]["email"] == "owner@example.com"
        assert response.json()["user"]["phone"] == "13800138000"
        assert client.get("/api/v1/admin/settings").status_code == 200


def test_registration_derives_org_defaults(
    tmp_path: Path, build_client: Callable[..., TestClient]
) -> None:
    settings = _settings(tmp_path, require_login=True, allow_registration=True)
    with build_client(settings_override=settings) as client:
        response = client.post(
            "/api/v1/auth/register",
            json=_register_payload(slug="", name=""),
        )
        assert response.status_code == 200, response.text
        tenant = response.json()["user"]["tenant"]
        assert tenant["slug"] == "owner"
        assert tenant["name"] == "无组织"


def test_registration_errors_are_specific(
    tmp_path: Path, build_client: Callable[..., TestClient]
) -> None:
    settings = _settings(tmp_path, require_login=True, allow_registration=True)
    with build_client(settings_override=settings) as client:
        assert client.post("/api/v1/auth/register", json=_register_payload()).status_code == 200
        client.post("/api/v1/auth/logout")

        duplicate_email = client.post(
            "/api/v1/auth/register",
            json=_register_payload(
                slug="acme3",
                username="betaowner",
                email="owner@example.com",
                phone="13800138003",
            ),
        )
        assert duplicate_email.status_code == 409
        assert duplicate_email.json()["error"]["message"] == "邮箱已被绑定"

        duplicate_phone = client.post(
            "/api/v1/auth/register",
            json=_register_payload(
                slug="acme4",
                username="gammaowner",
                email="gamma@example.com",
                phone="13800138000",
            ),
        )
        assert duplicate_phone.status_code == 409
        assert duplicate_phone.json()["error"]["message"] == "手机号已被绑定"


def test_registration_validation_message_names_the_field(
    tmp_path: Path, build_client: Callable[..., TestClient]
) -> None:
    settings = _settings(tmp_path, require_login=True, allow_registration=True)
    with build_client(settings_override=settings) as client:
        response = client.post("/api/v1/auth/register", json=_register_payload(password="123"))

        assert response.status_code == 422
        assert response.json()["error"]["message"] == "密码长度不足"


def test_formal_service_gives_new_tenant_no_trial(
    tmp_path: Path, build_client: Callable[..., TestClient]
) -> None:
    """正式服务不赠送付费套餐：注册后应停在免费版，而不是 365 天 SVIP。"""
    settings = _settings(tmp_path, require_login=True, allow_registration=True)
    with build_client(settings_override=settings) as client:
        context = client.app.state.context
        context.test_mode.update(enabled=False, actor="test")
        # 正式服务下验证码走 strict；这里直接放行校验，聚焦「是否赠送试用套餐」。
        context.accounts._verification.verify_code = lambda *args, **kwargs: True

        registered = client.post("/api/v1/auth/register", json=_register_payload())
        assert registered.status_code == 200, registered.text

        overview = client.get("/api/v1/admin/subscription").json()
        assert overview["entitlements"]["plan_code"] == "free"
        assert overview["history"] == []


def test_login_accepts_email_and_phone(
    tmp_path: Path, build_client: Callable[..., TestClient]
) -> None:
    settings = _settings(tmp_path, require_login=True, allow_registration=True)
    with build_client(settings_override=settings) as client:
        assert client.post("/api/v1/auth/register", json=_register_payload()).status_code == 200
        client.post("/api/v1/auth/logout")

        for identifier in ("owner@example.com", "13800138000"):
            login = client.post(
                "/api/v1/auth/login",
                json={"username": identifier, "password": STRONG_PASSWORD},
            )
            assert login.status_code == 200, login.text
            assert login.json()["user"]["username"] == "owner"
            client.post("/api/v1/auth/logout")


def test_auth_can_be_disabled(tmp_path: Path, build_client: Callable[..., TestClient]) -> None:
    settings = _settings(tmp_path, enabled=False)
    with build_client(settings_override=settings) as client:
        status = client.get("/api/v1/auth/status").json()
        assert status["auth_enabled"] is False
        assert status["setup_required"] is False

        response = client.post(
            "/api/v1/auth/login", json={"username": "owner", "password": STRONG_PASSWORD}
        )
        assert response.status_code == 403
        assert response.json()["error"]["code"] == "feature_disabled"

        # 关闭账号体系时也不强制登录（单机模式的原有行为）。
        assert client.get("/api/v1/admin/settings").status_code == 200


# ---------------------------------------------------------------------------
# 验证码找回、个人资料与注册加固（1.1.0）
# ---------------------------------------------------------------------------


def test_setup_and_recover_via_verification_code(auth_client: TestClient) -> None:
    _setup(auth_client)

    sent = auth_client.post(
        "/api/v1/auth/verification",
        json={"channel": "email", "target": "owner@example.com"},
    )
    assert sent.status_code == 200, sent.text
    assert sent.json()["mode"] == "stub"

    auth_client.post("/api/v1/auth/logout")
    recovered = auth_client.post(
        "/api/v1/auth/recover",
        json={
            "username": "owner",
            "channel": "email",
            "target": "owner@example.com",
            "code": "任意验证码",
            "new_password": "N3w-Passw0rd!2027",
        },
    )
    assert recovered.status_code == 200, recovered.text

    login = auth_client.post(
        "/api/v1/auth/login",
        json={"username": "owner", "password": "N3w-Passw0rd!2027"},
    )
    assert login.status_code == 200


def test_verification_rejects_invalid_target(auth_client: TestClient) -> None:
    _setup(auth_client)

    response = auth_client.post(
        "/api/v1/auth/verification",
        json={"channel": "email", "target": "not-an-email"},
    )

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_input"


def test_profile_update_changes_nickname_avatar_and_org(auth_client: TestClient) -> None:
    payload = _setup(auth_client)
    csrf = _csrf(payload)
    avatar = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB"

    updated = auth_client.patch(
        "/api/v1/auth/profile",
        json={
            "display_name": "品牌保护负责人",
            "email": "owner@example.com",
            "email_code": "000000",
            "avatar": avatar,
            "organization_name": "示例集团",
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert updated.status_code == 200, updated.text
    user = updated.json()["user"]
    assert user["display_name"] == "品牌保护负责人"
    assert user["avatar"] == avatar
    assert user["tenant"]["name"] == "示例集团"

    me = auth_client.get("/api/v1/auth/me").json()["user"]
    assert me["display_name"] == "品牌保护负责人"
    assert me["email"] == "owner@example.com"


def test_profile_contact_change_requires_verification(auth_client: TestClient) -> None:
    payload = _setup(auth_client)
    csrf = _csrf(payload)

    missing = auth_client.patch(
        "/api/v1/auth/profile",
        json={"email": "owner@example.com"},
        headers={"X-CSRF-Token": csrf},
    )
    assert missing.status_code == 400
    assert missing.json()["error"]["code"] == "invalid_input"

    accepted = auth_client.patch(
        "/api/v1/auth/profile",
        json={"email": "owner@example.com", "email_code": "000000"},
        headers={"X-CSRF-Token": csrf},
    )
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["user"]["email"] == "owner@example.com"

    # 只改昵称时不要求验证码，也不应改动已绑定邮箱。
    nickname = auth_client.patch(
        "/api/v1/auth/profile",
        json={"display_name": "新昵称", "email": "owner@example.com"},
        headers={"X-CSRF-Token": csrf},
    )
    assert nickname.status_code == 200, nickname.text
    assert nickname.json()["user"]["display_name"] == "新昵称"
    assert nickname.json()["user"]["email"] == "owner@example.com"


def test_profile_contact_must_be_unique(auth_client: TestClient) -> None:
    payload = _setup(auth_client)
    csrf = _csrf(payload)
    auth_client.patch(
        "/api/v1/auth/profile",
        json={"email": "owner@example.com", "email_code": "000000"},
        headers={"X-CSRF-Token": csrf},
    )

    created = auth_client.post(
        "/api/v1/admin/users",
        json={
            "username": "analyst",
            "password": "Ana-Passw0rd!2026",
            "email": "analyst@example.com",
            "role": "analyst",
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert created.status_code == 200, created.text

    conflict = auth_client.patch(
        "/api/v1/auth/profile",
        json={"email": "analyst@example.com", "email_code": "000000"},
        headers={"X-CSRF-Token": csrf},
    )
    assert conflict.status_code == 409
    assert conflict.json()["error"]["code"] == "conflict"


def test_delete_own_account(auth_client: TestClient) -> None:
    payload = _setup(auth_client)
    csrf = _csrf(payload)
    created = auth_client.post(
        "/api/v1/admin/users",
        json={
            "username": "analyst",
            "password": "Ana-Passw0rd!2026",
            "role": "analyst",
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert created.status_code == 200, created.text

    auth_client.post("/api/v1/auth/logout")
    login = _login(auth_client, "analyst", "Ana-Passw0rd!2026")
    deleted = auth_client.post(
        "/api/v1/auth/account/delete",
        json={"password": "Ana-Passw0rd!2026"},
        headers={"X-CSRF-Token": _csrf(login)},
    )
    assert deleted.status_code == 200, deleted.text
    assert deleted.json()["deleted"] is True

    retry = auth_client.post(
        "/api/v1/auth/login",
        json={"username": "analyst", "password": "Ana-Passw0rd!2026"},
    )
    assert retry.status_code == 401


def test_last_owner_cannot_delete_account(auth_client: TestClient) -> None:
    payload = _setup(auth_client)
    response = auth_client.post(
        "/api/v1/auth/account/delete",
        json={"password": STRONG_PASSWORD},
        headers={"X-CSRF-Token": _csrf(payload)},
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "forbidden"


def test_profile_rejects_invalid_avatar(auth_client: TestClient) -> None:
    payload = _setup(auth_client)

    response = auth_client.patch(
        "/api/v1/auth/profile",
        json={"avatar": "https://evil.example/avatar.png"},
        headers={"X-CSRF-Token": _csrf(payload)},
    )

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_input"


def test_registration_requires_invite_when_configured(
    tmp_path: Path, build_client: Callable[..., TestClient]
) -> None:
    settings = _settings(tmp_path, require_login=True, allow_registration=True)
    settings.auth.registration_invite_code = "INVITE-2026"
    with build_client(settings_override=settings) as client:
        rejected = client.post(
            "/api/v1/auth/register",
            json=_register_payload(),
        )
        assert rejected.status_code == 403

        accepted = client.post(
            "/api/v1/auth/register",
            json=_register_payload(invite_code="INVITE-2026"),
        )
        assert accepted.status_code == 200, accepted.text
        assert accepted.json()["user"]["tenant"]["slug"] == "acme"

        # 多租户找回必须带组织标识，否则会在默认租户里找不到账号。
        client.post("/api/v1/auth/logout")
        recovered = client.post(
            "/api/v1/auth/recover",
            json={
                "username": "owner",
                "tenant": "acme",
                "channel": "phone",
                "target": "13800138000",
                "code": "000000",
                "new_password": "R3covered-Passw0rd!2027",
            },
        )
        assert recovered.status_code == 200, recovered.text
        login = client.post(
            "/api/v1/auth/login",
            json={
                "username": "owner",
                "password": "R3covered-Passw0rd!2027",
                "tenant": "acme",
            },
        )
        assert login.status_code == 200
