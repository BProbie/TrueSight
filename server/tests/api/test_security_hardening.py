"""安全响应头与公共接口严格校验。"""

from __future__ import annotations

from collections.abc import Callable

from app.core.config import Settings
from fastapi.testclient import TestClient


def test_health_endpoint_carries_security_headers(
    build_client: Callable[..., TestClient],
) -> None:
    with build_client() as client:
        response = client.get("/healthz")

    assert response.status_code == 200
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    csp = response.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in csp
    assert "script-src 'self'" in csp
    # 默认地址是 http，不应发送 HSTS。
    assert "strict-transport-security" not in response.headers


def test_https_public_url_enables_hsts(
    build_client: Callable[..., TestClient], settings: Settings
) -> None:
    https_settings = settings.model_copy(update={"public_base_url": "https://protect.example.com"})
    with build_client(settings_override=https_settings) as client:
        response = client.get("/healthz")

    assert response.headers["strict-transport-security"] == "max-age=31536000; includeSubDomains"


def test_debug_mode_allows_swagger_cdn(
    build_client: Callable[..., TestClient], settings: Settings
) -> None:
    debug_settings = settings.model_copy(update={"debug": True})
    with build_client(settings_override=debug_settings) as client:
        response = client.get("/healthz")

    csp = response.headers["content-security-policy"]
    assert "https://cdn.jsdelivr.net" in csp


def test_confirm_rejects_undeclared_fields(
    build_client: Callable[..., TestClient],
) -> None:
    """公共接口与管理接口一致：未声明字段直接 422。"""
    with build_client() as client:
        response = client.post(
            "/api/v1/goto/confirm",
            json={"ticket": "dummy", "confirmations": 1, "bypass": True},
        )

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_input"
