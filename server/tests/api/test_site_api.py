"""站点配置接口：外观参数、Logo 静态文件与允许 Host 限制。"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from app.core.site_config import LogoConfig, SiteConfig
from fastapi.testclient import TestClient


def test_site_config_returns_public_values(
    build_client: Callable[..., TestClient],
) -> None:
    """接口返回 Logo 地址、回退字形、默认窗口与公网地址，不含敏感字段。"""
    site = SiteConfig(
        logo=LogoConfig(
            image="https://cdn.example.com/logo.png",
            fallback_glyph="🛡",
            fallback_letter="M",
        ),
        dashboard_days=7,
        logo_remote_url="https://cdn.example.com/logo.png",
    )
    with build_client(site_config=site) as client:
        response = client.get("/api/v1/site-config")

    assert response.status_code == 200
    payload = response.json()
    assert payload["logo_url"] == "https://cdn.example.com/logo.png"
    assert payload["logo_fallback_glyph"] == "🛡"
    assert payload["logo_fallback_letter"] == "M"
    assert payload["dashboard_days"] == 7
    assert payload["public_base_url"] == "http://127.0.0.1:8000"


def test_site_logo_serves_configured_file(
    build_client: Callable[..., TestClient], tmp_path: Path
) -> None:
    """配置了本地 Logo 时按图片返回；内容与文件一致。"""
    logo = tmp_path / "logo.png"
    logo.write_bytes(b"\x89PNG\r\n\x1a\nfake")
    site = SiteConfig(logo_path=logo)
    with build_client(site_config=site) as client:
        response = client.get("/api/v1/site-logo")

    assert response.status_code == 200
    assert response.content == logo.read_bytes()
    assert response.headers["content-type"].startswith("image/png")


def test_site_logo_without_configuration_is_404(
    build_client: Callable[..., TestClient],
) -> None:
    """未配置本地 Logo 时明确 404，前端据此回退字形。"""
    with build_client(site_config=SiteConfig()) as client:
        response = client.get("/api/v1/site-logo")

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"


def test_allowed_hosts_rejects_unknown_host(
    build_client: Callable[..., TestClient],
) -> None:
    """配置允许 Host 后，伪造 Host 的请求被拒绝。"""
    site = SiteConfig(allowed_hosts=("testserver",))
    with build_client(site_config=site) as client:
        allowed = client.get("/healthz")
        rejected = client.get("/healthz", headers={"host": "evil.example.com"})

    assert allowed.status_code == 200
    assert rejected.status_code == 400
