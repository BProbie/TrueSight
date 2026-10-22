"""根配置读取：默认值、Logo 解析、路径边界与降级说明。"""

from __future__ import annotations

import json
from pathlib import Path

from app.core.site_config import load_site_config


def _write_config(path: Path, payload: dict[str, object]) -> Path:
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return path


def test_missing_config_uses_defaults(tmp_path: Path) -> None:
    """配置文件缺失时使用内置默认值，并留下可见的中文说明。"""
    config = load_site_config(tmp_path / "missing.json")

    assert config.logo.fallback_glyph == "👀"
    assert config.logo.fallback_letter == "T"
    assert config.dashboard_days == 30
    assert config.allowed_hosts == ()
    assert config.logo_url == ""
    assert any("未找到" in message for message in config.warnings)


def test_local_logo_and_public_values(tmp_path: Path) -> None:
    """本地 Logo、默认窗口、允许 Host 与公网地址都能被读取。"""
    (tmp_path / "brand.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    config_path = _write_config(
        tmp_path / "truesight.config.json",
        {
            "logo": {"image": "brand.png", "fallback_glyph": "🛡", "fallback_letter": "M"},
            "public": {
                "base_url": "https://protect.example.com/",
                "allowed_hosts": ["protect.example.com", "*.example.com", ""],
                "dashboard_days": 7,
            },
        },
    )

    config = load_site_config(config_path)

    assert config.logo_path == (tmp_path / "brand.png").resolve()
    assert config.logo_url == "/api/v1/site-logo"
    assert config.logo.fallback_glyph == "🛡"
    assert config.logo.fallback_letter == "M"
    assert config.dashboard_days == 7
    assert config.allowed_hosts == ("protect.example.com", "*.example.com")
    assert config.public_base_url == "https://protect.example.com"
    assert config.warnings == ()


def test_remote_logo_url_is_kept(tmp_path: Path) -> None:
    """远程 Logo 不落本地文件，直接作为地址返回。"""
    config_path = _write_config(
        tmp_path / "truesight.config.json",
        {"logo": {"image": "https://cdn.example.com/logo.png"}},
    )

    config = load_site_config(config_path)

    assert config.logo_url == "https://cdn.example.com/logo.png"
    assert config.logo_path is None


def test_invalid_json_falls_back(tmp_path: Path) -> None:
    """JSON 损坏时不崩溃，退回默认值并说明原因。"""
    config_path = tmp_path / "truesight.config.json"
    config_path.write_text("{not-json", encoding="utf-8")

    config = load_site_config(config_path)

    assert config.dashboard_days == 30
    assert config.logo_url == ""
    assert any("读取失败" in message for message in config.warnings)


def test_relative_logo_cannot_escape_config_dir(tmp_path: Path) -> None:
    """相对路径不允许用 ../ 离开配置目录，避免无意的越界读取。"""
    outside = tmp_path.parent / "outside-logo.png"
    outside.write_bytes(b"png")
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    config_path = _write_config(
        config_dir / "truesight.config.json",
        {"logo": {"image": "../outside-logo.png"}},
    )

    config = load_site_config(config_path)

    assert config.logo_path is None
    assert any("相对路径不能离开" in message for message in config.warnings)


def test_absolute_logo_path_is_accepted(tmp_path: Path) -> None:
    """绝对路径（含 Windows 的 D:\\... 写法）是显式配置，允许指向任意目录。"""
    logo = tmp_path / "external" / "logo.png"
    logo.parent.mkdir()
    logo.write_bytes(b"png")
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    config_path = _write_config(
        config_dir / "truesight.config.json",
        {"logo": {"image": str(logo)}},
    )

    config = load_site_config(config_path)

    assert config.logo_path == logo.resolve()
    assert config.logo_url == "/api/v1/site-logo"
    assert config.warnings == ()


def test_logo_with_unsupported_suffix_is_rejected(tmp_path: Path) -> None:
    """只接受常见位图后缀，SVG 等不当作 Logo 读取。"""
    (tmp_path / "brand.svg").write_text("<svg />", encoding="utf-8")
    config_path = _write_config(
        tmp_path / "truesight.config.json",
        {"logo": {"image": "brand.svg"}},
    )

    config = load_site_config(config_path)

    assert config.logo_path is None
    assert any("PNG/JPG" in message for message in config.warnings)


def test_dashboard_days_and_hosts_are_validated(tmp_path: Path) -> None:
    """非 7/30/90 的窗口回退 30；非法 Host 项被忽略。"""
    config_path = _write_config(
        tmp_path / "truesight.config.json",
        {
            "public": {
                "dashboard_days": 14,
                "allowed_hosts": ["ok.example.com", "https://bad.example.com", 3],
            }
        },
    )

    config = load_site_config(config_path)

    assert config.dashboard_days == 30
    assert config.allowed_hosts == ("ok.example.com",)
    assert any("7/30/90" in message for message in config.warnings)
    assert any("不是主机名" in message for message in config.warnings)
