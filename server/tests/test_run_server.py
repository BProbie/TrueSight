"""独立可执行文件入口的启动横幅测试。"""

from __future__ import annotations

from pathlib import Path

from app.core.config import Settings
from run_server import banner_lines


def _settings(tmp_path: Path, *, edition: str) -> Settings:
    return Settings(
        _env_file=None,
        data_dir=tmp_path,
        edition=edition,
    )


def test_banner_includes_admin_and_platform_entries(tmp_path: Path) -> None:
    lines = banner_lines(_settings(tmp_path, edition="internal"), "http://127.0.0.1:8000")

    assert "管理后台：http://127.0.0.1:8000/admin/" in lines
    assert "平台控制台：http://127.0.0.1:8000/root/" in lines


def test_banner_omits_platform_entry_for_business_build(tmp_path: Path) -> None:
    lines = banner_lines(_settings(tmp_path, edition="business"), "http://127.0.0.1:8000")

    assert not any("/root/" in line for line in lines)
