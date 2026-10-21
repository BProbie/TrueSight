"""打包运行时路径的单元测试。

核心契约
--------
1. 源码运行时不能误判为「已打包」；
2. 打包运行时：可写根目录是可执行文件所在目录，资源根目录是 ``_MEIPASS``。
"""

from __future__ import annotations

import sys
from pathlib import Path

from app.core import runtime


def test_source_run_is_not_frozen() -> None:
    assert runtime.is_frozen() is False


def test_frozen_paths_split_writable_and_bundled_roots(monkeypatch, tmp_path: Path) -> None:
    exe = tmp_path / "portable" / "TrueSight.exe"
    exe.parent.mkdir(parents=True)
    exe.write_text("", encoding="utf-8")
    bundle = tmp_path / "bundle"
    bundle.mkdir()

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(exe))
    monkeypatch.setattr(sys, "_MEIPASS", str(bundle), raising=False)

    assert runtime.is_frozen() is True
    assert runtime.executable_dir() == exe.parent
    assert runtime.bundle_dir() == bundle
