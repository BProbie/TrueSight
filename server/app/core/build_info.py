"""构建元数据（在打包时可写入 ``edition.txt``，决定产物是否包含 A 端）。

为什么不在运行时读环境变量决定版本
----------------------------------
环境变量可以被目标机器上的任何人改写；一旦把 ``business`` 产物改成
``internal``，企业就能看到平台入口。构建脚本把版本写进产物内部，
运行时只读 **打包资源**，从根上消除这条提权路径（源码运行仍然允许
``TRUESIGHT_EDITION`` 覆盖，便于开发与测试）。
"""

from __future__ import annotations

from app.core.runtime import bundle_dir

#: 构建脚本写入的版本文件名（随 PyInstaller 打进 ``_MEIPASS``）。
EDITION_FILE = "edition.txt"

#: 允许的版本取值（与 :class:`app.core.config.Edition` 保持一致）。
VALID_EDITIONS = frozenset({"business", "internal"})


def bundled_edition() -> str:
    """读取打包时写入的版本；源码运行或文件损坏时返回空串。"""
    try:
        path = bundle_dir() / EDITION_FILE
        value = path.read_text(encoding="utf-8").strip().lower()
    except (OSError, UnicodeDecodeError):
        return ""
    return value if value in VALID_EDITIONS else ""


__all__ = ["EDITION_FILE", "VALID_EDITIONS", "bundled_edition"]
