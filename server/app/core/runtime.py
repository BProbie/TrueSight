"""运行时路径：区分「源码运行」与「PyInstaller 独立可执行文件」。

为什么单独一层
--------------
打包后 ``__file__`` 指向 PyInstaller 解压出的临时目录，不能再按
``Path(__file__).parents[2]`` 推断仓库结构；同时**可写数据**必须放在可执行文件
旁边（否则退出即丢），而**只读资源**（前端产物）在临时解压目录里。
把这两个概念拆开，避免后续每个模块各自判断 ``sys.frozen``。
"""

from __future__ import annotations

import sys
from pathlib import Path


def is_frozen() -> bool:
    """当前是否运行在 PyInstaller 等打包环境中。"""
    return bool(getattr(sys, "frozen", False))


def executable_dir() -> Path:
    """可执行文件所在目录（源码运行时是当前 Python 解释器目录）。"""
    return Path(sys.executable).resolve().parent


def bundle_dir() -> Path:
    """打包资源目录（PyInstaller onefile 的临时解压目录 ``_MEIPASS``）。"""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return Path(meipass).resolve()
    return Path(__file__).resolve().parents[2]


__all__ = ["bundle_dir", "executable_dir", "is_frozen"]
