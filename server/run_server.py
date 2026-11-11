"""TrueSight / 明鉴 —— 独立可执行文件入口。

为什么需要它
------------
源码运行依赖 Python 3.12 与 Node 20；打包成可执行文件后，用户只需要双击运行。
本入口只做四件事：解析少量参数、准备设置、启动 Uvicorn、按需打开浏览器。
真正的应用装配仍在 :func:`app.main.create_app`，避免出现「打包专用逻辑」。

参数优先级：命令行 > 环境变量 > ``.env`` > 代码默认值。
"""

from __future__ import annotations

import argparse
import multiprocessing
import os
import threading
import webbrowser
from collections.abc import Sequence

import uvicorn

from app import RELEASE_STAGE, __version__
from app.core.config import Settings
from app.main import create_app


def build_parser() -> argparse.ArgumentParser:
    """命令行参数（与源码运行的 ``scripts/run.ps1`` 保持同一语义）。"""
    parser = argparse.ArgumentParser(
        prog="TrueSight",
        description=f"TrueSight / 明鉴 {__version__}（{RELEASE_STAGE}）—— 旁路式品牌仿冒防护",
    )
    parser.add_argument("--host", default=None, help="监听地址，默认 127.0.0.1")
    parser.add_argument("--port", type=int, default=None, help="监听端口，默认 8000")
    parser.add_argument(
        "--mode",
        choices=("local", "public"),
        default=None,
        help="运行模式：local（全功能）/ public（只读脱敏）",
    )
    parser.add_argument("--data-dir", default=None, help="数据目录，默认是可执行文件旁的 data/")
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="启动后不自动打开浏览器（服务器/无桌面环境使用）",
    )
    return parser


def banner_lines(settings: Settings, base_url: str) -> list[str]:
    """生成启动横幅（拆成纯函数便于测试地址是否齐全）。"""
    lines = [
        "=" * 62,
        f"TrueSight / 明鉴 {__version__}（{RELEASE_STAGE}）",
        f"运行模式：{settings.mode.value}",
        f"数据目录：{settings.resolved_data_dir}",
        f"访问地址：{base_url}/",
    ]
    if settings.is_local:
        lines.append(f"管理后台：{base_url}/admin/")
        if settings.is_internal:
            lines.append(f"平台控制台：{base_url}/root/")
    lines.append("按 Ctrl+C 停止服务。")
    lines.append("=" * 62)
    return lines


def main(argv: Sequence[str] | None = None) -> None:
    """启动服务并阻塞到进程退出。"""
    # PyInstaller 的 onefile 模式在 Windows 上需要它来处理子进程冻结。
    multiprocessing.freeze_support()

    args = build_parser().parse_args(argv)
    if args.mode:
        os.environ["TRUESIGHT_MODE"] = args.mode
    if args.host:
        os.environ["TRUESIGHT_HOST"] = args.host
    if args.port:
        os.environ["TRUESIGHT_PORT"] = str(args.port)
    if args.data_dir:
        os.environ["TRUESIGHT_DATA_DIR"] = args.data_dir

    settings = Settings()
    app = create_app(settings)

    browse_host = "127.0.0.1" if settings.host in {"0.0.0.0", "::"} else settings.host
    base_url = f"http://{browse_host}:{settings.port}"

    print("\n".join(banner_lines(settings, base_url)))

    if not args.no_browser:
        # 等 Uvicorn 真正开始监听再打开，避免浏览器先拿到连接失败页。
        opener = threading.Timer(1.2, lambda: webbrowser.open(f"{base_url}/"))
        opener.daemon = True
        opener.start()

    uvicorn.run(
        app,
        host=settings.host,
        port=settings.port,
        log_level="info",
    )


if __name__ == "__main__":
    main()
