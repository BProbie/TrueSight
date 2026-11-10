"""前端静态产物挂载（单进程部署用）。

为什么由后端直接挂前端
----------------------
方案里客户端是独立部署的（``deploy/nginx`` 反代），但演示与单机场景下让
FastAPI 直接把构建产物挂起来最省事：一个进程、一个端口、一份数据目录，
没有跨域、没有额外 CORS 配置。

挂载规则
--------
==============  ======================  ==================================
前端            路径                     说明
==============  ======================  ==================================
web-client      ``/``（最后注册）        公网侧：``/``、``/gate``、``/report``
admin-console   ``/admin``               仅 local 模式挂载
==============  ======================  ==================================

安全与降级
----------
* **只读挂载**：静态文件服务不执行任何后端逻辑，也不会暴露 ``data/`` 目录
  （只挂构建产物目录，绝不是仓库根目录）；
* **产物缺失即不挂**：没构建前端时后端照常工作，只是没有页面 ——
  接口优先，页面是可选装饰，这与「分级降级」一致；
* **管理后台在公网模式绝不可达**：连挂载都不会发生。
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from app.core.config import Settings
from app.core.logging import get_logger, log_event

logger = get_logger(__name__)

#: 公网侧需要由前端接管的固定路径（后端会 302 到这里）。
WEB_CLIENT_SPA_PATHS: tuple[str, ...] = ("/gate", "/report")


class FrontendStaticFiles(StaticFiles):
    """前端产物静态服务：HTML 不缓存，带指纹的构建资源长缓存。

    为什么必须显式设置：浏览器会对 ``index.html`` 做启发式缓存，升级后
    可能继续加载旧入口，表现为「后端已经改了、页面还是旧的」。入口文件
    走 ``no-cache``（每次都回源校验），Vite 产出的哈希资源才允许 immutable。
    """

    async def get_response(self, path: str, scope):  # type: ignore[no-untyped-def]
        response = await super().get_response(path, scope)
        if response.status_code == 200:
            if path.endswith(".html") or path in {"", "."}:
                response.headers["Cache-Control"] = "no-cache"
            else:
                response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        return response


def web_client_dist(settings: Settings) -> Path:
    """公网侧构建产物目录。"""
    return settings.frontend_dist_path("web-client")


def admin_console_dist(settings: Settings) -> Path:
    """管理后台构建产物目录。"""
    return settings.frontend_dist_path("admin-console")


def root_console_dist(settings: Settings) -> Path:
    """A 端平台控制台构建产物目录（仅 internal 构建存在）。"""
    return settings.frontend_dist_path("root-console")


def mount_frontends(app: FastAPI, settings: Settings) -> dict[str, bool]:
    """按「产物是否存在」挂载前端；返回各前端是否挂载成功。

    必须在所有 API 路由注册**之后**调用，且**先挂 ``/admin``、后挂根路径**：
    Starlette 按注册顺序匹配，根路径挂载会吞掉它之后注册的一切，
    顺序写反会让 ``/admin`` 落到公网侧产物里去找文件（表现为 404）。
    """
    mounted = {"web_client": False, "admin_console": False, "root_console": False}

    if settings.is_internal:
        # A 端最先挂载：路径最具体，且 business 构建根本不会走到这里。
        root_dist = root_console_dist(settings)
        if (root_dist / "index.html").is_file():
            app.get("/root", include_in_schema=False)(_redirect("/root/"))
            app.mount(
                "/root",
                FrontendStaticFiles(directory=root_dist, html=True),
                name="root-console",
            )
            mounted["root_console"] = True
            log_event(logger, 20, "已挂载平台控制台前端", path=str(root_dist))
        else:
            log_event(logger, 30, "未找到平台控制台前端产物，跳过挂载", path=str(root_dist))

    if settings.is_local:
        admin_dist = admin_console_dist(settings)
        if (admin_dist / "index.html").is_file():
            app.get("/admin", include_in_schema=False)(_redirect("/admin/"))
            app.mount(
                "/admin", FrontendStaticFiles(directory=admin_dist, html=True), name="admin-console"
            )
            mounted["admin_console"] = True
            log_event(logger, 20, "已挂载管理后台前端", path=str(admin_dist))
        else:
            log_event(logger, 30, "未找到管理后台前端产物，跳过挂载", path=str(admin_dist))

    web_dist = web_client_dist(settings)
    if (web_dist / "index.html").is_file():
        index = web_dist / "index.html"

        # SPA 固定路径：/gate（拦截中间页）与 /report（举报页）都由前端接管。
        for path in WEB_CLIENT_SPA_PATHS:
            app.get(path, include_in_schema=False)(_index_handler(index))
        app.mount("/", FrontendStaticFiles(directory=web_dist, html=True), name="web-client")
        mounted["web_client"] = True
        log_event(logger, 20, "已挂载公网侧前端", path=str(web_dist))
    else:
        log_event(logger, 30, "未找到公网侧前端产物，跳过挂载", path=str(web_dist))

    return mounted


def _index_handler(index: Path) -> Callable[[], FileResponse]:
    """生成一个返回指定 index.html 的处理函数（SPA 固定路径用）。"""

    def _serve() -> FileResponse:
        return FileResponse(index, headers={"Cache-Control": "no-cache"})

    return _serve


def _redirect(target: str) -> Callable[[], RedirectResponse]:
    """把无尾斜杠的入口重定向到带斜杠路径（StaticFiles 只认后者）。"""

    def _go() -> RedirectResponse:
        return RedirectResponse(url=target, status_code=307)

    return _go


__all__ = [
    "WEB_CLIENT_SPA_PATHS",
    "admin_console_dist",
    "mount_frontends",
    "root_console_dist",
    "web_client_dist",
]
