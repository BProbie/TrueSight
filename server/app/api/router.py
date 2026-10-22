"""路由装配。

模式差异
--------
* **public 模式**：只挂载公网路由（goto / report / dashboard）。
* **local 模式**：公网路由 + 管理后台路由（管理后台在后续模块接入）。

公网路由在两种模式下都注册，因此「接口被管理员关闭」表现为明确的
``feature_disabled``（403），而不是难以排查的 404。
"""

from __future__ import annotations

from fastapi import APIRouter

from app.api.local import PAGE_ROUTERS
from app.api.public import dashboard as public_dashboard
from app.api.public import goto as public_goto
from app.api.public import report as public_report
from app.api.public import site as public_site
from app.core.config import Settings
from app.core.logging import get_logger, log_event

logger = get_logger(__name__)


def build_api_router(settings: Settings) -> APIRouter:
    """按运行模式装配 API 路由。"""
    router = APIRouter()

    router.include_router(public_dashboard.router)
    router.include_router(public_goto.router)
    router.include_router(public_report.router)
    router.include_router(public_site.router)

    if settings.is_local:
        # 管理后台能改配置、能触发对外请求，因此**只在本地模式挂载**。
        # 公网模式下这些接口连路由都不存在（不是「返回 403」而是 404）：
        # 让攻击面直接消失，比给一个开关更彻底。
        for page in PAGE_ROUTERS:
            router.include_router(page)
    else:
        log_event(logger, 20, "公网模式：管理后台路由未挂载")

    return router
