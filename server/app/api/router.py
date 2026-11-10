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
from app.api.local import auth as local_auth
from app.api.open import intel as open_intel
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
    # 对外开放情报：只读 + API Key 鉴权，local 与 public 模式都可用。
    router.include_router(open_intel.router)

    if settings.is_local:
        # 账号接口（登录/初始化/成员管理）只在本地/托管管理端存在；
        # 登录本身必须匿名可达，因此独立于受登录守卫保护的管理页路由。
        router.include_router(local_auth.router)
        # 管理后台能改配置、能触发对外请求，因此**只在本地模式挂载**。
        # 公网模式下这些接口连路由都不存在（不是「返回 403」而是 404）：
        # 让攻击面直接消失，比给一个开关更彻底。
        for page in PAGE_ROUTERS:
            router.include_router(page)
        if settings.is_internal:
            # A 端只在 internal 构建挂载；business 产物里连这行代码都不会
            # 进入执行路径（配合打包脚本的 --exclude-module）。
            from app.api.platform import root as platform_root

            router.include_router(platform_root.router)
    else:
        log_event(logger, 20, "公网模式：管理后台路由未挂载")

    return router
