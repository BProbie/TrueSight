"""FastAPI 依赖注入。

所有依赖都从 ``request.app.state.context`` 取值，因此测试只需替换上下文中的
组件（例如换成脚本化评估器）即可，无需 monkeypatch 全局状态。
"""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends, Request

from app.context import AppContext
from app.core.config import Settings
from app.core.security import SecurityServices
from app.core.site_config import SiteConfig
from app.scheduler.service import SchedulerService
from app.services.admin import AdminService
from app.services.dashboard import DashboardService
from app.services.goto import GotoService
from app.services.report import ReportService


def get_context(request: Request) -> AppContext:
    """取应用上下文。"""
    return request.app.state.context


ContextDep = Annotated[AppContext, Depends(get_context)]


def get_settings(context: ContextDep) -> Settings:
    return context.settings


SettingsDep = Annotated[Settings, Depends(get_settings)]


def get_site_config(request: Request) -> SiteConfig:
    """根目录配置解析结果（由应用启动时写入 ``app.state``）。"""
    return request.app.state.site_config


SiteConfigDep = Annotated[SiteConfig, Depends(get_site_config)]


def get_security(context: ContextDep) -> SecurityServices:
    return context.security


SecurityDep = Annotated[SecurityServices, Depends(get_security)]


def get_goto_service(context: ContextDep) -> GotoService:
    return context.goto


GotoServiceDep = Annotated[GotoService, Depends(get_goto_service)]


def get_report_service(context: ContextDep) -> ReportService:
    return context.report


ReportServiceDep = Annotated[ReportService, Depends(get_report_service)]


def get_dashboard_service(context: ContextDep) -> DashboardService:
    return context.dashboard


DashboardServiceDep = Annotated[DashboardService, Depends(get_dashboard_service)]


def get_admin_service(context: ContextDep) -> AdminService:
    """本地管理后台服务（仅在 ``local`` 模式的路由上使用）。"""
    return context.admin


AdminServiceDep = Annotated[AdminService, Depends(get_admin_service)]


def get_scheduler(context: ContextDep) -> SchedulerService:
    return context.scheduler


SchedulerServiceDep = Annotated[SchedulerService, Depends(get_scheduler)]


def _client_host(request: Request, context: AppContext) -> str:
    """按受信代理配置解析客户端地址。

    未配置 ``abuse.trusted_proxies`` 时**完全忽略**转发头，
    防止客户端伪造 ``X-Forwarded-For`` 绕过限流或复用他人的人机验证票据。
    """
    peer = request.client.host if request.client else "unknown"
    forwarded = request.headers.get("x-forwarded-for") or request.headers.get("x-real-ip", "")
    return context.security.client_host(peer, forwarded)


def get_client_key(request: Request, context: ContextDep) -> str:
    """客户端指纹：由 IP + UA + 路径派生哈希，绝不落明文 IP。

    取不到客户端信息时退化为 ``anonymous``，保证限流键始终存在。
    """
    user_agent = request.headers.get("user-agent", "")
    return context.security.client_key(_client_host(request, context), user_agent, request.url.path)


ClientKeyDep = Annotated[str, Depends(get_client_key)]


def get_client_subject(request: Request, context: ContextDep) -> str:
    """人机验证主体：只取 IP + UA，**不含请求路径**。

    为什么不能复用 ``get_client_key``：挑战接口与确认接口的路径不同，
    若把 path 算进主体，用户永远无法通过人机验证（这是一个真实踩过的坑）。
    """
    user_agent = request.headers.get("user-agent", "")
    return context.security.client_key(_client_host(request, context), user_agent)


ClientSubjectDep = Annotated[str, Depends(get_client_subject)]


def wants_json(request: Request, format_param: str | None) -> bool:
    """判断调用方是否要 JSON 而非 302 跳转。

    显式 ``format=json`` 优先；否则看 ``Accept`` 头是否偏好 JSON。
    """
    if format_param:
        return format_param.lower() == "json"
    accept = request.headers.get("accept", "")
    return "application/json" in accept and "text/html" not in accept
