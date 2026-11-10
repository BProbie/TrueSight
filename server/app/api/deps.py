"""FastAPI 依赖注入。

所有依赖都从 ``request.app.state.context`` 取值，因此测试只需替换上下文中的
组件（例如换成脚本化评估器）即可，无需 monkeypatch 全局状态。
"""

from __future__ import annotations

import hmac
from collections.abc import Callable
from typing import Annotated, Any

from fastapi import Depends, Request

from app.context import AppContext
from app.core.config import Settings
from app.core.errors import (
    AuthenticationError,
    CsrfInvalidError,
    FeatureDisabledError,
    ForbiddenError,
)
from app.core.security import SecurityServices
from app.core.site_config import SiteConfig
from app.db.enums import UserRole
from app.scheduler.service import SchedulerService
from app.services.accounts import Principal
from app.services.admin import AdminService
from app.services.dashboard import DashboardService
from app.services.goto import GotoService
from app.services.intel import IntelPrincipal, IntelService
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


def get_intel_service(context: ContextDep) -> IntelService:
    return context.intel


IntelServiceDep = Annotated[IntelService, Depends(get_intel_service)]


# ---------------------------------------------------------------------------
# 账号与权限
# ---------------------------------------------------------------------------


def get_optional_principal(request: Request, context: ContextDep) -> Principal | None:
    """解析当前会话；未登录返回 ``None``（供状态接口使用）。

    中间件已在受保护路径上解析过一次并写入 ``request.state``，这里优先复用，
    避免一次请求查两次库。
    """
    cached = getattr(request.state, "principal", None)
    if isinstance(cached, Principal):
        return cached
    token = request.cookies.get(context.settings.auth.cookie_name, "")
    return context.accounts.resolve_session(token)


OptionalPrincipalDep = Annotated[Principal | None, Depends(get_optional_principal)]


def get_current_principal(request: Request, context: ContextDep) -> Principal:
    """要求已登录；否则抛 401。"""
    principal = get_optional_principal(request, context)
    if principal is None:
        raise AuthenticationError("请先登录后再访问。")
    return principal


PrincipalDep = Annotated[Principal, Depends(get_current_principal)]


def require_role(minimum: UserRole) -> Callable[..., Principal]:
    """生成「至少具备某角色」的依赖。"""

    def dependency(principal: PrincipalDep) -> Principal:
        if not principal.has_role(minimum):
            raise ForbiddenError("当前账号没有执行该操作的权限")
        return principal

    return dependency


AdminPrincipalDep = Annotated[Principal, Depends(require_role(UserRole.ADMIN))]
OwnerPrincipalDep = Annotated[Principal, Depends(require_role(UserRole.OWNER))]


def require_csrf(request: Request, principal: PrincipalDep, context: ContextDep) -> None:
    """写操作的 CSRF 双提交校验（非 admin 前缀的接口显式依赖它）。"""
    supplied = request.headers.get(context.settings.auth.csrf_header, "")
    if not supplied or not hmac.compare_digest(supplied, principal.csrf_token):
        raise CsrfInvalidError("CSRF 校验失败")


CsrfDep = Annotated[None, Depends(require_csrf)]


# ---------------------------------------------------------------------------
# A 端（平台控制台）
# ---------------------------------------------------------------------------


def get_platform_service(context: ContextDep) -> Any:
    """取平台服务；business 构建未装配时明确返回「功能未启用」。"""
    if context.platform is None:
        raise FeatureDisabledError("当前构建不包含平台控制台")
    return context.platform


PlatformServiceDep = Annotated[Any, Depends(get_platform_service)]


def get_platform_principal(request: Request, context: ContextDep) -> Principal:
    """解析 A 端会话：独立 Cookie + 必须是平台租户成员。"""
    cached = getattr(request.state, "platform_principal", None)
    if isinstance(cached, Principal):
        return cached
    token = request.cookies.get(context.settings.platform.cookie_name, "")
    principal = context.accounts.resolve_session(token)
    if principal is None:
        raise AuthenticationError("请先登录平台控制台。")
    if principal.tenant_slug != context.settings.platform.tenant_slug:
        raise ForbiddenError("没有访问平台接口的权限")
    return principal


PlatformPrincipalDep = Annotated[Principal, Depends(get_platform_principal)]


def require_platform_owner(principal: PlatformPrincipalDep) -> Principal:
    if not principal.has_role(UserRole.OWNER):
        raise ForbiddenError("平台写操作需要所有者权限")
    return principal


PlatformOwnerDep = Annotated[Principal, Depends(require_platform_owner)]


def require_platform_csrf(
    request: Request, principal: PlatformPrincipalDep, context: ContextDep
) -> None:
    """A 端写操作的 CSRF 校验（``/auth`` 前缀由中间件跳过，需显式依赖）。"""
    supplied = request.headers.get(context.settings.auth.csrf_header, "")
    if not supplied or not hmac.compare_digest(supplied, principal.csrf_token):
        raise CsrfInvalidError("CSRF 校验失败")


PlatformCsrfDep = Annotated[None, Depends(require_platform_csrf)]


def _raw_api_key(request: Request) -> str:
    """兼容 ``X-API-Key`` 与 ``Authorization: Bearer`` 两种传法。"""
    header = (request.headers.get("x-api-key") or "").strip()
    if header:
        return header
    authorization = (request.headers.get("authorization") or "").strip()
    if authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return ""


def require_intel_scope(scope: str) -> Any:
    """生成一个按作用域鉴权的依赖（每个 feed 一个 scope）。"""

    def dependency(context: ContextDep, request: Request) -> IntelPrincipal:
        return context.intel.authenticate(_raw_api_key(request), scope)

    return dependency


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
