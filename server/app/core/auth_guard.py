"""管理接口的登录守卫（纯 ASGI 中间件）。

为什么放在中间件而不是给每个路由加依赖
--------------------------------------
管理后台有 9 个路由模块、几十个端点。逐个加依赖不仅容易漏，而且新增端点时
「忘了加」不会报错、只会静默裸奔。中间件按路径前缀统一裁决，新增端点自动
受保护，这是「默认安全」而不是「记得安全」。

保护范围
--------
* 仅 ``/api/v1/admin`` 前缀（公网接口与开放情报有各自的鉴权方式）；
* 仅在 ``auth.enabled`` 且 ``auth.require_login`` 同时为真时生效 ——
  单机部署默认不强制，托管部署（``business`` 构建）默认强制；
* 放行 ``OPTIONS``（CORS 预检不携带凭据），其余方法都要求有效会话。

CSRF
----
写操作（POST/PUT/PATCH/DELETE）必须带 ``X-CSRF-Token``，且与会话绑定的令牌
常量时间相等。跨站表单无法读取该请求头，因此即使 Cookie 被浏览器自动带上，
攻击者也构造不出可成功的写请求。
"""

from __future__ import annotations

import hmac
import json

from starlette.datastructures import Headers
from starlette.types import ASGIApp, Receive, Scope, Send

from app.core.config import Settings
from app.core.errors import TenantSuspendedError
from app.core.logging import get_logger, log_event
from app.services.accounts import AccountService

logger = get_logger(__name__)

#: 受保护的路径前缀。
PROTECTED_PREFIX = "/api/v1/admin"

#: A 端受保护的路径前缀（仅 internal 构建存在）。
PLATFORM_PREFIX = "/root/api/v1/platform"

#: A 端登录相关路径：本身必须匿名可达，由路由自行判断会话。
PLATFORM_AUTH_PREFIX = "/root/api/v1/platform/auth"

#: 不需要 CSRF 的写方法（安全方法本就不改变状态）。
UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

#: 会话 Cookie 的默认名（与配置保持一致即可，仅作为缺省值）。
DEFAULT_COOKIE_NAME = "ts_session"

#: 默认 CSRF 请求头。
DEFAULT_CSRF_HEADER = "X-CSRF-Token"


class AdminAuthMiddleware:
    """按路径前缀强制登录 + CSRF 校验。"""

    def __init__(
        self,
        app: ASGIApp,
        *,
        settings: Settings,
        accounts: AccountService,
    ) -> None:
        self.app = app
        self._settings = settings
        self._accounts = accounts

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not self._enabled():
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path", ""))
        if not path.startswith(PROTECTED_PREFIX):
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method", "GET")).upper()
        if method == "OPTIONS":
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        token = headers.get("cookie", "")
        session_token = _cookie_value(token, self._settings.auth.cookie_name)
        try:
            principal = self._accounts.resolve_session(session_token)
        except TenantSuspendedError as exc:
            await _send_error(send, 403, exc.code.value, exc.public_message)
            return

        if principal is None:
            await _send_error(send, 401, "auth_failed", "请先登录后再访问管理接口。")
            return

        if method in UNSAFE_METHODS:
            supplied = headers.get(self._settings.auth.csrf_header) or ""
            if not _same(supplied, principal.csrf_token):
                log_event(
                    logger,
                    30,
                    "管理接口写操作缺少或携带了错误的 CSRF 令牌",
                    path=path,
                    username=principal.username,
                    tenant_id=principal.tenant_id,
                )
                await _send_error(send, 403, "csrf_invalid", "请求校验失败，请刷新页面后重试。")
                return

        state = scope.setdefault("state", {})
        state["principal"] = principal
        await self.app(scope, receive, send)

    def _enabled(self) -> bool:
        # 企业构建强制登录（见 ``Settings.auth_enforced``），避免交付包里
        # 因为一个配置项被改回 false 而让管理接口裸奔。
        return self._settings.auth_enforced


def _cookie_value(header: str, name: str) -> str:
    """从 Cookie 头中取指定名字的值（不依赖框架的解析对象）。"""
    if not header:
        return ""
    for chunk in header.split(";"):
        key, _, value = chunk.strip().partition("=")
        if key == name:
            return value
    return ""


def _same(left: str, right: str) -> bool:
    return bool(left) and bool(right) and hmac.compare_digest(left, right)


class PlatformAuthMiddleware:
    """A 端（``/root``）平台管理接口的登录守卫。

    与 B 端守卫的三点差异
    --------------------
    1. **只在 internal 构建装配**：business 产物里没有这些路由；
    2. 使用独立 Cookie（``platform.cookie_name``），企业会话永远换不到
       平台权限；
    3. 除了有效会话，还要求主体属于平台租户 —— 即使数据库里出现越权数据，
       非平台租户的账号也无法通过这里。
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        settings: Settings,
        accounts: AccountService,
    ) -> None:
        self.app = app
        self._settings = settings
        self._accounts = accounts

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not self._settings.is_internal:
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path", ""))
        if not path.startswith(PLATFORM_PREFIX) or path.startswith(PLATFORM_AUTH_PREFIX):
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method", "GET")).upper()
        if method == "OPTIONS":
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        token = _cookie_value(headers.get("cookie", ""), self._settings.platform.cookie_name)
        try:
            principal = self._accounts.resolve_session(token)
        except TenantSuspendedError:
            await _send_error(send, 403, "tenant_suspended", "平台租户不可用。")
            return

        if principal is None:
            await _send_error(send, 401, "auth_failed", "请先登录平台控制台。")
            return
        if principal.tenant_slug != self._settings.platform.tenant_slug:
            log_event(
                logger,
                40,
                "非平台租户账号尝试访问平台接口",
                username=principal.username,
                tenant_slug=principal.tenant_slug,
                path=path,
            )
            await _send_error(send, 403, "forbidden", "没有访问平台接口的权限。")
            return

        if method in UNSAFE_METHODS:
            supplied = headers.get(self._settings.auth.csrf_header) or ""
            if not _same(supplied, principal.csrf_token):
                await _send_error(send, 403, "csrf_invalid", "请求校验失败，请刷新页面后重试。")
                return

        state = scope.setdefault("state", {})
        state["platform_principal"] = principal
        await self.app(scope, receive, send)


async def _send_error(send: Send, status: int, code: str, message: str) -> None:
    body = json.dumps(
        {"error": {"code": code, "message": message}},
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json; charset=utf-8"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


__all__ = [
    "PLATFORM_PREFIX",
    "PROTECTED_PREFIX",
    "AdminAuthMiddleware",
    "PlatformAuthMiddleware",
]
