"""统一安全响应头（纯 ASGI 中间件）。

为什么需要
----------
安全不能只靠「后端不返回坏内容」：浏览器侧的 MIME 嗅探、iframe 嵌套、
Referrer 泄露、过度权限与脚本注入都需要响应头兜底。这里集中设置，
避免每个路由各自记得加。

为什么用纯 ASGI 而不是 ``BaseHTTPMiddleware``
--------------------------------------------
后者会包一层新的响应对象，对静态文件与流式响应有已知的性能/兼容问题；
这里只改写 ``http.response.start`` 消息头，不改响应体。

CSP 与调试模式
--------------
* 生产页面只允许同源脚本；图片允许 ``data:``（内置 favicon）与
  ``https:``（根配置里的远程 Logo）；
* ``style-src`` 允许 ``'unsafe-inline'``：Vue 的主题切换依赖内联 CSS 变量，
  这是样式层面的必要妥协，不影响脚本执行；
* ``debug=true`` 时 FastAPI 的 ``/docs`` 会从 jsDelivr 加载 Swagger UI，
  因此额外放行该 CDN；生产模式不开放 ``/docs``，也就不需要这条放行。
"""

from __future__ import annotations

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

#: 生产环境脚本源：只允许同源。
_SCRIPT_SRC = "'self'"
_STYLE_SRC = "'self' 'unsafe-inline'"
_IMG_SRC = "'self' data: https:"

#: Swagger UI 的 CDN（仅 ``debug=true`` 时使用）。
_SWAGGER_CDN = "https://cdn.jsdelivr.net"
_SWAGGER_ICON = "https://fastapi.tiangolo.com"


def build_security_headers(*, debug: bool, https: bool) -> dict[str, str]:
    """构造安全响应头。

    :param debug: 是否开放 ``/docs``（决定是否放行 Swagger CDN）。
    :param https: 对外地址是否为 HTTPS（决定是否发送 HSTS）。
    """
    script_src = _SCRIPT_SRC
    style_src = _STYLE_SRC
    img_src = _IMG_SRC
    if debug:
        script_src = f"{script_src} {_SWAGGER_CDN}"
        style_src = f"{style_src} {_SWAGGER_CDN}"
        img_src = f"{img_src} {_SWAGGER_ICON}"

    csp = "; ".join(
        (
            "default-src 'self'",
            "base-uri 'self'",
            "object-src 'none'",
            "frame-ancestors 'none'",
            "form-action 'self'",
            f"script-src {script_src}",
            f"style-src {style_src}",
            f"img-src {img_src}",
            "font-src 'self' data:",
            "connect-src 'self'",
        )
    )
    headers = {
        "Content-Security-Policy": csp,
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
        "X-Permitted-Cross-Domain-Policies": "none",
    }
    if https:
        headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return headers


class SecurityHeadersMiddleware:
    """给所有 HTTP 响应补上安全头；已有同名头不覆盖（便于路由特殊处理）。"""

    def __init__(self, app: ASGIApp, *, debug: bool = False, https: bool = False) -> None:
        self.app = app
        self._headers = build_security_headers(debug=debug, https=https)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in self._headers.items():
                    headers.setdefault(name, value)
            await send(message)

        await self.app(scope, receive, send_with_headers)
