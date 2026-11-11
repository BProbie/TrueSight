"""FastAPI 应用装配。

职责
----
* 按 ``TRUESIGHT_MODE`` 装配路由（``local`` / ``public``）。
* 把业务异常统一转换为稳定的 JSON 错误结构。
* 在 lifespan 中初始化数据库表（仅开发场景）与释放连接池。

为什么用工厂函数而不是模块级 ``app = create_app()``
---------------------------------------------------
模块级创建会在 **导入时** 就建库、建日志目录、改写全局 logger 配置，
这对测试与多实例并行运行都是副作用。因此统一使用工厂 + uvicorn 的
``--factory`` 模式启动::

    uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app import __version__
from app.api.router import build_api_router
from app.context import AppContext, build_context
from app.core.auth_guard import AdminAuthMiddleware, PlatformAuthMiddleware
from app.core.config import Settings, get_settings
from app.core.errors import RateLimitedError, TrueSightError
from app.core.http_security import SecurityHeadersMiddleware
from app.core.logging import configure_logging, get_logger, log_event
from app.core.site_config import SiteConfig, load_site_config
from app.schemas.common import HealthResponse
from app.services.findings import backfill_dashboard_projection
from app.web import mount_frontends

logger = get_logger(__name__)

#: 参数校验错误里最常见的字段中文名；未覆盖的字段直接回显字段名。
_FIELD_LABELS = {
    "username": "用户名",
    "password": "密码",
    "new_password": "新密码",
    "email": "邮箱",
    "email_code": "邮箱验证码",
    "phone": "手机号",
    "phone_code": "手机验证码",
    "code": "验证码",
    "tenant": "组织标识",
    "slug": "组织标识",
    "name": "组织名称",
    "target": "邮箱或手机号",
    "channel": "验证方式",
    "invite_code": "邀请码",
    "token": "注册令牌",
}


def _validation_message(exc: RequestValidationError) -> str:
    """把 Pydantic 校验错误转成一句用户能看懂的中文。

    为什么不直接返回 ``请求参数不合法。``：前端需要告诉用户具体是哪个字段
    出了问题（例如密码太短、手机号格式不对），否则用户只能反复试错。
    """
    errors = exc.errors()
    if not errors:
        return "请求参数不合法。"
    first = errors[0]
    location = [part for part in first.get("loc", ()) if isinstance(part, str) and part != "body"]
    field = location[-1] if location else ""
    label = _FIELD_LABELS.get(field, field or "请求参数")
    error_type = str(first.get("type", ""))
    if error_type == "missing":
        return f"请填写{label}"
    if error_type in {"string_too_short", "too_short"}:
        return f"{label}长度不足"
    if error_type in {"string_too_long", "too_long"}:
        return f"{label}过长"
    if error_type in {"string_type", "int_type", "int_parsing", "float_type", "bool_type"}:
        return f"{label}格式不正确"
    if error_type == "literal_error":
        return f"{label}取值不合法"
    return f"{label}不合法。"


def _error_response(exc: TrueSightError, *, expose_internal: bool) -> JSONResponse:
    headers: dict[str, str] = {}
    if isinstance(exc, RateLimitedError):
        retry_after = exc.detail.get("retry_after_seconds")
        if isinstance(retry_after, int | float):
            headers["Retry-After"] = str(max(1, int(retry_after)))
    return JSONResponse(
        status_code=exc.http_status,
        content={"error": exc.to_dict(expose_internal=expose_internal)},
        headers=headers or None,
    )


def _bootstrap_platform(context: AppContext, settings: Settings) -> None:
    """确保 A 端平台租户存在，并按部署配置幂等创建首个管理员。

    不在接口里提供「平台初始化」：那等于把最高权限交给第一个访问者。
    未配置凭据时只创建租户并留下明确告警 —— 宁可不开放 A 端，也不留后门。
    """
    config = settings.platform
    context.accounts.ensure_tenant(
        config.tenant_slug,
        config.tenant_name,
        plan_code="internal",
        allow_reserved=True,
    )
    # 内部运营控制台不区分只读分析员：历史 ANALYST 账号也提升为最高权限。
    context.accounts.ensure_platform_full_access(config.tenant_slug)
    password = config.bootstrap_password.get_secret_value() if config.bootstrap_password else ""
    if not config.bootstrap_username.strip() or not password:
        log_event(
            logger,
            30,
            "未配置平台初始管理员，A 端暂不可登录",
            hint="设置 TRUESIGHT_PLATFORM__BOOTSTRAP_USERNAME / __BOOTSTRAP_PASSWORD",
        )
        return
    created = context.accounts.ensure_platform_admin(
        config.bootstrap_username,
        password,
        tenant_slug=config.tenant_slug,
        tenant_name=config.tenant_name,
    )
    if created is not None:
        log_event(logger, 20, "平台初始管理员已创建", username=created["username"])


def create_app(
    settings: Settings | None = None,
    *,
    context: AppContext | None = None,
    site_config: SiteConfig | None = None,
) -> FastAPI:
    """创建应用实例。

    :param settings: 全局设置；缺省从环境读取。
    :param context: 预置上下文（测试注入脚本化评估器时使用）。
    :param site_config: 预置根配置（测试用）；缺省读取根目录配置文件。
    """
    effective_settings = settings or get_settings()
    effective_site = site_config or load_site_config()
    # 根配置里的公网地址只在 .env 仍使用内置默认值时生效：
    # 显式配置过 .env 的部署保持原值，避免「改根配置把生产域名覆盖成 localhost」。
    if (
        effective_site.public_base_url
        and effective_settings.public_base_url == "http://127.0.0.1:8000"
    ):
        effective_settings = effective_settings.model_copy(
            update={"public_base_url": effective_site.public_base_url}
        )
    effective_context = context or build_context(effective_settings)

    configure_logging(effective_settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        logger.info(
            "TrueSight 服务启动",
            extra={
                "mode": effective_settings.mode.value,
                "protection_level": effective_settings.protection_level,
            },
        )
        if effective_settings.is_local:
            # 单机部署场景下自动建表；生产环境应改用 `alembic upgrade head`。
            effective_context.database.create_all()
            # 服务形态（测试/正式）影响验证码与自助开通，建表后立即恢复，
            # 避免重启后又回到默认值、悄悄把正式服务变回测试服务。
            mode_state = effective_context.test_mode.load()
            if not mode_state.enabled and effective_settings.auth.verification_mode == "stub":
                # 正式服务 + stub 且无发送渠道时，注册与找回会全部失败；
                # 启动日志必须明确说出来，不能等用户试了才发现。
                log_event(
                    logger,
                    30,
                    "正式服务仍使用 stub 验证码，注册与找回将无法完成",
                    hint="配置 TRUESIGHT_AUTH__VERIFICATION_MODE=strict 并接入邮件/短信发送渠道",
                )
            # 账号体系依赖默认租户：建表后立即确保存在，后续所有登录/会话
            # 都能拿到稳定的租户边界（单机部署即「默认租户」）。
            effective_context.accounts.ensure_default_tenant()
            # 套餐是权益解析的前提：没有版本记录就无法判定配额，启动时幂等补齐。
            effective_context.entitlements.ensure_default_plans()
            if effective_settings.is_internal:
                _bootstrap_platform(effective_context, effective_settings)
            if effective_settings.auth.enabled and effective_context.accounts.setup_required():
                log_event(
                    logger,
                    30,
                    "系统尚未初始化管理员账号，请访问管理后台完成初始化",
                    endpoint="/api/v1/auth/setup",
                )
            # 升级前已有的命中没有公网看板投影；启动时幂等补齐，避免看板长期为 0。
            backfilled = backfill_dashboard_projection(effective_context.database)
            if backfilled:
                logger.info("已补齐公网看板投影", extra={"rows": backfilled})
            # 数据目录（证据 / 日志 / 运行时）由启动流程确保存在，避免各模块各自兜底。
            effective_settings.ensure_data_dirs()
            # 建表之后才能读到库里的覆盖设置与模型供应商，因此这两步必须放在这里：
            # 1) 应用库内保存的设置覆盖（界面改过的参数重启后依然生效）；
            # 2) 用数据库里的供应商记录替换环境变量引导的注册表；
            # 3) 按开关决定是否启动周期任务调度器。
            applied = effective_context.settings_store.load()
            if applied:
                logger.info("已应用库内设置覆盖", extra={"keys": applied})
            await effective_context.reload_models()
            if effective_settings.schedule.enabled:
                effective_context.scheduler.start()
        try:
            yield
        finally:
            await effective_context.aclose()
            logger.info("TrueSight 服务已停止")

    app = FastAPI(
        title="TrueSight / 明鉴",
        description="金融品牌仿冒防护系统 —— 发现、判定、取证处置与脱敏态势服务",
        version=__version__,
        lifespan=lifespan,
        # 文档页面仅在调试模式下开放，公网模式不暴露内部结构。
        docs_url="/docs" if effective_settings.debug else None,
        redoc_url=None,
        openapi_url="/openapi.json" if effective_settings.debug else None,
    )
    app.state.context = effective_context
    app.state.site_config = effective_site

    # 登录守卫：仅当 ``auth.require_login`` 开启时生效，按路径前缀统一保护
    # 管理接口。放在 TrustedHost / 安全头之前添加，保证那两个中间件仍处于外层
    # （401/403 响应也要带安全头，且 Host 校验先于会话解析）。
    if effective_settings.is_internal:
        app.add_middleware(
            PlatformAuthMiddleware,
            settings=effective_settings,
            accounts=effective_context.accounts,
        )
    app.add_middleware(
        AdminAuthMiddleware,
        settings=effective_settings,
        accounts=effective_context.accounts,
    )

    # 允许的 Host 为空表示不启用限制（单机/局域网默认）；配置后由 Starlette
    # 直接拒绝伪造 Host 的请求，避免票据与跳转链接被 Host 头污染。
    if effective_site.allowed_hosts:
        app.add_middleware(
            TrustedHostMiddleware,
            allowed_hosts=list(effective_site.allowed_hosts),
        )

    # 安全头最后添加 → 位于最外层：连 TrustedHost 的 400 响应也会带上。
    app.add_middleware(
        SecurityHeadersMiddleware,
        debug=effective_settings.debug,
        https=effective_settings.public_base_url.lower().startswith("https://"),
    )

    @app.exception_handler(TrueSightError)
    async def _handle_domain_error(_: Request, exc: TrueSightError) -> JSONResponse:
        return _error_response(exc, expose_internal=effective_settings.debug)

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "invalid_input",
                    "message": _validation_message(exc),
                    "detail": {"errors": exc.errors()} if effective_settings.debug else {},
                }
            },
        )

    @app.exception_handler(Exception)
    async def _handle_unexpected(_: Request, exc: Exception) -> JSONResponse:  # pragma: no cover
        logger.exception("未捕获异常", extra={"error_type": type(exc).__name__})
        return _error_response(
            TrueSightError("服务内部错误"), expose_internal=effective_settings.debug
        )

    @app.get("/healthz", response_model=HealthResponse, tags=["ops"], summary="健康检查")
    async def healthz() -> HealthResponse:
        return HealthResponse(
            status="ok",
            mode=effective_settings.mode.value,
            protection_level=effective_settings.protection_level,
            version=__version__,
        )

    app.include_router(build_api_router(effective_settings))
    # 前端静态产物最后挂载：公网侧挂在根路径上，先注册的 API 路由优先匹配。
    mount_frontends(app, effective_settings)

    return app


__all__ = ["create_app"]
