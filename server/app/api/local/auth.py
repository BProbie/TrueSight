"""B 端账号接口：初始化、注册、登录、登出、改密与成员管理。

为什么登录接口不放在 ``/api/v1/admin`` 下
-----------------------------------------
登录是「获得管理权限」的前置动作，本身必须匿名可达；如果挂在管理前缀下，
要么被登录守卫拦死，要么为它开一个例外路径 —— 后者更容易在后续维护中
被误删。这里统一放在 ``/api/v1/auth``，守卫只保护 ``/api/v1/admin``。

隐私
----
* 密码只接收不落库（落库的是 scrypt 派生值）；
* 审计与日志只记录用户名、租户 ID 与客户端指纹哈希，不记录明文 IP 与密码。
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request, Response

from app.api.deps import (
    AdminPrincipalDep,
    ContextDep,
    CsrfDep,
    OptionalPrincipalDep,
    PrincipalDep,
    get_client_subject,
)
from app.core.errors import FeatureDisabledError, ForbiddenError
from app.core.logging import get_logger, log_event
from app.db.enums import UserRole
from app.schemas.auth import (
    AccountDeleteRequest,
    LoginRequest,
    PasswordChangeRequest,
    ProfileUpdateRequest,
    RecoverRequest,
    RegisterRequest,
    SetupRequest,
    UserCreateRequest,
    UserUpdateRequest,
    VerificationCodeRequest,
)
from app.services.accounts import LoginResult, derive_tenant_slug

logger = get_logger(__name__)

router = APIRouter(tags=["auth"])


# ---------------------------------------------------------------------------
# 会话辅助
# ---------------------------------------------------------------------------


def _ensure_auth_enabled(context: ContextDep) -> None:
    if not context.settings.auth.enabled:
        raise FeatureDisabledError("账号体系未启用")


def _apply_session_cookie(response: Response, context: ContextDep, result: LoginResult) -> None:
    """写入会话 Cookie：HttpOnly + SameSite=Lax，HTTPS 部署再加 Secure。"""
    config = context.settings.auth
    response.set_cookie(
        key=config.cookie_name,
        value=result.session_token,
        max_age=config.session_ttl_seconds,
        httponly=True,
        samesite="lax",
        secure=context.settings.public_base_url.lower().startswith("https://"),
        path="/",
    )
    # 认证响应绝不进浏览器/代理缓存。
    response.headers["Cache-Control"] = "no-store"


def _clear_session_cookie(response: Response, context: ContextDep) -> None:
    response.delete_cookie(
        key=context.settings.auth.cookie_name,
        path="/",
        httponly=True,
        samesite="lax",
    )


def _session_payload(result: LoginResult) -> dict[str, Any]:
    return {
        "authenticated": True,
        "user": result.principal.as_dict(),
        "expires_at": result.expires_at.isoformat() + "Z",
    }


def _client_hash(request: Request, context: ContextDep) -> str:
    """客户端指纹（IP + UA）：登录限流与会话归属都用它，不落明文。"""
    return get_client_subject(request, context)


# ---------------------------------------------------------------------------
# 状态与初始化
# ---------------------------------------------------------------------------


@router.get("/api/v1/auth/status", summary="账号体系状态与当前登录信息")
async def auth_status(context: ContextDep, principal: OptionalPrincipalDep) -> dict[str, Any]:
    """前端启动时调用：是否需要初始化、是否已登录、当前主体是谁。"""
    config = context.settings.auth
    return {
        "auth_enabled": config.enabled,
        "require_login": context.settings.auth_enforced,
        "edition": context.settings.edition.value,
        "registration_enabled": config.allow_registration,
        "registration_requires_invite": bool(config.registration_invite_code.strip()),
        "verification_mode": context.accounts.verification.mode,
        "setup_allowed": context.settings.bootstrap_allowed,
        "setup_required": (
            context.accounts.setup_required() if context.settings.bootstrap_allowed else False
        ),
        "authenticated": principal is not None,
        "user": principal.as_dict() if principal is not None else None,
    }


@router.post("/api/v1/auth/setup", summary="首次初始化管理员账号")
async def setup(
    payload: SetupRequest,
    request: Request,
    response: Response,
    context: ContextDep,
) -> dict[str, Any]:
    """创建默认租户的 owner 并直接登录；只允许执行一次。"""
    _ensure_auth_enabled(context)
    if not context.settings.bootstrap_allowed:
        raise FeatureDisabledError("当前构建不允许通过网页完成首次初始化")
    context.accounts.bootstrap_owner(
        payload.username,
        payload.password,
        tenant_name=payload.tenant_name,
    )
    result = context.accounts.authenticate(
        payload.username,
        payload.password,
        client_hash=_client_hash(request, context),
    )
    _apply_session_cookie(response, context, result)
    log_event(logger, 20, "管理员已完成首次初始化", username=result.principal.username)
    return _session_payload(result)


@router.post("/api/v1/auth/register", summary="自助注册（部署开启时可用）")
async def register(
    payload: RegisterRequest,
    request: Request,
    response: Response,
    context: ContextDep,
) -> dict[str, Any]:
    """创建新租户与 owner，并直接登录。"""
    _ensure_auth_enabled(context)
    if not context.settings.auth.allow_registration:
        raise ForbiddenError("当前部署未开放自助注册")
    slug = payload.slug.strip().lower() or derive_tenant_slug(payload.username)
    name = payload.name.strip() or "无组织"
    account, _owner = context.accounts.register_tenant(
        slug=slug,
        name=name,
        username=payload.username,
        password=payload.password,
        email=payload.email,
        email_code=payload.email_code,
        phone=payload.phone,
        phone_code=payload.phone_code,
        invite_code=payload.invite_code,
        client_hash=_client_hash(request, context),
    )
    # 测试服务：新注册用户默认获得 365 天 SVIP 测试权益（A 端可调整）。
    # 正式服务不赠送付费套餐，新租户停在免费版，由运营按合同开通。
    if context.test_mode.is_enabled():
        context.entitlements.grant_trial(int(account["id"]))
    result = context.accounts.authenticate(
        payload.username,
        payload.password,
        tenant_slug=slug,
        client_hash=_client_hash(request, context),
    )
    _apply_session_cookie(response, context, result)
    return _session_payload(result)


@router.post("/api/v1/auth/verification", summary="发送找回密码验证码")
async def request_verification_code(
    payload: VerificationCodeRequest,
    request: Request,
    context: ContextDep,
) -> dict[str, Any]:
    """请求邮箱/手机验证码。

    响应刻意不包含「账号是否存在」的信息；即使目标未绑定任何账号，也返回同样的
    ``ok``。当前默认 ``stub`` 模式不会真正发送，任意验证码均可通过（见状态接口
    的 ``verification_mode``）。
    """
    _ensure_auth_enabled(context)
    context.accounts.check_action_rate(_client_hash(request, context), "verification")
    return context.accounts.verification.request_code(payload.channel, payload.target)


@router.post("/api/v1/auth/recover", summary="用邮箱/手机验证码重置密码")
async def recover_password(
    payload: RecoverRequest,
    request: Request,
    context: ContextDep,
) -> dict[str, Any]:
    """通过邮箱或手机验证码重置密码。"""
    _ensure_auth_enabled(context)
    user = context.accounts.recover_password(
        payload.username,
        payload.new_password,
        channel=payload.channel,
        target=payload.target,
        code=payload.code,
        tenant_slug=payload.tenant,
        client_hash=_client_hash(request, context),
    )
    log_event(
        logger,
        30,
        "账号已通过验证码重置密码",
        username=user["username"],
        channel=payload.channel,
    )
    return {"ok": True, "user": user}


@router.patch("/api/v1/auth/profile", summary="修改个人资料")
async def update_profile(
    payload: ProfileUpdateRequest,
    context: ContextDep,
    principal: PrincipalDep,
    _csrf: CsrfDep,
) -> dict[str, Any]:
    """修改昵称、头像、邮箱、手机；组织名称只有所有者可以修改。"""
    user = context.accounts.update_profile(
        principal,
        display_name=payload.display_name,
        avatar=payload.avatar,
        email=payload.email,
        email_code=payload.email_code,
        phone=payload.phone,
        phone_code=payload.phone_code,
        organization_name=payload.organization_name,
    )
    log_event(logger, 20, "账号已修改个人资料", username=principal.username)
    return {"user": user}


# ---------------------------------------------------------------------------
# 登录 / 登出 / 当前主体
# ---------------------------------------------------------------------------


@router.post("/api/v1/auth/login", summary="登录")
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    context: ContextDep,
) -> dict[str, Any]:
    """校验账号密码，成功后写入 HttpOnly 会话 Cookie。"""
    _ensure_auth_enabled(context)
    result = context.accounts.authenticate(
        payload.username,
        payload.password,
        tenant_slug=payload.tenant,
        client_hash=_client_hash(request, context),
    )
    _apply_session_cookie(response, context, result)
    log_event(
        logger,
        20,
        "账号登录成功",
        username=result.principal.username,
        tenant_id=result.principal.tenant_id,
    )
    return _session_payload(result)


@router.post("/api/v1/auth/logout", summary="登出")
async def logout(
    request: Request,
    response: Response,
    context: ContextDep,
    principal: OptionalPrincipalDep,
) -> dict[str, Any]:
    """撤销当前会话并清除 Cookie（未登录时也返回成功，保持幂等）。"""
    if principal is not None:
        raw = request.cookies.get(context.settings.auth.cookie_name, "")
        if raw:
            context.accounts.revoke_session(raw)
        log_event(logger, 20, "账号已登出", username=principal.username)
    _clear_session_cookie(response, context)
    return {"authenticated": False}


@router.get("/api/v1/auth/me", summary="当前登录主体")
async def me(principal: PrincipalDep) -> dict[str, Any]:
    """返回当前主体；未登录时由依赖统一返回 401。"""
    return {"authenticated": True, "user": principal.as_dict()}


@router.post("/api/v1/auth/password", summary="修改自己的密码")
async def change_password(
    payload: PasswordChangeRequest,
    context: ContextDep,
    principal: PrincipalDep,
    _csrf: CsrfDep,
) -> dict[str, Any]:
    """改密成功后，除当前会话外的其他设备立即下线。"""
    context.accounts.change_password(
        principal,
        payload.current_password,
        payload.new_password,
    )
    log_event(logger, 20, "账号已修改密码", username=principal.username)
    return {"ok": True}


@router.post("/api/v1/auth/account/delete", summary="注销当前账号")
async def delete_account(
    payload: AccountDeleteRequest,
    response: Response,
    context: ContextDep,
    principal: PrincipalDep,
    _csrf: CsrfDep,
) -> dict[str, Any]:
    """注销当前账号并清除会话；最后一个所有者需先转让所有权。"""
    result = context.accounts.delete_account(principal, payload.password)
    _clear_session_cookie(response, context)
    return result


# ---------------------------------------------------------------------------
# 成员管理（租户内）
# ---------------------------------------------------------------------------


@router.get("/api/v1/admin/users", summary="成员列表")
async def list_users(context: ContextDep, principal: AdminPrincipalDep) -> dict[str, Any]:
    """列出当前租户成员（不返回任何密码材料）。"""
    users = context.accounts.list_users(principal.tenant_id)
    return {"items": users, "total": len(users)}


@router.post("/api/v1/admin/users", summary="新增成员")
async def create_user(
    payload: UserCreateRequest,
    context: ContextDep,
    principal: AdminPrincipalDep,
) -> dict[str, Any]:
    """管理员在本租户内创建账号。

    只有所有者可以创建管理员/所有者；管理员只能创建分析员与只读账号，
    防止横向提权。
    """
    if payload.role in {UserRole.OWNER, UserRole.ADMIN} and not principal.has_role(UserRole.OWNER):
        raise ForbiddenError("只有所有者可以创建管理员或所有者账号")
    user = context.accounts.create_user(
        tenant_id=principal.tenant_id,
        username=payload.username,
        password=payload.password,
        role=payload.role,
        display_name=payload.display_name,
        email=payload.email,
        must_change_password=payload.must_change_password,
    )
    log_event(
        logger,
        20,
        "已创建成员账号",
        username=user["username"],
        tenant_id=principal.tenant_id,
        actor=principal.username,
    )
    return user


@router.patch("/api/v1/admin/users/{user_id}", summary="修改成员")
async def update_user(
    user_id: int,
    payload: UserUpdateRequest,
    context: ContextDep,
    principal: AdminPrincipalDep,
) -> dict[str, Any]:
    """修改角色/状态/资料，或重置成员密码。"""
    user = context.accounts.update_user(
        principal,
        user_id,
        role=payload.role,
        status=payload.status,
        display_name=payload.display_name,
        email=payload.email,
        new_password=payload.new_password,
    )
    log_event(
        logger,
        20,
        "已修改成员账号",
        username=user["username"],
        tenant_id=principal.tenant_id,
        actor=principal.username,
    )
    return user


__all__ = ["router"]
