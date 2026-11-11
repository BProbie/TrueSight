"""A 端平台控制台 API（仅 ``internal`` 构建挂载）。

路径统一为 ``/root/api/v1/platform``：与 ``/root`` 前端同源同前缀，A 端
Cookie 的 ``Path=/root`` 只会在平台控制台内发送，不会混入企业侧请求。

权限
----
* 读操作：平台租户内任意有效会话；
* 写操作：平台租户 ``OWNER``，且中间件已校验 CSRF；
* 企业租户的会话（``ts_session``）在这里完全无效 —— Cookie 名称与票据
  都是分开的，避免「顺手复用」制造越权通道。
"""

from __future__ import annotations

import hmac
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Request, Response

from app.api.deps import (
    ContextDep,
    PlatformCsrfDep,
    PlatformOwnerDep,
    PlatformPrincipalDep,
    PlatformServiceDep,
    get_client_subject,
)
from app.core.errors import FeatureDisabledError, ForbiddenError, InputError
from app.core.logging import get_logger, log_event
from app.db.enums import UserRole
from app.schemas.auth import (
    AccountDeleteRequest,
    PasswordChangeRequest,
    ProfileUpdateRequest,
    RecoverRequest,
    VerificationCodeRequest,
)
from app.schemas.platform import (
    AnnouncementCreateRequest,
    AnnouncementUpdateRequest,
    PlanEntitlementRequest,
    PlatformLoginRequest,
    PlatformRegisterRequest,
    PlatformUserUpdateRequest,
    TenantCreateRequest,
    TenantOverrideRequest,
    TenantSubscriptionRequest,
    TenantUpdateRequest,
    TestModeUpdateRequest,
)
from app.services.accounts import LoginResult
from app.services.verification import normalize_target, parse_channel

logger = get_logger(__name__)

router = APIRouter(tags=["platform"])

BASE = "/root/api/v1/platform"


def _naive_utc(value: datetime | None) -> datetime | None:
    """把带时区的输入统一成 naive UTC（与库内存储语义一致）。"""
    if value is None:
        return None
    if value.tzinfo is not None:
        return value.astimezone(UTC).replace(tzinfo=None)
    return value


def _apply_cookie(response: Response, context: ContextDep, result: LoginResult) -> None:
    config = context.settings.platform
    response.set_cookie(
        key=config.cookie_name,
        value=result.session_token,
        max_age=context.settings.auth.session_ttl_seconds,
        httponly=True,
        samesite="lax",
        secure=context.settings.public_base_url.lower().startswith("https://"),
        # 关键：只在 /root 下发送，企业侧页面永远拿不到平台会话。
        path="/root",
    )
    response.headers["Cache-Control"] = "no-store"


def _clear_cookie(response: Response, context: ContextDep) -> None:
    response.delete_cookie(
        key=context.settings.platform.cookie_name,
        path="/root",
        httponly=True,
        samesite="lax",
    )


# ---------------------------------------------------------------------------
# 登录 / 状态
# ---------------------------------------------------------------------------


@router.get(f"{BASE}/auth/status", summary="平台登录状态")
async def platform_status(context: ContextDep, request: Request) -> dict[str, Any]:
    """返回 A 端是否可用与当前是否已登录（不泄露管理员是否存在）。"""
    if not context.settings.is_internal:
        return {"enabled": False, "authenticated": False, "user": None}
    token = request.cookies.get(context.settings.platform.cookie_name, "")
    principal = context.accounts.resolve_session(token)
    if principal is not None and principal.tenant_slug != context.settings.platform.tenant_slug:
        principal = None
    return {
        "enabled": True,
        "authenticated": principal is not None,
        "registration_enabled": context.settings.platform.allow_registration,
        "registration_requires_token": bool(
            context.settings.platform.registration_token
            and context.settings.platform.registration_token.get_secret_value()
        ),
        "verification_mode": context.accounts.verification.mode,
        "test_mode": context.test_mode.state().as_dict(),
        "user": principal.as_dict() if principal is not None else None,
    }


@router.post(f"{BASE}/auth/login", summary="平台登录")
async def platform_login(
    payload: PlatformLoginRequest,
    request: Request,
    response: Response,
    context: ContextDep,
) -> dict[str, Any]:
    """只接受平台租户成员的账号；企业账号在这里一律登录失败。"""
    result = context.accounts.authenticate(
        payload.username,
        payload.password,
        tenant_slug=context.settings.platform.tenant_slug,
        client_hash=get_client_subject(request, context),
    )
    if result.principal.tenant_slug != context.settings.platform.tenant_slug:
        context.accounts.revoke_session(result.session_token)
        raise ForbiddenError("没有访问平台控制台的权限")
    _apply_cookie(response, context, result)
    log_event(logger, 20, "平台管理员登录", username=result.principal.username)
    return {
        "authenticated": True,
        "user": result.principal.as_dict(),
        "expires_at": result.expires_at.isoformat() + "Z",
    }


@router.post(f"{BASE}/auth/register", summary="平台账号注册（默认开放，可选令牌加固）")
async def platform_register(
    payload: PlatformRegisterRequest,
    request: Request,
    context: ContextDep,
) -> dict[str, Any]:
    """A 端注册默认创建具有完整权限的所有者；配置了令牌时额外要求令牌匹配。"""
    config = context.settings.platform
    if not config.allow_registration:
        raise FeatureDisabledError("A 端未开放自助注册")
    expected = config.registration_token.get_secret_value() if config.registration_token else ""
    if expected and not hmac.compare_digest(payload.token.strip(), expected):
        raise ForbiddenError("注册令牌不正确")
    context.accounts.check_action_rate(get_client_subject(request, context), "platform-register")
    normalized_email = normalize_target(parse_channel("email"), payload.email)
    normalized_phone = normalize_target(parse_channel("phone"), payload.phone)
    if not (payload.email_code or "").strip() or not context.accounts.verification.verify_code(
        "email", normalized_email, payload.email_code
    ):
        raise InputError("邮箱验证码不正确或已过期")
    if not (payload.phone_code or "").strip() or not context.accounts.verification.verify_code(
        "phone", normalized_phone, payload.phone_code
    ):
        raise InputError("手机号验证码不正确或已过期")

    tenant = context.accounts.ensure_tenant(
        config.tenant_slug,
        config.tenant_name,
        plan_code="internal",
        allow_reserved=True,
    )
    user = context.accounts.create_user(
        tenant_id=int(tenant["id"]),
        username=payload.username,
        password=payload.password,
        role=UserRole.OWNER,
        display_name=payload.username,
        email=normalized_email,
        phone=normalized_phone,
    )
    log_event(logger, 20, "平台账号已注册", username=user["username"])
    return {"user": user}


@router.post(f"{BASE}/auth/verification", summary="发送平台账号找回验证码")
async def platform_verification(
    payload: VerificationCodeRequest,
    request: Request,
    context: ContextDep,
) -> dict[str, Any]:
    context.accounts.check_action_rate(
        get_client_subject(request, context), "platform-verification"
    )
    return context.accounts.verification.request_code(payload.channel, payload.target)


@router.post(f"{BASE}/auth/recover", summary="平台账号用验证码重置密码")
async def platform_recover(
    payload: RecoverRequest,
    request: Request,
    context: ContextDep,
) -> dict[str, Any]:
    user = context.accounts.recover_password(
        payload.username,
        payload.new_password,
        channel=payload.channel,
        target=payload.target,
        code=payload.code,
        tenant_slug=context.settings.platform.tenant_slug,
        client_hash=get_client_subject(request, context),
    )
    log_event(logger, 30, "平台账号已通过验证码重置密码", username=user["username"])
    return {"ok": True, "user": user}


@router.post(f"{BASE}/auth/logout", summary="平台登出")
async def platform_logout(
    request: Request,
    response: Response,
    context: ContextDep,
) -> dict[str, Any]:
    token = request.cookies.get(context.settings.platform.cookie_name, "")
    if token:
        context.accounts.revoke_session(token)
    _clear_cookie(response, context)
    return {"authenticated": False}


@router.get(f"{BASE}/auth/me", summary="当前平台管理员")
async def platform_me(principal: PlatformPrincipalDep) -> dict[str, Any]:
    return {"authenticated": True, "user": principal.as_dict()}


@router.patch(f"{BASE}/auth/profile", summary="修改平台个人资料")
async def platform_profile(
    payload: ProfileUpdateRequest,
    context: ContextDep,
    principal: PlatformPrincipalDep,
    _csrf: PlatformCsrfDep,
) -> dict[str, Any]:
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
    log_event(logger, 20, "平台账号已修改个人资料", username=principal.username)
    return {"user": user}


@router.post(f"{BASE}/auth/password", summary="修改平台账号密码")
async def platform_password(
    payload: PasswordChangeRequest,
    context: ContextDep,
    principal: PlatformPrincipalDep,
    _csrf: PlatformCsrfDep,
) -> dict[str, Any]:
    context.accounts.change_password(principal, payload.current_password, payload.new_password)
    log_event(logger, 20, "平台账号已修改密码", username=principal.username)
    return {"ok": True}


@router.post(f"{BASE}/auth/account/delete", summary="注销平台账号")
async def platform_delete_account(
    payload: AccountDeleteRequest,
    response: Response,
    context: ContextDep,
    principal: PlatformPrincipalDep,
    _csrf: PlatformCsrfDep,
) -> dict[str, Any]:
    result = context.accounts.delete_account(principal, payload.password)
    _clear_cookie(response, context)
    return result


# ---------------------------------------------------------------------------
# 总览与租户
# ---------------------------------------------------------------------------


@router.get(f"{BASE}/overview", summary="平台总览")
async def platform_overview(platform: PlatformServiceDep) -> dict[str, Any]:
    return platform.overview()


@router.get(f"{BASE}/tenants", summary="租户列表")
async def list_tenants(platform: PlatformServiceDep) -> dict[str, Any]:
    items = platform.list_tenants()
    return {"items": items, "total": len(items)}


@router.get(f"{BASE}/tenants/{{tenant_id}}", summary="租户详情")
async def tenant_detail(tenant_id: int, platform: PlatformServiceDep) -> dict[str, Any]:
    return platform.tenant_detail(tenant_id)


@router.post(f"{BASE}/tenants", summary="手工开通租户")
async def create_tenant(
    payload: TenantCreateRequest,
    platform: PlatformServiceDep,
    principal: PlatformOwnerDep,
) -> dict[str, Any]:
    return platform.create_tenant(
        slug=payload.slug,
        name=payload.name,
        owner_username=payload.owner_username,
        owner_password=payload.owner_password,
        actor=principal.username,
    )


@router.patch(f"{BASE}/tenants/{{tenant_id}}", summary="修改租户")
async def update_tenant(
    tenant_id: int,
    payload: TenantUpdateRequest,
    platform: PlatformServiceDep,
    principal: PlatformOwnerDep,
) -> dict[str, Any]:
    return platform.update_tenant(
        tenant_id,
        name=payload.name,
        status=payload.status,
        max_sessions=payload.max_sessions,
        plan_code=payload.plan_code,
        actor=principal.username,
    )


@router.post(f"{BASE}/tenants/{{tenant_id}}/subscription", summary="为租户开通/续期套餐")
async def tenant_subscription(
    tenant_id: int,
    payload: TenantSubscriptionRequest,
    platform: PlatformServiceDep,
    principal: PlatformOwnerDep,
) -> dict[str, Any]:
    record = platform.subscribe(
        tenant_id,
        payload.plan_code,
        duration_hours=payload.duration_hours,
        actor=principal.username,
    )
    return {
        "subscription": record,
        "entitlements": platform.entitlements(tenant_id),
    }


@router.post(f"{BASE}/tenants/{{tenant_id}}/subscription/cancel", summary="取消租户订阅")
async def cancel_tenant_subscription(
    tenant_id: int,
    platform: PlatformServiceDep,
    principal: PlatformOwnerDep,
) -> dict[str, Any]:
    cancelled = platform.cancel_subscription(tenant_id, actor=principal.username)
    return {
        "cancelled": cancelled,
        "entitlements": platform.entitlements(tenant_id),
    }


@router.post(f"{BASE}/tenants/{{tenant_id}}/overrides", summary="设置租户权益覆盖")
async def set_tenant_override(
    tenant_id: int,
    payload: TenantOverrideRequest,
    platform: PlatformServiceDep,
    principal: PlatformOwnerDep,
) -> dict[str, Any]:
    return platform.set_override(
        tenant_id,
        payload.key,
        payload.value,
        effective_from=_naive_utc(payload.effective_from),
        expires_at=_naive_utc(payload.expires_at),
        actor=principal.username,
        note=payload.note,
    )


@router.patch(
    f"{BASE}/tenants/{{tenant_id}}/users/{{user_id}}",
    summary="修改企业成员",
)
async def update_tenant_user(
    tenant_id: int,
    user_id: int,
    payload: PlatformUserUpdateRequest,
    platform: PlatformServiceDep,
    principal: PlatformOwnerDep,
) -> dict[str, Any]:
    return platform.update_user(
        tenant_id,
        user_id,
        role=payload.role,
        status=payload.status,
        display_name=payload.display_name,
        email=payload.email,
        new_password=payload.new_password,
        max_sessions=payload.max_sessions,
        actor=principal.username,
    )


# ---------------------------------------------------------------------------
# 服务形态（测试 / 正式）
# ---------------------------------------------------------------------------


@router.get(f"{BASE}/settings/test-mode", summary="测试模式设置")
async def get_test_mode(context: ContextDep, _principal: PlatformPrincipalDep) -> dict[str, Any]:
    """当前服务形态、默认值与实际生效的验证码模式。"""
    state = context.test_mode.state()
    return {
        **state.as_dict(),
        "verification_mode": context.accounts.verification.mode,
        "verification_configured": context.settings.auth.verification_mode,
    }


@router.patch(f"{BASE}/settings/test-mode", summary="切换测试模式")
async def update_test_mode(
    payload: TestModeUpdateRequest,
    context: ContextDep,
    principal: PlatformOwnerDep,
    _csrf: PlatformCsrfDep,
) -> dict[str, Any]:
    """切换「默认开启测试模式」或「开启测试模式」。

    两个字段都至少提供一个；只改默认值不会覆盖已经显式设置的当前模式。
    """
    state = context.test_mode.update(
        enabled=payload.enabled,
        default_enabled=payload.default_enabled,
        actor=principal.username,
    )
    return {
        **state.as_dict(),
        "verification_mode": context.accounts.verification.mode,
        "verification_configured": context.settings.auth.verification_mode,
    }


# ---------------------------------------------------------------------------
# 套餐与公告
# ---------------------------------------------------------------------------


@router.get(f"{BASE}/plans", summary="套餐与权益版本")
async def list_plans(platform: PlatformServiceDep) -> dict[str, Any]:
    return {"items": platform.list_plans()}


@router.patch(f"{BASE}/plans/{{plan_code}}", summary="调整套餐权益（可预约生效）")
async def update_plan(
    plan_code: str,
    payload: PlanEntitlementRequest,
    platform: PlatformServiceDep,
    principal: PlatformOwnerDep,
) -> dict[str, Any]:
    return platform.set_plan_entitlement(
        plan_code,
        quota_assets=payload.quota_assets,
        effective_from=_naive_utc(payload.effective_from),
        features=payload.features,
        actor=principal.username,
        note=payload.note,
    )


@router.get(f"{BASE}/announcements", summary="公告列表（含草稿）")
async def list_announcements(platform: PlatformServiceDep) -> dict[str, Any]:
    items = platform.list_announcements()
    return {"items": items, "total": len(items)}


@router.post(f"{BASE}/announcements", summary="发布公告")
async def create_announcement(
    payload: AnnouncementCreateRequest,
    platform: PlatformServiceDep,
    principal: PlatformPrincipalDep,
    _csrf: PlatformCsrfDep,
) -> dict[str, Any]:
    return platform.create_announcement(
        title=payload.title,
        body=payload.body,
        kind=payload.kind,
        audience=payload.audience,
        tenant_id=payload.tenant_id,
        effective_from=_naive_utc(payload.effective_from),
        expires_at=_naive_utc(payload.expires_at),
        published=payload.published,
        actor=principal.username,
    )


@router.patch(f"{BASE}/announcements/{{announcement_id}}", summary="修改公告")
async def update_announcement(
    announcement_id: int,
    payload: AnnouncementUpdateRequest,
    platform: PlatformServiceDep,
    principal: PlatformOwnerDep,
) -> dict[str, Any]:
    return platform.update_announcement(
        announcement_id,
        title=payload.title,
        body=payload.body,
        kind=payload.kind,
        published=payload.published,
        effective_from=_naive_utc(payload.effective_from),
        expires_at=_naive_utc(payload.expires_at),
        actor=principal.username,
    )


@router.delete(f"{BASE}/announcements/{{announcement_id}}", summary="删除公告")
async def delete_announcement(
    announcement_id: int,
    platform: PlatformServiceDep,
    principal: PlatformOwnerDep,
) -> dict[str, Any]:
    platform.delete_announcement(announcement_id, actor=principal.username)
    return {"deleted": True}


__all__ = ["router"]
