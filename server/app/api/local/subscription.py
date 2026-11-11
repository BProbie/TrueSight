"""B 端订阅接口：套餐展示、当前权益、开通/取消。

支付边界
--------
本期只实现「权益开通」本身，**不接入支付**：真实收款、发票与退款属于外部
流程，若在这里假装扣费反而会制造对账黑洞。开通动作明确标注
``source=self_service``，A 端可据此区分人工/平台授予。

鉴权
----
* 单机部署（``auth.require_login=False``）沿用「本机即可管理」的既有语义；
* 托管部署必须登录，且只有 ``OWNER`` 能变更订阅；
* 写操作在已登录时必须带 CSRF 令牌（与中间件规则一致）。
"""

from __future__ import annotations

import hmac
from typing import Any

from fastapi import APIRouter, Request

from app.api.deps import ContextDep, OptionalPrincipalDep
from app.core.errors import (
    AuthenticationError,
    CsrfInvalidError,
    FeatureDisabledError,
    ForbiddenError,
)
from app.core.logging import get_logger, log_event
from app.db.enums import UserRole
from app.schemas.subscription import SubscribeRequest
from app.services.accounts import Principal
from app.services.settings_store import DEFAULT_TENANT_ID

logger = get_logger(__name__)

router = APIRouter(tags=["admin"])


def _activate(
    request: Request, context: ContextDep, principal: Principal | None, *, write: bool
) -> int:
    """校验操作资格并返回本次操作所属租户。"""
    if context.settings.auth.require_login and principal is None:
        raise AuthenticationError("请先登录后再查看或变更订阅。")
    if write and principal is not None:
        if not principal.has_role(UserRole.OWNER):
            raise ForbiddenError("只有组织所有者可以变更订阅")
        supplied = request.headers.get(context.settings.auth.csrf_header, "")
        if not supplied or not hmac.compare_digest(supplied, principal.csrf_token):
            raise CsrfInvalidError("CSRF 校验失败")
    return principal.tenant_id if principal is not None else DEFAULT_TENANT_ID


@router.get("/api/v1/admin/subscription", summary="当前权益、套餐与订阅历史")
async def subscription_overview(
    request: Request,
    context: ContextDep,
    principal: OptionalPrincipalDep,
) -> dict[str, Any]:
    """订阅页所需的全部数据（只展示当前已生效的权益版本）。"""
    tenant_id = _activate(request, context, principal, write=False)
    payload = context.entitlements.usage(tenant_id)
    payload["plans"] = context.entitlements.list_plans()
    payload["history"] = context.entitlements.subscription_history(tenant_id)
    payload["authenticated"] = principal is not None
    payload["can_manage"] = principal is None or principal.has_role(UserRole.OWNER)
    payload["test_mode"] = context.test_mode.state().as_dict()
    return payload


@router.get("/api/v1/admin/subscription/quote", summary="升级应付金额")
async def subscription_quote(
    plan_code: str,
    duration_hours: int,
    request: Request,
    context: ContextDep,
    principal: OptionalPrincipalDep,
) -> dict[str, Any]:
    """计算目标套餐的原价、旧套餐抵扣与应付金额（不执行开通）。"""
    tenant_id = _activate(request, context, principal, write=False)
    return context.entitlements.quote_upgrade(
        tenant_id,
        plan_code,
        duration_hours=duration_hours,
    )


@router.post("/api/v1/admin/subscription", summary="开通或续期套餐")
async def subscribe(
    payload: SubscribeRequest,
    request: Request,
    context: ContextDep,
    principal: OptionalPrincipalDep,
) -> dict[str, Any]:
    """开通/续期套餐；同名套餐续费从原到期时间顺延。

    正式服务（测试模式关闭）下不开放自助开通：本期没有支付与对账流程，
    允许调用即等于「免费获得 VIP」，因此明确拒绝并引导联系平台运营。
    """
    tenant_id = _activate(request, context, principal, write=True)
    if not context.test_mode.is_enabled():
        raise FeatureDisabledError("正式服务未接入在线支付，请联系平台运营开通或续期订阅")
    actor = principal.username if principal is not None else "local-admin"
    record = context.entitlements.subscribe(
        tenant_id,
        payload.plan_code,
        duration_hours=payload.duration_hours,
        actor=actor,
        source="self_service",
    )
    log_event(
        logger,
        20,
        "B 端套餐已开通",
        tenant_id=tenant_id,
        plan=payload.plan_code,
        duration_hours=payload.duration_hours,
        actor=actor,
    )
    return {"subscription": record, "entitlements": context.entitlements.usage(tenant_id)}


@router.post("/api/v1/admin/subscription/cancel", summary="取消当前订阅")
async def cancel_subscription(
    request: Request,
    context: ContextDep,
    principal: OptionalPrincipalDep,
) -> dict[str, Any]:
    """立即取消未到期订阅（回落到租户默认套餐/免费版）。

    正式服务下取消同样属于计费变更，需由平台运营按合同流程处理。
    """
    tenant_id = _activate(request, context, principal, write=True)
    if not context.test_mode.is_enabled():
        raise FeatureDisabledError("正式服务请联系平台运营取消订阅")
    actor = principal.username if principal is not None else "local-admin"
    cancelled = context.entitlements.cancel_subscription(tenant_id, actor=actor)
    log_event(
        logger,
        30,
        "B 端订阅已取消",
        tenant_id=tenant_id,
        cancelled=cancelled,
        actor=actor,
    )
    return {"cancelled": cancelled, "entitlements": context.entitlements.usage(tenant_id)}


__all__ = ["router"]
