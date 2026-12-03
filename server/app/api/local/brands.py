"""管理后台「品牌基线」：为受保护资产采集官方身份特征。

为什么单独一组接口
------------------
基线不是“名单条目”：它保存的是官方页面的模板、资源与图标哈希，用于回答
“候选站点是否在复制品牌身份”。采集需要抓取官方页面，属于显式的管理动作，
因此不随资产创建自动触发（避免误抓、也避免把内网地址当官方页）。
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query

from app.api.deps import ClientKeyDep, ContextDep
from app.core.errors import InputError
from app.schemas.admin import BrandProfileCaptureRequest
from app.services.admin import ACTION_BRAND_PROFILE_CAPTURE, ACTION_BRAND_PROFILE_DELETE

router = APIRouter(tags=["admin"])


@router.get("/api/v1/admin/brand-profiles", summary="品牌身份基线列表")
async def brand_profiles(context: ContextDep) -> dict[str, object]:
    """返回全部已采集的品牌基线摘要。"""
    return context.brands.list()


@router.post("/api/v1/admin/brand-profiles", summary="采集品牌身份基线")
async def capture_brand_profile(
    payload: BrandProfileCaptureRequest,
    context: ContextDep,
    client_key: ClientKeyDep,
) -> dict[str, object]:
    """抓取官方页面并保存基线；失败原因会如实返回，不伪造采集成功。"""
    result = await context.brands.capture(
        domain=payload.domain,
        source_url=payload.source_url,
        aliases=tuple(payload.aliases),
    )
    context.admin.audit(
        ACTION_BRAND_PROFILE_CAPTURE,
        target=payload.domain,
        detail={
            "template_tokens": result.get("template_tokens", 0),
            "asset_tokens": result.get("asset_tokens", 0),
            "has_features": result.get("has_features", False),
        },
        client_key=client_key,
    )
    return result


@router.delete("/api/v1/admin/brand-profiles/{domain}", summary="删除品牌身份基线")
async def delete_brand_profile(
    domain: str,
    context: ContextDep,
    client_key: ClientKeyDep,
    confirm: Annotated[bool, Query(description="必须显式传 true 才执行删除")] = False,
) -> dict[str, object]:
    """删除基线（破坏性动作，必须显式确认）。"""
    if not confirm:
        raise InputError("删除品牌基线必须显式确认（confirm=true）", detail={"domain": domain})
    result = context.brands.delete(domain)
    context.admin.audit(ACTION_BRAND_PROFILE_DELETE, target=domain, client_key=client_key)
    return result
