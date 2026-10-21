"""管理后台「名单」页：受保护资产与黑白名单。

两条与业务语义强绑定的约束
--------------------------
* **资产删除必须显式确认**：资产同时是白名单成员与品牌基准，删掉后自家域名
  反而会被完整检测、很可能被判为可疑。因此删除接口要求 ``confirm=true``，
  并支持先停用（保留在册）——「默认安全，破坏性动作需要两次确认」。
* **任何改动立即生效**：写库后主动失效名单快照缓存，``goto`` 下一个请求
  就读到新名单，不需要重启。
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query

from app.api.deps import AdminServiceDep, ClientKeyDep
from app.core.errors import InputError
from app.db.enums import ListType
from app.schemas.admin import (
    AssetCreateRequest,
    AssetUpdateRequest,
    ListEntryCreateRequest,
    ListEntryUpdateRequest,
)

router = APIRouter(tags=["admin"])


# -- 受保护资产 -------------------------------------------------------------


@router.get("/api/v1/admin/assets", summary="受保护资产清单")
async def assets(admin: AdminServiceDep) -> dict[str, object]:
    """返回全部受保护资产（含已停用项，便于恢复）。"""
    items = admin.assets()
    return {"items": items, "total": len(items)}


@router.post("/api/v1/admin/assets", summary="新增受保护资产")
async def create_asset(
    payload: AssetCreateRequest, admin: AdminServiceDep, client_key: ClientKeyDep
) -> dict[str, object]:
    """新增资产；自动进入白名单。"""
    return admin.add_asset(
        value=payload.value,
        kind=payload.kind,
        label=payload.label,
        brand_keywords=payload.brand_keywords,
        notes=payload.notes,
        client_key=client_key,
    )


@router.put("/api/v1/admin/assets/{asset_id}", summary="更新受保护资产")
async def update_asset(
    asset_id: int,
    payload: AssetUpdateRequest,
    admin: AdminServiceDep,
    client_key: ClientKeyDep,
) -> dict[str, object]:
    """更新域名、品牌名、关键词、启停与备注。"""
    return admin.update_asset(
        asset_id,
        value=payload.value,
        label=payload.label,
        brand_keywords=payload.brand_keywords,
        enabled=payload.enabled,
        notes=payload.notes,
        client_key=client_key,
    )


@router.post("/api/v1/admin/assets/{asset_id}/disable", summary="停用受保护资产")
async def disable_asset(
    asset_id: int, admin: AdminServiceDep, client_key: ClientKeyDep
) -> dict[str, object]:
    """停用资产（保留在册，随时可恢复；删除需显式确认）。"""
    return admin.disable_asset(asset_id, client_key=client_key)


@router.delete("/api/v1/admin/assets/{asset_id}", summary="删除受保护资产")
async def delete_asset(
    asset_id: int,
    admin: AdminServiceDep,
    client_key: ClientKeyDep,
    confirm: Annotated[bool, Query(description="必须显式传 true 才执行删除")] = False,
) -> dict[str, object]:
    """删除资产（破坏性动作，必须 ``?confirm=true``）。

    删除会同时移除它的白名单身份，之后访问该域名会走完整检测。审计里保留
    删除前的完整快照，误删后可据此重建。
    """
    if not confirm:
        raise InputError(
            "删除受保护资产必须显式确认（confirm=true）", detail={"asset_id": asset_id}
        )
    return admin.delete_asset(asset_id, client_key=client_key)


# -- 黑白名单与词典集 -------------------------------------------------------


@router.get("/api/v1/admin/lists", summary="名单条目")
async def lists(
    admin: AdminServiceDep,
    list_type: Annotated[
        ListType | None, Query(description="按类别过滤：whitelist / blacklist / dictionary")
    ] = None,
) -> dict[str, object]:
    """返回名单条目，可按类别过滤。"""
    items = admin.list_entries(list_type=list_type)
    return {"items": items, "total": len(items)}


@router.post("/api/v1/admin/lists", summary="新增名单条目")
async def create_list_entry(
    payload: ListEntryCreateRequest, admin: AdminServiceDep, client_key: ClientKeyDep
) -> dict[str, object]:
    """新增黑白名单或词典条目。"""
    return admin.add_list_entry(
        list_type=payload.list_type,
        kind=payload.kind,
        value=payload.value,
        reason=payload.reason,
        expires_at=payload.expires_at,
        client_key=client_key,
    )


@router.put("/api/v1/admin/lists/{entry_id}", summary="更新名单条目")
async def update_list_entry(
    entry_id: int,
    payload: ListEntryUpdateRequest,
    admin: AdminServiceDep,
    client_key: ClientKeyDep,
) -> dict[str, object]:
    """更新启用状态、值、理由或过期时间。"""
    return admin.update_list_entry(
        entry_id,
        value=payload.value,
        enabled=payload.enabled,
        reason=payload.reason,
        expires_at=payload.expires_at,
        client_key=client_key,
    )


@router.delete("/api/v1/admin/lists/{entry_id}", summary="删除名单条目")
async def delete_list_entry(
    entry_id: int, admin: AdminServiceDep, client_key: ClientKeyDep
) -> dict[str, object]:
    """删除名单条目（资产删除需显式确认，名单条目可直接删）。"""
    return admin.delete_list_entry(entry_id, client_key=client_key)
