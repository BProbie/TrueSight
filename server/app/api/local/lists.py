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

from fastapi import APIRouter, File, Form, Query, UploadFile

from app.api.deps import AdminServiceDep, ClientKeyDep
from app.core.errors import InputError
from app.db.enums import ListEntryKind, ListType
from app.schemas.admin import (
    AssetCreateRequest,
    AssetUpdateRequest,
    ListBatchCreateRequest,
    ListBatchDeleteRequest,
    ListEntryCreateRequest,
    ListEntryUpdateRequest,
)
from app.services.list_import import MAX_FILE_BYTES

router = APIRouter(tags=["admin"])


def _default_kind(list_type: ListType) -> ListEntryKind:
    """字典集默认按关键词处理，黑白名单默认按域名处理。"""
    return ListEntryKind.KEYWORD if list_type is ListType.DICTIONARY else ListEntryKind.DOMAIN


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


@router.post("/api/v1/admin/lists/batch", summary="批量新增名单 / 字典条目")
async def create_list_entries_batch(
    payload: ListBatchCreateRequest, admin: AdminServiceDep, client_key: ClientKeyDep
) -> dict[str, object]:
    """一次事务写入多条；重复项跳过，非法项计数返回。"""
    return admin.add_list_entries_batch(
        list_type=payload.list_type,
        kind=payload.kind or _default_kind(payload.list_type),
        values=payload.values,
        reason=payload.reason,
        expires_at=payload.expires_at,
        client_key=client_key,
    )


@router.post("/api/v1/admin/lists/batch-delete", summary="批量删除名单 / 字典条目")
async def delete_list_entries_batch(
    payload: ListBatchDeleteRequest,
    admin: AdminServiceDep,
    client_key: ClientKeyDep,
    confirm: Annotated[bool, Query(description="必须显式传 true 才执行")] = False,
) -> dict[str, object]:
    """破坏性操作：只删除名单条目，不影响受保护资产。"""
    if not confirm:
        raise InputError("批量删除必须显式确认（confirm=true）")
    return admin.delete_list_entries_batch(ids=payload.ids, client_key=client_key)


@router.post("/api/v1/admin/lists/import", summary="上传字典 / 名单文件")
async def import_list_entries(
    admin: AdminServiceDep,
    client_key: ClientKeyDep,
    file: Annotated[UploadFile, File(description=".txt / .csv / .json，最大 1MB")],
    list_type: Annotated[ListType, Form()] = ListType.DICTIONARY,
    kind: Annotated[ListEntryKind | None, Form()] = None,
    reason: Annotated[str, Form(max_length=255)] = "",
    dry_run: Annotated[bool, Form()] = False,
) -> dict[str, object]:
    """上传并导入；``dry_run=true`` 只预览数量与样例，不落库。"""
    content = await file.read(MAX_FILE_BYTES + 1)
    if len(content) > MAX_FILE_BYTES:
        raise InputError("文件过大（上限 1MB）", detail={"bytes": len(content)})
    return admin.import_list_entries(
        filename=file.filename or "upload.txt",
        content=content,
        list_type=list_type,
        kind=kind or _default_kind(list_type),
        reason=reason,
        dry_run=dry_run,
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
