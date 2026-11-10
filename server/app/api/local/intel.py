"""管理后台：对外开放情报客户端的创建、查看与停用。

安全约束
--------
* 明文 API Key 只在创建响应里出现一次，之后列表只返回前缀；
* 停用是软删除（``enabled=False``），保留审计与历史调用归属；
* 所有写操作写审计，审计里不出现明文 Key。
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query

from app.api.deps import AdminServiceDep, ClientKeyDep, IntelServiceDep
from app.core.errors import InputError
from app.schemas.admin import IntelClientCreateRequest
from app.services.admin import ACTION_INTEL_CLIENT_CREATE, ACTION_INTEL_CLIENT_DISABLE

router = APIRouter(tags=["admin"])


@router.get("/api/v1/admin/intel/clients", summary="对外开放 API 客户端列表")
async def list_intel_clients(intel: IntelServiceDep) -> dict[str, object]:
    """只返回前缀、作用域、限流与最近使用时间，不回显密钥。"""
    items = intel.list_clients()
    return {"items": items, "total": len(items)}


@router.post("/api/v1/admin/intel/clients", summary="创建对外开放 API 客户端")
async def create_intel_client(
    payload: IntelClientCreateRequest,
    intel: IntelServiceDep,
    admin: AdminServiceDep,
    client_key: ClientKeyDep,
) -> dict[str, object]:
    """创建客户端；响应中的 ``api_key`` 只出现这一次，请立即保存。"""
    created = intel.create_client(
        name=payload.name,
        scopes=payload.scopes,
        rate_limit_per_minute=payload.rate_limit_per_minute,
        notes=payload.notes,
    )
    admin.audit(
        ACTION_INTEL_CLIENT_CREATE,
        target=str(created["id"]),
        detail={
            "name": created["name"],
            "scopes": created["scopes"],
            "rate_limit_per_minute": created["rate_limit_per_minute"],
        },
        client_key=client_key,
    )
    return created


@router.delete("/api/v1/admin/intel/clients/{client_id}", summary="停用对外开放 API 客户端")
async def disable_intel_client(
    client_id: int,
    intel: IntelServiceDep,
    admin: AdminServiceDep,
    client_key: ClientKeyDep,
    confirm: Annotated[bool, Query(description="必须显式传 true 才执行")] = False,
) -> dict[str, object]:
    """停用后该 Key 立即失效；记录保留以便追溯。"""
    if not confirm:
        raise InputError("停用 API 客户端必须显式确认（confirm=true）")
    disabled = intel.disable_client(client_id)
    admin.audit(
        ACTION_INTEL_CLIENT_DISABLE,
        target=str(client_id),
        detail={"name": disabled["name"]},
        client_key=client_key,
    )
    return disabled


__all__ = ["router"]
