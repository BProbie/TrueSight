"""管理后台「模型」页：供应商配置与路由视图。

密钥约束
--------
请求可以携带明文密钥（HTTPS/本机场景），但**响应永远只回遮蔽值**；
明文与密文都不会出现在任何返回体里（见 ``AdminService._provider_view``）。
"""

from __future__ import annotations

from fastapi import APIRouter

from app.api.deps import AdminServiceDep, ClientKeyDep, ContextDep
from app.schemas.admin import ProviderCreateRequest, ProviderUpdateRequest

router = APIRouter(tags=["admin"])


@router.get("/api/v1/admin/models", summary="模型供应商清单与当前路由")
async def models(admin: AdminServiceDep) -> dict[str, object]:
    """返回供应商列表（密钥遮蔽）与当前装配/路由结果。"""
    return await admin.providers()


@router.post("/api/v1/admin/models", summary="新增模型供应商")
async def create_model(
    payload: ProviderCreateRequest, admin: AdminServiceDep, client_key: ClientKeyDep
) -> dict[str, object]:
    """写入供应商；密钥本地加密后入库。"""
    return admin.create_provider(
        name=payload.name,
        base_url=payload.base_url,
        api_key=payload.api_key,
        purpose_models=payload.purpose_models,
        enabled=payload.enabled,
        priority=payload.priority,
        notes=payload.notes,
        client_key=client_key,
    )


@router.put("/api/v1/admin/models/{name}", summary="更新模型供应商")
async def update_model(
    name: str,
    payload: ProviderUpdateRequest,
    admin: AdminServiceDep,
    client_key: ClientKeyDep,
) -> dict[str, object]:
    """更新供应商；``api_key`` 留空表示不轮换密钥。"""
    return admin.update_provider(
        name,
        base_url=payload.base_url,
        api_key=payload.api_key,
        purpose_models=payload.purpose_models,
        enabled=payload.enabled,
        priority=payload.priority,
        notes=payload.notes,
        client_key=client_key,
    )


@router.delete("/api/v1/admin/models/{name}", summary="删除模型供应商")
async def delete_model(
    name: str, admin: AdminServiceDep, client_key: ClientKeyDep
) -> dict[str, object]:
    """删除供应商配置。"""
    return admin.delete_provider(name, client_key=client_key)


@router.post("/api/v1/admin/models/reload", summary="重新装配大模型注册表")
async def reload_models(context: ContextDep) -> dict[str, object]:
    """按数据库记录重新装配注册表并热切换到报告生成链与检测内 AI 研判。

    没有任何可用供应商时保持现有注册表不变（宁可继续用环境变量引导的那个，
    也不让「一条配置写错」升级成「大模型整体不可用」）。
    """
    assembly = await context.reload_models()
    return assembly.as_dict()
