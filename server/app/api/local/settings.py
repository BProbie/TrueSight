"""管理后台「设置」页：白名单参数的读写与立即生效。

只有 :data:`~app.services.settings_store.MUTABLE_SETTINGS` 里列出的键可以修改；
数据库地址、主密钥、SSRF 策略等属部署期决策，界面上改不了 —— 这是刻意的：
把安全边界交给一次手滑点击是设计缺陷，不是灵活性。
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query

from app.api.deps import AdminServiceDep, ClientKeyDep
from app.core.errors import InputError
from app.schemas.admin import SettingsUpdateRequest

router = APIRouter(tags=["admin"])


@router.get("/api/v1/admin/settings", summary="可调设置项及其来源")
async def settings(admin: AdminServiceDep) -> dict[str, object]:
    """返回全部可调设置项（``source`` 标明取值来自默认值还是覆盖值）。"""
    items = admin.settings_view()
    return {"items": items, "total": len(items)}


@router.put("/api/v1/admin/settings", summary="批量更新设置")
async def update_settings(
    payload: SettingsUpdateRequest, admin: AdminServiceDep, client_key: ClientKeyDep
) -> dict[str, object]:
    """批量更新：先全量校验，再统一落库与生效（不会出现半改状态）。"""
    items = admin.update_settings(payload.values, client_key=client_key)
    return {"items": items, "total": len(items)}


@router.post("/api/v1/admin/settings/reset", summary="恢复全部可调设置")
async def reset_settings(
    admin: AdminServiceDep,
    client_key: ClientKeyDep,
    confirm: Annotated[bool, Query(description="必须显式传 true 才执行重置")] = False,
    scope: Annotated[str, Query(description="只重置某个分组（如 schedule）；留空重置全部")] = "",
) -> dict[str, object]:
    """把可调参数恢复为部署基线（可只重置一个分组）。

    破坏性动作必须二次确认；重置范围只限设置项，**不会删除**资产、名单、
    模型供应商与日志。重置动作写 ``settings.reset`` 审计，``target`` 为分组或 ``all``。
    """
    if not confirm:
        raise InputError("恢复默认设置必须显式确认（confirm=true）")
    return admin.reset_settings(scope=scope, client_key=client_key)
