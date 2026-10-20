"""管理后台「设置」页：白名单参数的读写与立即生效。

只有 :data:`~app.services.settings_store.MUTABLE_SETTINGS` 里列出的键可以修改；
数据库地址、主密钥、SSRF 策略等属部署期决策，界面上改不了 —— 这是刻意的：
把安全边界交给一次手滑点击是设计缺陷，不是灵活性。
"""

from __future__ import annotations

from fastapi import APIRouter

from app.api.deps import AdminServiceDep, ClientKeyDep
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
