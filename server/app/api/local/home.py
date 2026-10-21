"""管理后台「首页」：态势总览。"""

from __future__ import annotations

from fastapi import APIRouter

from app.api.deps import AdminServiceDep, ContextDep

router = APIRouter(tags=["admin"])

#: 页面装配顺序（前端按它组织导航，避免各处硬编码）。
PAGE_SEQUENCE: tuple[str, ...] = (
    "home",
    "services",
    "models",
    "lists",
    "settings",
    "logs",
    "storage",
    "updates",
)


@router.get("/api/v1/admin/home", summary="首页总览（计数 / 风险分布 / 处置状态）")
async def home(admin: AdminServiceDep, context: ContextDep) -> dict[str, object]:
    """返回首页所需的聚合指标。"""
    payload = admin.overview()
    payload["sequence"] = list(PAGE_SEQUENCE)
    payload["mode"] = context.settings.mode.value
    return payload
