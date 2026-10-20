"""``/api/v1/dashboard`` —— 只读脱敏态势数据。

数据全部来自 ``dashboard_events`` 投影表（由本地端的单向脱敏同步写入），
因此本接口可以安全地对公网暴露。
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query

from app.api.deps import ContextDep, DashboardServiceDep
from app.schemas.report import DashboardStatsResponse

router = APIRouter(tags=["dashboard"])


@router.get(
    "/api/v1/dashboard",
    response_model=DashboardStatsResponse,
    summary="仿冒态势看板数据",
)
async def dashboard(
    service: DashboardServiceDep,
    context: ContextDep,
    days: Annotated[int, Query(ge=1, le=365, description="统计窗口（天）")] = 30,
) -> DashboardStatsResponse:
    """返回最近窗口内的聚合态势数据。"""
    stats = service.stats(window_days=days)
    payload = stats.as_dict()
    payload["meta"] = {
        "mode": context.settings.mode.value,
        # 明确告知前端：数据为脱敏投影，不含原始证据。
        "desensitized": True,
    }
    return DashboardStatsResponse.model_validate(payload)
