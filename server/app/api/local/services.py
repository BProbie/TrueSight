"""管理后台「服务」页：功能开关、能力健康与任务执行。"""

from __future__ import annotations

from fastapi import APIRouter

from app.api.deps import AdminServiceDep, ClientKeyDep
from app.core.errors import InputError
from app.db.enums import TaskKind
from app.schemas.admin import ServiceToggleRequest, TaskRunRequest

router = APIRouter(tags=["admin"])


@router.get("/api/v1/admin/services", summary="服务页状态（开关 / 能力 / 外部依赖）")
async def services(admin: AdminServiceDep) -> dict[str, object]:
    """返回功能开关、每个检测能力的当前状态与调度器状态。"""
    return admin.service_state()


@router.post("/api/v1/admin/services/toggle", summary="启用 / 停用一个服务开关")
async def toggle_service(
    payload: ServiceToggleRequest, admin: AdminServiceDep, client_key: ClientKeyDep
) -> dict[str, object]:
    """切换开关；周期任务开关会联动启停调度器。"""
    return admin.set_feature(payload.key, payload.enabled, client_key=client_key)


@router.post("/api/v1/admin/tasks/run", summary="立即执行一次后台任务")
async def run_task(
    payload: TaskRunRequest, admin: AdminServiceDep, client_key: ClientKeyDep
) -> dict[str, object]:
    """同步执行一次任务并返回其执行结果。

    任务内部自带超时与降级，因此这里不会因为「某个站点打不开」而失败。
    """
    try:
        kind = TaskKind(payload.kind)
    except ValueError as exc:
        raise InputError("未知的任务类型", detail={"kind": payload.kind}, cause=exc) from exc
    return await admin.run_task(kind, payload=payload.payload, target_value=payload.target_value)
