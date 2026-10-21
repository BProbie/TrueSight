"""管理后台「存储」页：数据占用统计、打开目录与清理。

安全边界
--------
* 只接受**目录键**（``data / db / evidence / logs / runtime``），服务端再转成
  数据目录下的绝对路径；任何用户输入的路径都不会进入文件系统调用。
* 只有 ``logs`` 与 ``runtime`` 允许清理。数据库与证据目录不提供一键清空：
  前者会让服务起不来，后者必须与数据库索引同步清理（见「日志 → 清空命中」）。
* 打开目录与清理都写审计（``storage.open`` / ``storage.clean``）。

这三个接口只在 ``local`` 模式挂载（见 :mod:`app.api.local`）。
"""

from __future__ import annotations

from fastapi import APIRouter

from app.api.deps import AdminServiceDep, ClientKeyDep
from app.schemas.admin import StorageTargetRequest

router = APIRouter(tags=["admin"])


@router.get("/api/v1/admin/storage", summary="数据目录占用与磁盘余量")
async def storage_stats(admin: AdminServiceDep) -> dict[str, object]:
    """返回各数据子目录的文件数 / 字节数、可清理范围与磁盘余量。"""
    return admin.storage_stats()


@router.post("/api/v1/admin/storage/open", summary="在文件管理器中打开目录")
async def open_storage(
    payload: StorageTargetRequest, admin: AdminServiceDep, client_key: ClientKeyDep
) -> dict[str, object]:
    """打开数据目录或其子目录；无图形界面时返回 ``opened=false`` 与中文说明。"""
    return admin.open_storage(payload.target, client_key=client_key)


@router.post("/api/v1/admin/storage/clean", summary="清理可回收目录")
async def clean_storage(
    payload: StorageTargetRequest, admin: AdminServiceDep, client_key: ClientKeyDep
) -> dict[str, object]:
    """清理运行日志或运行时临时文件（破坏性动作，前端需二次确认）。"""
    return admin.clean_storage(payload.target, client_key=client_key)
