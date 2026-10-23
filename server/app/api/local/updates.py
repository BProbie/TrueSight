"""管理后台「检查」页：版本、数据占用与本地自检。

为什么没有「检查更新」按钮
--------------------------
向第三方服务询问「我这个部署是不是最新版」会把部署信息外发，与本方案的隐私
定位冲突；本组件又是单机旁路部署，升级由部署者自己拉代码完成。因此这里只提供
**本地自检**（版本、模式、数据占用、配置安全告警）与升级说明。
"""

from __future__ import annotations

from fastapi import APIRouter

from app.api.deps import AdminServiceDep

router = APIRouter(tags=["admin"])


@router.get("/api/v1/admin/updates", summary="检查与自检信息")
async def updates(admin: AdminServiceDep) -> dict[str, object]:
    """返回版本、数据库与证据存储占用、配置自检结论。"""
    return admin.updates()
