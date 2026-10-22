"""``/api/v1/site-config`` 与 ``/api/v1/site-logo`` —— 站点外观参数。

这两个接口在 local 与 public 模式都可用：它们只返回公开展示信息
（Logo 地址、回退字形、默认统计窗口），不包含任何密钥、路径或主机细节。
"""

from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import FileResponse

from app.api.deps import SettingsDep, SiteConfigDep
from app.core.errors import NotFoundError
from app.schemas.site import SiteConfigResponse

router = APIRouter(tags=["site"])


@router.get(
    "/api/v1/site-config",
    response_model=SiteConfigResponse,
    summary="站点外观与公开参数",
)
async def site_config(config: SiteConfigDep, settings: SettingsDep) -> SiteConfigResponse:
    """返回前端启动时需要的展示配置。"""
    return SiteConfigResponse(
        logo_url=config.logo_url,
        logo_fallback_glyph=config.logo.fallback_glyph,
        logo_fallback_letter=config.logo.fallback_letter,
        dashboard_days=config.dashboard_days,
        public_base_url=settings.public_base_url,
    )


@router.get("/api/v1/site-logo", include_in_schema=False)
async def site_logo(config: SiteConfigDep) -> FileResponse:
    """返回根配置指定的本地 Logo；未配置时明确 404，由前端回退字形。"""
    if config.logo_path is None:
        raise NotFoundError("未配置本地 Logo")
    return FileResponse(
        config.logo_path,
        headers={"Cache-Control": "public, max-age=3600"},
    )
