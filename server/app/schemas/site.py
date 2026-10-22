"""站点外观与公开参数的响应结构。"""

from __future__ import annotations

from pydantic import BaseModel


class SiteConfigResponse(BaseModel):
    """公网前端启动时读取的站点配置（不含任何敏感信息）。"""

    logo_url: str = ""
    logo_fallback_glyph: str = "👀"
    logo_fallback_letter: str = "T"
    dashboard_days: int = 30
    public_base_url: str = ""


__all__ = ["SiteConfigResponse"]
