"""B 端公告读取。

企业侧只看到「已发布且已生效」的公告；草稿与未来生效的公告不会提前出现。
``business`` 构建同样包含本模块（它不依赖平台管理代码）。
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter

from app.api.deps import ContextDep, OptionalPrincipalDep
from app.core.errors import AuthenticationError
from app.services.announcements import effective_announcements
from app.services.settings_store import DEFAULT_TENANT_ID

router = APIRouter(tags=["admin"])


@router.get("/api/v1/admin/announcements", summary="当前生效公告")
async def list_announcements(
    context: ContextDep, principal: OptionalPrincipalDep
) -> dict[str, Any]:
    """返回当前租户可见的公告（全体公告 + 本租户公告）。"""
    if context.settings.auth_enforced and principal is None:
        raise AuthenticationError("请先登录后再查看公告。")
    tenant_id = principal.tenant_id if principal is not None else DEFAULT_TENANT_ID
    items = effective_announcements(context.database, tenant_id)
    return {"items": items, "total": len(items)}


__all__ = ["router"]
