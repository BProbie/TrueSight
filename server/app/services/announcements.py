"""公告读取（B 端共用）。

A 端发布/修改逻辑在 ``app.services.platform``（仅 internal 构建装配）；
本模块只负责「按生效时间筛选公告」，business 构建同样需要它，因此单独拆出，
避免 B 端为了读一条公告而依赖平台管理模块。
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import or_, select

from app.db.base import utcnow
from app.db.enums import AnnouncementAudience
from app.db.models import Announcement
from app.db.session import Database


def announcement_view(record: Announcement) -> dict[str, Any]:
    """统一公告的对外结构（A/B 端一致，前端可复用组件）。"""
    return {
        "id": record.id,
        "title": record.title,
        "body": record.body,
        "kind": record.kind.value,
        "audience": record.audience.value,
        "tenant_id": record.tenant_id,
        "effective_from": record.effective_from.isoformat() + "Z",
        "expires_at": record.expires_at.isoformat() + "Z" if record.expires_at else None,
        "published": record.published,
        "created_by": record.created_by,
        "created_at": record.created_at.isoformat() + "Z",
    }


def effective_announcements(
    database: Database,
    tenant_id: int,
    *,
    at: datetime | None = None,
) -> list[dict[str, Any]]:
    """当前已发布且已生效的公告（全体 + 指定租户）。"""
    moment = at or utcnow()
    with database.session_scope() as session:
        rows = list(
            session.scalars(
                select(Announcement)
                .where(
                    Announcement.published.is_(True),
                    Announcement.effective_from <= moment,
                    or_(
                        Announcement.expires_at.is_(None),
                        Announcement.expires_at > moment,
                    ),
                    or_(
                        Announcement.audience == AnnouncementAudience.ALL,
                        (Announcement.audience == AnnouncementAudience.TENANT)
                        & (Announcement.tenant_id == tenant_id),
                    ),
                )
                .order_by(Announcement.effective_from.desc(), Announcement.id.desc())
            )
        )
        return [announcement_view(row) for row in rows]


__all__ = ["announcement_view", "effective_announcements"]
