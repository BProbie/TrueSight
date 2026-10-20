"""看板聚合服务。

数据来源是 :class:`~app.db.models.DashboardEvent` —— 由本地端「单向脱敏投影」
写入的只读表，不含原始证据、注册人与精确 IP。因此本服务产出的任何数据
都可以直接对公网暴露。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import func, select

from app.core.errors import InputError
from app.core.logging import get_logger
from app.db.base import utcnow
from app.db.enums import FindingStatus, Intent, RiskLevel
from app.db.models import DashboardEvent
from app.db.session import Database

logger = get_logger(__name__)

#: 默认统计窗口（天）。
DEFAULT_WINDOW_DAYS = 30

#: 同一风险等级在人眼看来对应的中文标签。
RISK_LABELS: dict[RiskLevel, str] = {
    RiskLevel.CRITICAL: "极高",
    RiskLevel.HIGH: "高",
    RiskLevel.MEDIUM: "中",
    RiskLevel.LOW: "低",
    RiskLevel.UNKNOWN: "未知",
}

INTENT_LABELS: dict[Intent, str] = {
    Intent.BRAND_INFRINGEMENT: "品牌侵权型",
    Intent.PHISHING: "钓鱼诈骗型",
    Intent.INVESTMENT_FRAUD: "投资诈骗型",
    Intent.UNKNOWN: "未分类",
}

STATUS_LABELS: dict[FindingStatus, str] = {
    FindingStatus.NEW: "新增",
    FindingStatus.PENDING_REVIEW: "待审核",
    FindingStatus.CONFIRMED: "已确认",
    FindingStatus.DISMISSED: "已排除",
    FindingStatus.REPORTED: "已上报",
    FindingStatus.RESOLVED: "已处置",
}


@dataclass(frozen=True, slots=True)
class Bucket:
    """一个分组统计项。"""

    key: str
    label: str
    count: int

    def as_dict(self) -> dict[str, object]:
        return {"key": self.key, "label": self.label, "count": self.count}


@dataclass(frozen=True, slots=True)
class TrendPoint:
    """按天的时间序列点。"""

    date: str
    count: int
    average_score: float

    def as_dict(self) -> dict[str, object]:
        return {"date": self.date, "count": self.count, "average_score": self.average_score}


@dataclass(frozen=True, slots=True)
class DashboardStats:
    """看板所需的全部聚合结果。"""

    window_days: int
    generated_at: datetime
    total: int = 0
    average_score: float = 0.0
    by_risk: tuple[Bucket, ...] = field(default_factory=tuple)
    by_intent: tuple[Bucket, ...] = field(default_factory=tuple)
    by_status: tuple[Bucket, ...] = field(default_factory=tuple)
    by_country: tuple[Bucket, ...] = field(default_factory=tuple)
    trend: tuple[TrendPoint, ...] = field(default_factory=tuple)

    def as_dict(self) -> dict[str, object]:
        return {
            "window_days": self.window_days,
            "generated_at": self.generated_at.isoformat() + "Z",
            "total": self.total,
            "average_score": round(self.average_score, 2),
            "by_risk": [item.as_dict() for item in self.by_risk],
            "by_intent": [item.as_dict() for item in self.by_intent],
            "by_status": [item.as_dict() for item in self.by_status],
            "by_country": [item.as_dict() for item in self.by_country],
            "trend": [item.as_dict() for item in self.trend],
        }


class DashboardService:
    """只读聚合查询。"""

    def __init__(self, database: Database) -> None:
        self._database = database

    def stats(self, *, window_days: int = DEFAULT_WINDOW_DAYS) -> DashboardStats:
        """统计最近 ``window_days`` 天的仿冒态势。

        :raises InputError: 窗口越界。
        """
        if not 1 <= window_days <= 365:
            raise InputError("统计窗口必须在 1-365 天之间", detail={"window_days": window_days})

        now = utcnow()
        since = now - timedelta(days=window_days)

        with self._database.session_scope() as session:
            base_filter = DashboardEvent.occurred_at >= since

            total = session.execute(
                select(func.count()).select_from(DashboardEvent).where(base_filter)
            ).scalar_one()
            average = session.execute(
                select(func.avg(DashboardEvent.score)).where(base_filter)
            ).scalar_one()

            by_risk = self._group(session, DashboardEvent.risk_level, base_filter)
            by_intent = self._group(session, DashboardEvent.intent, base_filter)
            by_status = self._group(session, DashboardEvent.status, base_filter)
            by_country = self._group(session, DashboardEvent.country_code, base_filter, limit=15)
            trend = self._trend(session, base_filter)

        return DashboardStats(
            window_days=window_days,
            generated_at=now,
            total=int(total or 0),
            average_score=float(average or 0.0),
            by_risk=tuple(
                Bucket(key=str(row[0] or ""), label=_risk_label(row[0]), count=int(row[1]))
                for row in by_risk
            ),
            by_intent=tuple(
                Bucket(key=str(row[0] or ""), label=_intent_label(row[0]), count=int(row[1]))
                for row in by_intent
            ),
            by_status=tuple(
                Bucket(key=str(row[0] or ""), label=_status_label(row[0]), count=int(row[1]))
                for row in by_status
            ),
            by_country=tuple(
                Bucket(key=str(row[0] or "未知"), label=str(row[0] or "未知"), count=int(row[1]))
                for row in by_country
            ),
            trend=tuple(trend),
        )

    # -- 内部 -------------------------------------------------------------

    @staticmethod
    def _group(session: object, column: object, condition: object, *, limit: int = 0) -> list:
        statement = (
            select(column, func.count())
            .where(condition)
            .group_by(column)
            .order_by(func.count().desc())
        )
        if limit:
            statement = statement.limit(limit)
        return list(session.execute(statement).all())  # type: ignore[attr-defined]

    @staticmethod
    def _trend(session: object, condition: object) -> list[TrendPoint]:
        day = func.date(DashboardEvent.occurred_at).label("day")
        rows = session.execute(  # type: ignore[attr-defined]
            select(day, func.count(), func.avg(DashboardEvent.score))
            .where(condition)
            .group_by(day)
            .order_by(day)
        ).all()
        return [
            TrendPoint(
                date=str(row[0]),
                count=int(row[1] or 0),
                average_score=round(float(row[2] or 0.0), 2),
            )
            for row in rows
        ]


# ---------------------------------------------------------------------------
# 标签映射
# ---------------------------------------------------------------------------


def _coerce_enum(value: object, enum_type: type) -> object | None:
    if value is None:
        return None
    if isinstance(value, enum_type):
        return value
    try:
        return enum_type(value)  # type: ignore[call-arg]
    except ValueError:
        try:
            return enum_type[str(value)]  # type: ignore[index]
        except (KeyError, TypeError):
            return None


def _risk_label(value: object) -> str:
    coerced = _coerce_enum(value, RiskLevel)
    return RISK_LABELS.get(coerced, "未知") if coerced else "未知"


def _intent_label(value: object) -> str:
    coerced = _coerce_enum(value, Intent)
    return INTENT_LABELS.get(coerced, "未分类") if coerced else "未分类"


def _status_label(value: object) -> str:
    coerced = _coerce_enum(value, FindingStatus)
    return STATUS_LABELS.get(coerced, "未知") if coerced else "未知"
