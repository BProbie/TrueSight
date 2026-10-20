"""``/api/v1/report`` 与 ``/api/v1/dashboard`` 的出入参模型。"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class ReportResponse(BaseModel):
    """举报受理结果。"""

    submission_id: int
    status: str
    target_domain: str
    reason: str
    description: str
    finding_id: int | None = None
    duplicate_of: int | None = None


class BucketResponse(BaseModel):
    """分组统计项。"""

    key: str
    label: str
    count: int


class TrendPointResponse(BaseModel):
    """时间序列点。"""

    date: str
    count: int
    average_score: float


class DashboardStatsResponse(BaseModel):
    """看板聚合数据（全字段均已脱敏）。"""

    window_days: int
    generated_at: str
    total: int
    average_score: float
    by_risk: list[BucketResponse] = Field(default_factory=list)
    by_intent: list[BucketResponse] = Field(default_factory=list)
    by_status: list[BucketResponse] = Field(default_factory=list)
    by_country: list[BucketResponse] = Field(default_factory=list)
    trend: list[TrendPointResponse] = Field(default_factory=list)
    meta: dict[str, Any] = Field(default_factory=dict)
