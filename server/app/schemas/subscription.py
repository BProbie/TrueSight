"""订阅接口的请求体模型。"""

from __future__ import annotations

from pydantic import BaseModel, Field


class SubscribeRequest(BaseModel):
    """开通/续期套餐。"""

    plan_code: str = Field(min_length=1, max_length=32, description="套餐代码：vip / svip 等")
    duration_hours: int = Field(description="订阅时长（小时），如 720 = 30 天")


__all__ = ["SubscribeRequest"]
