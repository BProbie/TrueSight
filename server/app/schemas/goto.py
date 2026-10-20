"""``/api/v1/goto`` 与 ``/api/v1/goto/confirm`` 的出入参模型。"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from app.services.goto import GotoAction


class AssessmentSummary(BaseModel):
    """评估摘要（脱敏）。"""

    domain: str
    verdict: str
    score: int
    risk_level: str
    intent: str
    reasons: list[str] = Field(default_factory=list)
    degraded: bool = False
    skipped_capabilities: list[str] = Field(default_factory=list)


class GotoDecisionResponse(BaseModel):
    """跳转判定结果。"""

    action: GotoAction
    level: int = Field(ge=0, le=5)
    target_host: str
    source_host: str = ""
    reason_code: str
    reason: str
    needs_gate: bool
    ticket: str | None = None
    assessment: AssessmentSummary | None = None


class GotoConfirmRequest(BaseModel):
    """用户在风险中间页确认后继续。"""

    ticket: str = Field(min_length=1, description="由 /api/v1/goto 签发的票据")
    human_token: str | None = Field(default=None, description="人机验证挑战票据")


class HumanChallengeResponse(BaseModel):
    """人机验证挑战。"""

    challenge: str
    ttl_seconds: int


class GotoFollowResponse(BaseModel):
    """确认后的最终结果。"""

    action: GotoAction
    allowed: bool
    target: str | None = None
    reason: str
    extra: dict[str, Any] = Field(default_factory=dict)
