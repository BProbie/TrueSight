"""``/api/v1/goto`` 与 ``/api/v1/goto/confirm`` 的出入参模型。"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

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
    #: 风险等级（unknown/low/medium/high/critical），供调用方直接判断。
    risk_level: str = "unknown"
    #: 确认页需要点击的次数；0 表示放行或直接拦截。
    confirmations_required: int = 0


class GotoConfirmRequest(BaseModel):
    """用户在风险中间页确认后继续。"""

    #: 公共接口同样拒绝未声明字段：避免客户端夹带 ``confirmations`` 之外的
    #: 控制字段，也让拼写错误在联调阶段立刻暴露。
    model_config = ConfigDict(extra="forbid")

    ticket: str = Field(min_length=1, description="由 /api/v1/goto 签发的票据")
    human_token: str | None = Field(default=None, description="人机验证挑战票据")
    confirmations: int = Field(
        default=1,
        ge=1,
        le=5,
        description="已完成的确认次数；3/4 级要求多次确认",
    )


class GotoInspectResponse(BaseModel):
    """风险票据的展示明细（确认页使用，不重新评估）。"""

    level: int
    action: GotoAction
    target_host: str
    verdict: str = ""
    risk_level: str = "unknown"
    score: int = 0
    reasons: list[str] = Field(default_factory=list)
    confirmations_required: int = 1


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
