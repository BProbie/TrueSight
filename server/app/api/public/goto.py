"""``/api/v1/goto`` —— 出站跳转的安全中转接口。

接入方式（方案 §2⑤）
--------------------
在受保护站点的网关里，把 Response 中的出站跳转地址改写为::

    https://<中转站>/api/v1/goto?from=<来源地址>&to=<目的地址>

于是用户点击外链时会先经过这里做一次安全裁决。

返回形式
--------
* 默认：HTTP 302。放行 → 跳到目标；需要用户确认 → 跳到前端的「风险中间页」
  （带一次性票据）。
* ``?format=json``：返回判定 JSON，便于前端与自动化测试。

与方案的一处刻意差异
--------------------
方案原文写「不填参数 to 默认返回」。这里实现为返回 **400 + 机器可读错误码**，
而不是静默无操作 —— 静默返回会让网关侧的接入错误长期潜伏。
"""

from __future__ import annotations

from typing import Annotated
from urllib.parse import quote

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from app.api.deps import (
    ClientKeyDep,
    ClientSubjectDep,
    GotoServiceDep,
    SettingsDep,
    wants_json,
)
from app.core.errors import MissingParameterError
from app.schemas.goto import (
    GotoConfirmRequest,
    GotoDecisionResponse,
    GotoFollowResponse,
    GotoInspectResponse,
    HumanChallengeResponse,
)
from app.services.goto import GotoDecision

router = APIRouter(tags=["goto"])


def _to_response(decision: GotoDecision) -> GotoDecisionResponse:
    return GotoDecisionResponse(
        action=decision.action,
        level=decision.level,
        target_host=decision.target_host,
        source_host=decision.source_host,
        reason_code=decision.reason_code,
        reason=decision.reason,
        needs_gate=decision.needs_gate,
        ticket=decision.ticket,
        assessment=decision.assessment.summary() if decision.assessment else None,
        risk_level=decision.risk_level.value,
        confirmations_required=decision.confirmations_required,
    )


@router.get(
    "/api/v1/goto",
    summary="出站跳转中转判定",
    response_model=None,
    responses={302: {"description": "跳转到目标或风险中间页"}},
)
async def goto(
    request: Request,
    service: GotoServiceDep,
    settings: SettingsDep,
    client_key: ClientKeyDep,
    to: Annotated[str | None, Query(description="目的地址（必填）")] = None,
    from_: Annotated[str | None, Query(alias="from", description="来源地址（选填）")] = None,
    response_format: Annotated[str | None, Query(alias="format")] = None,
) -> Response:
    """裁决一次出站跳转。"""
    if not to or not to.strip():
        raise MissingParameterError("缺少 to 参数", detail={"parameter": "to"})

    decision = await service.decide(to_raw=to, from_raw=from_, client_key=client_key)

    if wants_json(request, response_format):
        return JSONResponse(content=_to_response(decision).model_dump(mode="json"))

    if decision.passed:
        return RedirectResponse(url=decision.target, status_code=302)

    gate_url = f"{settings.public_base_url.rstrip('/')}/gate?ticket={quote(decision.ticket or '')}"
    return RedirectResponse(url=gate_url, status_code=302)


@router.get(
    "/api/v1/goto/challenge",
    response_model=HumanChallengeResponse,
    summary="获取人机验证挑战",
)
async def goto_challenge(
    service: GotoServiceDep,
    settings: SettingsDep,
    client_subject: ClientSubjectDep,
) -> HumanChallengeResponse:
    """签发一个与人机验证主体绑定的挑战票据。"""
    return HumanChallengeResponse(
        challenge=service.issue_human_challenge(client_subject),
        ttl_seconds=settings.goto.ticket_ttl_seconds,
    )


@router.get(
    "/api/v1/goto/inspect",
    response_model=GotoInspectResponse,
    summary="查看风险票据的明细",
)
async def goto_inspect(
    service: GotoServiceDep,
    ticket: Annotated[str, Query(min_length=1, description="由 /goto 签发的票据")],
) -> GotoInspectResponse:
    """返回确认页需要展示的风险等级、分数与依据（不重新评估）。"""
    return GotoInspectResponse.model_validate(service.inspect_ticket(ticket))


@router.post(
    "/api/v1/goto/confirm",
    response_model=GotoFollowResponse,
    summary="用户确认风险后继续",
)
async def goto_confirm(
    payload: GotoConfirmRequest,
    service: GotoServiceDep,
    client_subject: ClientSubjectDep,
) -> GotoFollowResponse:
    """校验票据（与可选的人机验证）并返回最终结果。"""
    verified_human = bool(payload.human_token) and service.security.human.verify(
        payload.human_token or "", client_subject
    )
    decision = service.resume(
        ticket=payload.ticket,
        verified_human=verified_human,
        confirmations=payload.confirmations,
    )
    return GotoFollowResponse(
        action=decision.action,
        allowed=decision.passed,
        target=decision.target if decision.passed else None,
        reason=decision.reason,
        extra={"reason_code": decision.reason_code},
    )
