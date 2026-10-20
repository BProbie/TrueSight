"""``/api/v1/report`` —— 人工举报接口。

方案 §3③：一个 GET 参数 ``target``；不填参数时跳转到前端的 ``/report`` 页面。
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from app.api.deps import ClientKeyDep, ReportServiceDep, SettingsDep, wants_json
from app.schemas.report import ReportResponse
from app.services.report import describe_status

router = APIRouter(tags=["report"])


@router.get(
    "/api/v1/report",
    summary="提交仿冒网站举报",
    response_model=None,
    responses={302: {"description": "未提供 target 时跳转到举报页面"}},
)
async def report(
    request: Request,
    service: ReportServiceDep,
    settings: SettingsDep,
    client_key: ClientKeyDep,
    target: Annotated[str | None, Query(description="被举报的网址")] = None,
    note: Annotated[str, Query(max_length=2000, description="补充说明")] = "",
    human_token: Annotated[str | None, Query(alias="human", description="人机验证票据")] = None,
    response_format: Annotated[str | None, Query(alias="format")] = None,
) -> Response:
    """受理举报；未提供 ``target`` 时引导到举报页面。"""
    if not target or not target.strip():
        # 方案要求：不填参数时跳转到 [/report]。
        report_page = f"{settings.public_base_url.rstrip('/')}/report"
        return RedirectResponse(url=report_page, status_code=302)

    outcome = await service.submit(
        target_raw=target,
        note=note,
        client_key=client_key,
        human_token=human_token,
    )

    payload = ReportResponse(
        submission_id=outcome.submission_id,
        status=outcome.status.value,
        target_domain=outcome.target_domain,
        reason=outcome.reason,
        description=describe_status(outcome.status),
        finding_id=outcome.finding_id,
        duplicate_of=outcome.duplicate_of,
    )
    if wants_json(request, response_format):
        return JSONResponse(content=payload.model_dump(mode="json"))

    # 非 JSON 场景：引导到举报结果页，避免把受理号暴露在 302 的 Location 之外。
    result_page = f"{settings.public_base_url.rstrip('/')}/report?submitted=1"
    return RedirectResponse(url=result_page, status_code=302)
