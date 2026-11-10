"""管理后台「日志」页：命中、任务、审计与举报留痕。

隐私约定
--------
* 举报投稿只展示 ``submitter_hash`` 的前缀，绝不回显可反推举报人的信息；
* 审计记录只展示客户端标识哈希前缀，不落明文 IP；
* 命中列表默认不搬运研判报告正文（详情接口才返回）。
* 导出只包含白名单列（不含任务入参、举报请求体、审计明细等原始输入），
  每次导出写一条 ``log.export`` 审计，单次最多 10000 行。

前端注意：详情接口返回的 ``report_markdown`` 含模型生成的文本，必须按
**受控 Markdown 或纯文本**渲染，禁止直接注入 HTML。
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query, Response

from app.api.deps import AdminServiceDep, ClientKeyDep
from app.core.errors import InputError
from app.db.enums import FindingSource, FindingStatus, RiskLevel
from app.schemas.admin import (
    DispositionRequest,
    FindingReviewRequest,
    SubmissionReviewRequest,
)
from app.services.log_export import DEFAULT_EXPORT_ROWS, MAX_EXPORT_ROWS

router = APIRouter(tags=["admin"])

#: 可查询的日志类别（与 ``AdminService.logs`` 支持的取值一一对应）。
LOG_KINDS: tuple[str, ...] = ("tasks", "audit", "abuse", "submissions")

#: 单次任务最多返回的命中 id 数（与 ``schedule.max_findings_per_run`` 的上限一致）。
MAX_FINDING_IDS = 500


def _parse_ids(raw: str) -> list[int] | None:
    """把 ``1,2,3`` 解析成去重后的正整数列表；空串表示不过滤。"""
    text = (raw or "").strip()
    if not text:
        return None
    parsed: list[int] = []
    seen: set[int] = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            value = int(part)
        except ValueError as exc:
            raise InputError("ids 必须是逗号分隔的正整数") from exc
        if value <= 0:
            raise InputError("ids 必须是逗号分隔的正整数")
        if value not in seen:
            seen.add(value)
            parsed.append(value)
        if len(parsed) >= MAX_FINDING_IDS:
            break
    return parsed


@router.get("/api/v1/admin/logs/{kind}", summary="日志查询（任务 / 审计 / 举报留痕 / 投稿）")
async def logs(
    kind: str,
    admin: AdminServiceDep,
    limit: Annotated[int, Query(ge=1, le=500, description="每页条数")] = 50,
    offset: Annotated[int, Query(ge=0, description="偏移量")] = 0,
    status: Annotated[str, Query(description="按状态过滤")] = "",
    action: Annotated[str, Query(description="审计动作精确过滤")] = "",
    channel: Annotated[str, Query(description="举报通道过滤")] = "",
    keyword: Annotated[str, Query(description="关键词（目标 / 摘要 / 动作等）")] = "",
    days: Annotated[int | None, Query(ge=1, le=365, description="只看最近 N 天")] = None,
    open_only: Annotated[
        bool, Query(description="举报投稿只看待处理（received / auto_verified / pending_review）")
    ] = False,
) -> dict[str, object]:
    """按类别分页返回只读日志记录。"""
    page = admin.logs_page(
        kind=kind,
        limit=limit,
        offset=offset,
        status=status,
        action=action,
        channel=channel,
        keyword=keyword,
        window_days=days,
        open_only=open_only,
    )
    return {
        "kind": kind,
        "items": page["items"],
        "total": page["total"],
        "limit": page["limit"],
        "offset": page["offset"],
        "kinds": list(LOG_KINDS),
    }


@router.get("/api/v1/admin/logs/{kind}/export", summary="导出日志（CSV / JSON）")
async def export_logs(
    kind: str,
    admin: AdminServiceDep,
    client_key: ClientKeyDep,
    fmt: Annotated[str, Query(alias="format", description="导出格式：csv / json")] = "csv",
    limit: Annotated[
        int, Query(ge=1, le=MAX_EXPORT_ROWS, description="导出条数（默认 1000，最多 10000）")
    ] = DEFAULT_EXPORT_ROWS,
    status: Annotated[str, Query(description="按状态过滤")] = "",
    action: Annotated[str, Query(description="审计动作精确过滤")] = "",
    channel: Annotated[str, Query(description="举报通道过滤")] = "",
    keyword: Annotated[str, Query(description="关键词过滤")] = "",
    days: Annotated[int | None, Query(ge=1, le=365, description="只导出最近 N 天")] = None,
    open_only: Annotated[bool, Query(description="举报投稿只看待处理")] = False,
) -> Response:
    """按当前筛选条件下载日志导出文件。

    安全设计：仅白名单列、行数有上限、导出动作写审计；响应带
    ``Content-Disposition: attachment`` 与 ``nosniff``，避免被浏览器当作页面渲染。
    """
    outcome = admin.export_logs(
        kind=kind,
        fmt=fmt,
        limit=limit,
        status=status,
        action=action,
        channel=channel,
        keyword=keyword,
        window_days=days,
        open_only=open_only,
        client_key=client_key,
    )
    headers = {
        "Content-Disposition": f'attachment; filename="{outcome["filename"]}"',
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
        # 即使被浏览器打开，也不允许执行任何脚本或加载资源。
        "Content-Security-Policy": "default-src 'none'; sandbox",
    }
    return Response(
        content=outcome["content"], media_type=str(outcome["media_type"]), headers=headers
    )


@router.get("/api/v1/admin/findings", summary="命中记录列表（分页 / 筛选）")
async def findings(
    admin: AdminServiceDep,
    limit: Annotated[int, Query(ge=1, le=500, description="每页条数")] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    status: Annotated[FindingStatus | None, Query(description="按处置状态过滤")] = None,
    risk_level: Annotated[RiskLevel | None, Query(description="按风险等级过滤")] = None,
    source: Annotated[FindingSource | None, Query(description="按命来源过滤")] = None,
    keyword: Annotated[str, Query(description="关键词（域名 / URL / 资产）")] = "",
    days: Annotated[int | None, Query(ge=1, le=365, description="只看最近 N 天")] = None,
    accessible: Annotated[
        bool | None, Query(description="是否取得页面内容：true / false，留空不过滤")
    ] = None,
    sort_by: Annotated[
        str,
        Query(description="排序字段：last_seen_at / first_seen_at / score / risk_level / domain"),
    ] = "last_seen_at",
    sort_order: Annotated[
        str, Query(pattern="^(asc|desc)$", description="asc 升序 / desc 降序")
    ] = ("desc"),
    ids: Annotated[
        str, Query(description="只查询这些命中 id（逗号分隔，用于展示单次任务成果）")
    ] = "",
    exclude_status: Annotated[
        FindingStatus | None, Query(description="排除某个处置状态（主列表排除已确认）")
    ] = None,
) -> dict[str, object]:
    """返回命中记录（不含报告正文），``total`` 为过滤后的总数。"""
    page = admin.findings_page(
        limit=limit,
        offset=offset,
        status=status,
        risk_level=risk_level,
        source=source,
        keyword=keyword,
        window_days=days,
        accessible=accessible,
        sort_by=sort_by,
        sort_order=sort_order,
        ids=_parse_ids(ids),
        exclude_status=exclude_status,
    )
    return {
        "items": page["items"],
        "total": page["total"],
        "limit": page["limit"],
        "offset": page["offset"],
    }


@router.get("/api/v1/admin/findings/export", summary="导出命中记录（CSV / JSON）")
async def export_findings(
    admin: AdminServiceDep,
    client_key: ClientKeyDep,
    fmt: Annotated[str, Query(alias="format", description="导出格式：csv / json")] = "csv",
    limit: Annotated[
        int, Query(ge=1, le=MAX_EXPORT_ROWS, description="导出条数（最多 10000）")
    ] = DEFAULT_EXPORT_ROWS,
    status: Annotated[FindingStatus | None, Query(description="按处置状态过滤")] = None,
    risk_level: Annotated[RiskLevel | None, Query(description="按风险等级过滤")] = None,
    source: Annotated[FindingSource | None, Query(description="按命来源过滤")] = None,
    keyword: Annotated[str, Query(description="关键词过滤")] = "",
    days: Annotated[int | None, Query(ge=1, le=365, description="只导出最近 N 天")] = None,
    accessible: Annotated[
        bool | None, Query(description="是否取得页面内容：true / false，留空不过滤")
    ] = None,
    sort_by: Annotated[
        str,
        Query(description="排序字段：last_seen_at / first_seen_at / score / risk_level / domain"),
    ] = "last_seen_at",
    sort_order: Annotated[
        str, Query(pattern="^(asc|desc)$", description="asc 升序 / desc 降序")
    ] = ("desc"),
    exclude_status: Annotated[
        FindingStatus | None, Query(description="排除某个处置状态（与列表保持一致）")
    ] = None,
) -> Response:
    """按当前筛选条件导出命中记录（不含报告正文与证据正文）。"""
    outcome = admin.export_findings(
        fmt=fmt,
        limit=limit,
        status=status,
        risk_level=risk_level,
        source=source,
        keyword=keyword,
        window_days=days,
        accessible=accessible,
        sort_by=sort_by,
        sort_order=sort_order,
        exclude_status=exclude_status,
        client_key=client_key,
    )
    headers = {
        "Content-Disposition": f'attachment; filename="{outcome["filename"]}"',
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
        "Content-Security-Policy": "default-src 'none'; sandbox",
    }
    return Response(
        content=outcome["content"], media_type=str(outcome["media_type"]), headers=headers
    )


@router.delete("/api/v1/admin/findings", summary="清空待处理命中记录")
async def clear_findings(
    admin: AdminServiceDep,
    client_key: ClientKeyDep,
    confirm: Annotated[bool, Query(description="必须显式传 true 才执行清空")] = False,
) -> dict[str, object]:
    """清空「命中记录」中的待处理条目（已确认/已上报/已解决保留）。

    不可恢复，必须二次确认；证据索引与文件只删除被清理条目的。
    """
    if not confirm:
        raise InputError("清空命中记录必须显式确认（confirm=true）")
    return admin.clear_findings(client_key=client_key)


@router.post("/api/v1/admin/findings/exclude-confirmed", summary="排除全部仿冒")
async def exclude_confirmed_findings(
    admin: AdminServiceDep,
    client_key: ClientKeyDep,
    confirm: Annotated[bool, Query(description="必须显式传 true 才执行")] = False,
) -> dict[str, object]:
    """把全部「确认仿冒」记录退回「命中记录」（状态改为已排除）。"""
    if not confirm:
        raise InputError("批量排除确认仿冒必须显式确认（confirm=true）")
    return admin.exclude_confirmed_findings(client_key=client_key)


@router.get("/api/v1/admin/findings/{finding_id}", summary="命中记录详情（含报告与证据）")
async def finding_detail(finding_id: int, admin: AdminServiceDep) -> dict[str, object]:
    """返回单条命中的完整信息。"""
    return admin.finding_detail(finding_id)


@router.post("/api/v1/admin/findings/{finding_id}/review", summary="人工审核命中")
async def review_finding(
    finding_id: int,
    payload: FindingReviewRequest,
    admin: AdminServiceDep,
    client_key: ClientKeyDep,
) -> dict[str, object]:
    """确认仿冒或排除误报。

    确认仿冒默认同步生成一条举报留痕（演练通道），响应里 ``disposition``
    会如实给出取证 / 报告 / 留痕的降级情况；排除只更新状态。
    """
    if payload.decision == "confirmed":
        return await admin.confirm_finding(
            finding_id,
            generate_abuse_trace=payload.generate_abuse_trace,
            client_key=client_key,
        )
    return admin.review_finding(finding_id, decision=payload.decision, client_key=client_key)


@router.post("/api/v1/admin/findings/{finding_id}/dispose", summary="重新执行命中处置")
async def dispose_finding(
    finding_id: int,
    payload: DispositionRequest,
    admin: AdminServiceDep,
    client_key: ClientKeyDep,
) -> dict[str, object]:
    """按开关重新做取证 / 报告 / 举报留痕。

    ``confirm_abuse`` 默认为 ``False``：未经人工确认绝不对外发送。
    """
    return await admin.dispose_finding(
        finding_id,
        collect_evidence=payload.collect_evidence,
        create_report=payload.create_report,
        submit_abuse=payload.submit_abuse,
        confirm_abuse=payload.confirm_abuse,
        client_key=client_key,
    )


@router.post("/api/v1/admin/findings/{finding_id}/process", summary="确定处理确认仿冒")
async def process_finding(
    finding_id: int,
    admin: AdminServiceDep,
    client_key: ClientKeyDep,
    confirm: Annotated[bool, Query(description="必须显式传 true 才执行")] = False,
) -> dict[str, object]:
    """对已确认仿冒执行报告 + 演练留痕；必须显式确认，重复调用幂等。"""
    if not confirm:
        raise InputError("确定处理必须显式确认（confirm=true）")
    return await admin.process_finding(finding_id, client_key=client_key)


@router.get("/api/v1/admin/abuse", summary="举报留痕列表")
async def abuse_records(
    admin: AdminServiceDep,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
) -> dict[str, object]:
    """返回举报留痕（默认演示模式下的演练记录）。"""
    items = admin.abuse_records(limit=limit)
    return {"items": items, "total": len(items)}


@router.post("/api/v1/admin/abuse/{record_id}/confirm", summary="人工确认举报留痕并提交")
async def confirm_abuse(
    record_id: int, admin: AdminServiceDep, client_key: ClientKeyDep
) -> dict[str, object]:
    """确认后改用真实通道补发（未配置真实通道时仍按演练处理）。"""
    return await admin.confirm_abuse(record_id, client_key=client_key)


@router.post(
    "/api/v1/admin/submissions/{submission_id}/review",
    summary="人工审核举报投稿（采纳 / 排除）",
)
async def review_submission(
    submission_id: int,
    payload: SubmissionReviewRequest,
    admin: AdminServiceDep,
    client_key: ClientKeyDep,
) -> dict[str, object]:
    """采纳投稿（确认仿冒）或排除。

    采纳时若投稿已关联命中记录，该命中同步转为「已确认仿冒」，
    随后会出现在日志页的「确认仿冒」视图，并从主命中列表与本轮任务成果中移出。
    """
    return await admin.review_submission(
        submission_id, decision=payload.decision, client_key=client_key
    )
