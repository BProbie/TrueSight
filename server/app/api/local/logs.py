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
from app.db.enums import FindingStatus
from app.schemas.admin import DispositionRequest, FindingReviewRequest
from app.services.log_export import DEFAULT_EXPORT_ROWS, MAX_EXPORT_ROWS

router = APIRouter(tags=["admin"])

#: 可查询的日志类别（与 ``AdminService.logs`` 支持的取值一一对应）。
LOG_KINDS: tuple[str, ...] = ("tasks", "audit", "abuse", "submissions")


@router.get("/api/v1/admin/logs/{kind}", summary="日志查询（任务 / 审计 / 举报留痕 / 投稿）")
async def logs(
    kind: str,
    admin: AdminServiceDep,
    limit: Annotated[int, Query(ge=1, le=500, description="返回条数")] = 50,
) -> dict[str, object]:
    """按类别返回只读日志记录。"""
    items = admin.logs(kind=kind, limit=limit)
    return {"kind": kind, "items": items, "total": len(items), "kinds": list(LOG_KINDS)}


@router.get("/api/v1/admin/logs/{kind}/export", summary="导出日志（CSV / JSON）")
async def export_logs(
    kind: str,
    admin: AdminServiceDep,
    client_key: ClientKeyDep,
    fmt: Annotated[str, Query(alias="format", description="导出格式：csv / json")] = "csv",
    limit: Annotated[
        int, Query(ge=1, le=MAX_EXPORT_ROWS, description="导出条数（默认 1000，最多 10000）")
    ] = DEFAULT_EXPORT_ROWS,
) -> Response:
    """下载日志导出文件。

    安全设计：仅白名单列、行数有上限、导出动作写审计；响应带
    ``Content-Disposition: attachment`` 与 ``nosniff``，避免被浏览器当作页面渲染。
    """
    outcome = admin.export_logs(kind=kind, fmt=fmt, limit=limit, client_key=client_key)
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


@router.get("/api/v1/admin/findings", summary="命中记录列表")
async def findings(
    admin: AdminServiceDep,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    status: Annotated[FindingStatus | None, Query(description="按处置状态过滤")] = None,
) -> dict[str, object]:
    """返回命中记录（不含报告正文）。"""
    items = admin.findings(limit=limit, offset=offset, status=status)
    return {"items": items, "total": len(items)}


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
    """确认仿冒或排除误报。"""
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
