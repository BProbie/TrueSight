"""对外开放情报 API（只读、API Key 鉴权）。

契约稳定优先：字段名与语义一旦发布就按 ``schema_version`` 管理，
新增字段只做向后兼容的追加。响应带 ``ETag``，调用方可用
``If-None-Match`` 做增量轮询，减少重复传输。
"""

from __future__ import annotations

import hashlib
import json
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import JSONResponse

from app.api.deps import (
    AdminServiceDep,
    ClientKeyDep,
    IntelServiceDep,
    require_intel_scope,
)
from app.services.admin import ACTION_INTEL_FETCH
from app.services.intel import DEFAULT_LIMIT, MAX_LIMIT, IntelPrincipal

router = APIRouter(prefix="/api/v1/open", tags=["intel"])

IntelConfirmedDep = Annotated[IntelPrincipal, Depends(require_intel_scope("intel.confirmed"))]
IntelProcessedDep = Annotated[IntelPrincipal, Depends(require_intel_scope("intel.processed"))]


def _respond(request: Request, payload: dict[str, object]) -> Response:
    """输出稳定 JSON，并用内容哈希做 ETag。

    ETag 只覆盖数据部分（``generated_at`` 每次请求都会变），否则调用方永远
    命中不了 304，增量轮询就失去意义。
    """
    stable = {key: value for key, value in payload.items() if key != "generated_at"}
    canonical = json.dumps(stable, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    etag = '"' + hashlib.sha256(canonical.encode("utf-8")).hexdigest() + '"'
    headers = {"ETag": etag, "Cache-Control": "no-store"}
    if (request.headers.get("if-none-match") or "").strip() == etag:
        return Response(status_code=304, headers=headers)
    return JSONResponse(content=payload, headers=headers)


@router.get(
    "/findings/confirmed",
    summary="已确认仿冒情报（标准 JSON）",
    response_model=None,
)
async def confirmed_findings(
    request: Request,
    intel: IntelServiceDep,
    admin: AdminServiceDep,
    client_key: ClientKeyDep,
    principal: IntelConfirmedDep,
    limit: Annotated[int, Query(ge=1, le=MAX_LIMIT)] = DEFAULT_LIMIT,
    cursor: Annotated[str | None, Query(description="上一页返回的 next_cursor")] = None,
    since: Annotated[str | None, Query(description="只看该时间之后发现的记录（ISO-8601）")] = None,
    include_processed: Annotated[bool, Query(description="是否包含已确定处理的记录")] = False,
) -> Response:
    """返回已确认仿冒；默认不含已处理，保证与 processed feed 不重叠。"""
    payload = intel.fetch(
        "confirmed",
        limit=limit,
        cursor=cursor,
        since=since,
        principal=principal,
        include_processed=include_processed,
    )
    admin.audit(
        ACTION_INTEL_FETCH,
        target="confirmed",
        detail={
            "client": principal.name,
            "client_id": principal.id,
            "count": len(payload["items"]),
            "limit": payload["pagination"]["limit"],
            "cursor": bool(cursor),
        },
        client_key=client_key,
        actor=principal.name,
    )
    return _respond(request, payload)


@router.get(
    "/findings/processed",
    summary="已确定处理的情报（标准 JSON）",
    response_model=None,
)
async def processed_findings(
    request: Request,
    intel: IntelServiceDep,
    admin: AdminServiceDep,
    client_key: ClientKeyDep,
    principal: IntelProcessedDep,
    limit: Annotated[int, Query(ge=1, le=MAX_LIMIT)] = DEFAULT_LIMIT,
    cursor: Annotated[str | None, Query(description="上一页返回的 next_cursor")] = None,
    since: Annotated[str | None, Query(description="只看该时间之后发现的记录（ISO-8601）")] = None,
) -> Response:
    """返回已确定处理的记录，供监管/政企做进一步处置。"""
    payload = intel.fetch(
        "processed",
        limit=limit,
        cursor=cursor,
        since=since,
        principal=principal,
    )
    admin.audit(
        ACTION_INTEL_FETCH,
        target="processed",
        detail={
            "client": principal.name,
            "client_id": principal.id,
            "count": len(payload["items"]),
            "limit": payload["pagination"]["limit"],
            "cursor": bool(cursor),
        },
        client_key=client_key,
        actor=principal.name,
    )
    return _respond(request, payload)


__all__ = ["router"]
