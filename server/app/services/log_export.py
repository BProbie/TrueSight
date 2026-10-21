"""日志导出（管理后台「日志」页）。

为什么单独一层
--------------
导出不是「把查询结果原样下载」：日志里混着任务入参、举报请求体、审计明细等
可能含原始用户输入的字段。将它们整包导出等于提供一个**批量外泄通道**。
因此这里做三件事：

1. **白名单投影**：每类日志只导出固定列，敏感字段（``payload`` /
   ``request_body`` / ``detail`` / ``auto_verdict``）默认永不出现；
2. **CSV 注入防护**：以 ``= + - @ TAB CR`` 开头的单元格会加前缀 ``'``，
   避免用户用 Excel 打开导出文件时触发公式执行；
3. **UTF-8 BOM**：CSV 带 BOM，保证 Excel 正确识别中文（JSON 不带 BOM）。

行数上限由调用方（:class:`~app.services.admin.AdminService`）用
:data:`MAX_EXPORT_ROWS` 收敛，避免一次导出把内存与响应体撑爆。
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from app.core.errors import InputError


@dataclass(frozen=True, slots=True)
class ExportColumn:
    """导出一列：内部键 + 中文表头。"""

    key: str
    label: str


#: 每类日志（以及命中记录）允许导出的字段（白名单）。
#:
#: 刻意不包含：任务 ``payload``、举报 ``request_body``、审计 ``detail``、
#: 投稿 ``auto_verdict`` —— 这些字段可能含原始输入，导出即放大泄露面。
EXPORT_COLUMNS: dict[str, tuple[ExportColumn, ...]] = {
    "tasks": (
        ExportColumn("id", "ID"),
        ExportColumn("kind", "任务"),
        ExportColumn("status", "状态"),
        ExportColumn("target_value", "目标"),
        ExportColumn("protection_level", "保护等级"),
        ExportColumn("executed", "已执行步骤"),
        ExportColumn("skipped", "已跳过步骤"),
        ExportColumn("attempts", "尝试次数"),
        ExportColumn("error_code", "错误码"),
        ExportColumn("created_at", "创建时间"),
        ExportColumn("started_at", "开始时间"),
        ExportColumn("finished_at", "结束时间"),
    ),
    "findings": (
        ExportColumn("id", "ID"),
        ExportColumn("domain", "域名"),
        ExportColumn("url", "URL"),
        ExportColumn("protected_asset", "所属资产"),
        ExportColumn("source", "来源"),
        ExportColumn("status", "状态"),
        ExportColumn("risk_level", "风险等级"),
        ExportColumn("intent", "意图"),
        ExportColumn("score", "分数"),
        ExportColumn("content_accessible", "页面可访问"),
        ExportColumn("first_seen_at", "首次发现"),
        ExportColumn("last_seen_at", "最近发现"),
        ExportColumn("reviewed_at", "审核时间"),
        ExportColumn("reviewed_by", "审核人"),
    ),
    "audit": (
        ExportColumn("id", "ID"),
        ExportColumn("actor", "操作者"),
        ExportColumn("action", "动作"),
        ExportColumn("target", "目标"),
        ExportColumn("ip_hash_prefix", "客户端指纹前缀"),
        ExportColumn("created_at", "时间"),
    ),
    "abuse": (
        ExportColumn("id", "ID"),
        ExportColumn("finding_id", "命中 ID"),
        ExportColumn("channel", "通道"),
        ExportColumn("status", "状态"),
        ExportColumn("summary", "摘要"),
        ExportColumn("submitted_at", "提交时间"),
        ExportColumn("reviewed_by", "审核人"),
        ExportColumn("created_at", "创建时间"),
    ),
    "submissions": (
        ExportColumn("id", "ID"),
        ExportColumn("target_domain", "目标域名"),
        ExportColumn("target_url", "目标 URL"),
        ExportColumn("status", "状态"),
        ExportColumn("finding_id", "命中 ID"),
        ExportColumn("created_at", "创建时间"),
        ExportColumn("reviewed_at", "审核时间"),
        ExportColumn("submitter_hash_prefix", "举报人指纹前缀"),
    ),
}

#: 单次导出的最大行数（防止一次导出把内存与响应体撑爆）。
MAX_EXPORT_ROWS = 10_000
#: 默认导出条数：默认值刻意小于上限，减少「随手一点导出全库」的风险。
DEFAULT_EXPORT_ROWS = 1_000

#: CSV 公式注入的危险前缀（OWASP CSV Injection）。
_DANGEROUS_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r")


def clamp_export_limit(limit: int) -> int:
    """把导出条数收敛到 ``[1, MAX_EXPORT_ROWS]``。"""
    value = DEFAULT_EXPORT_ROWS if limit is None else int(limit)
    return max(1, min(MAX_EXPORT_ROWS, value))


def columns_for(kind: str) -> tuple[ExportColumn, ...]:
    """取某类日志的导出列。

    :raises InputError: 未知的日志类别。
    """
    columns = EXPORT_COLUMNS.get(kind)
    if columns is None:
        raise InputError("未知的日志类别", detail={"kind": kind})
    return columns


def project_rows(kind: str, rows: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """只保留白名单列，生成可导出的结构化行。"""
    columns = columns_for(kind)
    return [{column.key: _json_value(row.get(column.key)) for column in columns} for row in rows]


def to_csv(kind: str, rows: Sequence[Mapping[str, Any]]) -> str:
    """生成 CSV 文本（带 UTF-8 BOM，所有单元格强制加引号）。

    强制加引号 + 双引号转义可以同时处理逗号、换行与引号，避免「某个字段里
    恰好有分隔符」把一行拆散；公式前缀则单独中和，二者互不依赖。
    """
    columns = columns_for(kind)
    lines = [",".join(_quote(column.label) for column in columns)]
    for row in rows:
        lines.append(",".join(_quote(_cell_text(row.get(column.key))) for column in columns))
    return "\ufeff" + "\r\n".join(lines) + "\r\n"


def to_json(rows: Sequence[Mapping[str, Any]]) -> str:
    """生成 JSON 文本（UTF-8、缩进 2、保留列表结构）。"""
    return json.dumps(list(rows), ensure_ascii=False, indent=2) + "\n"


def export_filename(kind: str, fmt: str, *, now: datetime | None = None) -> str:
    """生成下载文件名（纯 ASCII，不含任何用户输入）。"""
    moment = now or datetime.now(UTC)
    return f"truesight-{kind}-{moment.strftime('%Y%m%d-%H%M%S')}.{fmt}"


def media_type_for(fmt: str) -> str:
    """导出内容的媒体类型。"""
    if fmt == "csv":
        return "text/csv; charset=utf-8"
    if fmt == "json":
        return "application/json; charset=utf-8"
    raise InputError("导出格式只能是 csv 或 json", detail={"format": fmt})


def _json_value(value: Any) -> Any:
    """JSON 导出保留列表结构；其余值原样返回。"""
    if isinstance(value, tuple):
        return list(value)
    return value


def _cell_text(value: Any) -> str:
    """把任意值转成单元格文本，并中和公式注入。"""
    if value is None:
        text = ""
    elif isinstance(value, bool):
        text = "是" if value else "否"
    elif isinstance(value, (list, tuple)):
        text = "、".join(str(item) for item in value)
    elif isinstance(value, dict):
        text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    else:
        text = str(value)
    if text[:1] in _DANGEROUS_PREFIXES:
        # 前导单引号会让 Excel 按文本处理，从而不执行公式。
        text = "'" + text
    return text


def _quote(text: str) -> str:
    """CSV 单元格转义：始终加双引号，内部双引号翻倍。"""
    return '"' + text.replace('"', '""') + '"'


__all__ = [
    "DEFAULT_EXPORT_ROWS",
    "EXPORT_COLUMNS",
    "MAX_EXPORT_ROWS",
    "ExportColumn",
    "clamp_export_limit",
    "columns_for",
    "export_filename",
    "media_type_for",
    "project_rows",
    "to_csv",
    "to_json",
]
