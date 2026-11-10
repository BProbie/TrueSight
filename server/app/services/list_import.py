"""字典 / 名单文件解析（纯函数，便于离线测试）。

支持 ``.txt``（每行一条）、``.csv``（取第一列）与 ``.json``（字符串数组，
或 ``[{"value": "..."}]``）。安全边界：1MB、5000 条、单条 512 字符；
超限直接拒绝，不静默截断 —— 静默少导入一半条目是最难排查的缺陷。
"""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from app.core.errors import InputError

MAX_FILE_BYTES = 1024 * 1024
MAX_LINES = 5000
MAX_VALUE_CHARS = 512
SUPPORTED_SUFFIXES = (".txt", ".csv", ".json")

_HEADER_VALUES = {"value", "keyword", "domain", "url", "条目", "关键词", "域名"}


def parse_list_file(filename: str, content: bytes) -> list[str]:
    """解析上传文件，返回去重后的条目值。"""
    suffix = Path(filename or "").suffix.lower()
    if suffix not in SUPPORTED_SUFFIXES:
        raise InputError(
            "只支持 .txt / .csv / .json 文件",
            detail={"suffix": suffix, "allowed": list(SUPPORTED_SUFFIXES)},
        )
    if not content:
        raise InputError("文件内容为空")
    if len(content) > MAX_FILE_BYTES:
        raise InputError("文件过大（上限 1MB）", detail={"bytes": len(content)})
    text = _decode(content)
    if "\x00" in text:
        raise InputError("文件包含二进制内容，已拒绝")

    if suffix == ".json":
        raw_values = _parse_json(text)
    elif suffix == ".csv":
        raw_values = _parse_csv(text)
    else:
        raw_values = _parse_lines(text)
    return _clean(raw_values)


def _decode(content: bytes) -> str:
    for encoding in ("utf-8-sig", "gb18030"):
        try:
            return content.decode(encoding)
        except UnicodeDecodeError:
            continue
    raise InputError("无法识别文件编码，请使用 UTF-8 或 GB18030")


def _parse_lines(text: str) -> list[str]:
    return text.splitlines()


def _parse_csv(text: str) -> list[str]:
    rows = list(csv.reader(io.StringIO(text)))
    values: list[str] = []
    for row in rows:
        if not row:
            continue
        values.append(row[0])
    return values


def _parse_json(text: str) -> list[str]:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise InputError("JSON 文件格式不合法") from exc
    if not isinstance(payload, list):
        raise InputError("JSON 顶层必须是数组")
    values: list[str] = []
    for item in payload:
        if isinstance(item, str):
            values.append(item)
        elif isinstance(item, dict) and isinstance(item.get("value"), str):
            values.append(str(item["value"]))
        else:
            raise InputError("JSON 数组元素必须是字符串或含 value 的对象")
    return values


def _clean(raw_values: list[str]) -> list[str]:
    cleaned: list[str] = []
    seen: set[str] = set()
    invalid = 0
    for index, raw in enumerate(raw_values):
        value = (raw or "").strip()
        if index == 0 and value.lower() in _HEADER_VALUES:
            continue
        if not value or value.startswith("#") or value.startswith("//"):
            continue
        if len(value) > MAX_VALUE_CHARS:
            invalid += 1
            continue
        normalized = value.lower()
        if normalized in seen:
            continue
        seen.add(normalized)
        cleaned.append(normalized)
    if invalid:
        raise InputError(
            f"有 {invalid} 条超过 {MAX_VALUE_CHARS} 字符",
            detail={"invalid": invalid, "max_chars": MAX_VALUE_CHARS},
        )
    if not cleaned:
        raise InputError("文件中没有可用条目")
    if len(cleaned) > MAX_LINES:
        raise InputError(
            f"条目过多（上限 {MAX_LINES} 条）",
            detail={"count": len(cleaned), "max_lines": MAX_LINES},
        )
    return cleaned


__all__ = [
    "MAX_FILE_BYTES",
    "MAX_LINES",
    "MAX_VALUE_CHARS",
    "SUPPORTED_SUFFIXES",
    "parse_list_file",
]
