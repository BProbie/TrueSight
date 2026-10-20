"""``app.services.log_export`` 的单元测试。

核心契约
--------
1. **白名单投影**：敏感字段（payload / request_body / detail / auto_verdict）不出现；
2. **CSV 注入防护**：危险前缀被中和，引号/逗号/换行不会破坏结构；
3. **编码正确**：CSV 带 UTF-8 BOM，JSON 保留列表结构；
4. **边界可控**：行数与文件名都收敛到安全值。
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest
from app.core.errors import InputError
from app.services.log_export import (
    DEFAULT_EXPORT_ROWS,
    MAX_EXPORT_ROWS,
    clamp_export_limit,
    export_filename,
    media_type_for,
    project_rows,
    to_csv,
    to_json,
)


def test_projection_drops_raw_input_fields() -> None:
    rows = [
        {
            "id": 1,
            "kind": "forensics",
            "status": "succeeded",
            "target_value": "evil.test",
            "payload": {"secret": "PAYLOAD_MARK"},
            "executed": ["crawler"],
            "skipped": [],
            "request_body": {"secret": "REQUEST_MARK"},
            "detail": {"secret": "DETAIL_MARK"},
            "created_at": "2026-01-01T00:00:00Z",
        }
    ]

    tasks = project_rows("tasks", rows)[0]
    audit = project_rows("audit", rows)[0]
    abuse = project_rows("abuse", rows)[0]

    assert tasks["target_value"] == "evil.test"
    for forbidden in ("payload", "request_body", "detail"):
        assert forbidden not in tasks
        assert forbidden not in audit
        assert forbidden not in abuse
    assert "PAYLOAD_MARK" not in json.dumps(tasks)
    assert "REQUEST_MARK" not in json.dumps(abuse)


def test_csv_has_bom_header_and_quotes_delimiters() -> None:
    text = to_csv(
        "audit",
        [
            {
                "id": 1,
                "actor": "local-admin",
                "action": "settings.update",
                "target": 'a,b"c',
                "ip_hash_prefix": "",
                "created_at": "2026-01-01T00:00:00Z",
            }
        ],
    )

    assert text.startswith("\ufeff")  # Excel 靠 BOM 识别 UTF-8
    body = text.lstrip("\ufeff")
    assert body.splitlines()[0] == '"ID","操作者","动作","目标","客户端指纹前缀","时间"'
    assert '"a,b""c"' in body  # 逗号与引号都被安全转义


def test_csv_neutralises_formula_injection() -> None:
    text = to_csv(
        "audit",
        [
            {
                "id": 1,
                "actor": "@SUM(1)",
                "action": "=cmd|' /C calc'!A0",
                "target": "+1",
                "ip_hash_prefix": "-2",
                "created_at": "\t=1+1",
            }
        ],
    )

    assert "\"'=cmd" in text
    assert "\"'@SUM" in text
    assert "\"'+1" in text
    assert "\"'-2" in text
    assert "\"'\t=1+1" in text


def test_json_keeps_lists_and_is_readable() -> None:
    text = to_json(project_rows("tasks", [{"executed": ["crawler", "tls"], "skipped": []}]))
    data = json.loads(text)

    assert data[0]["executed"] == ["crawler", "tls"]
    assert data[0]["skipped"] == []


def test_export_limit_is_clamped() -> None:
    assert clamp_export_limit(0) == 1
    assert clamp_export_limit(DEFAULT_EXPORT_ROWS) == DEFAULT_EXPORT_ROWS
    assert clamp_export_limit(MAX_EXPORT_ROWS + 1) == MAX_EXPORT_ROWS


def test_unknown_kind_and_format_are_rejected() -> None:
    with pytest.raises(InputError):
        project_rows("nope", [])
    with pytest.raises(InputError):
        to_csv("nope", [])
    with pytest.raises(InputError):
        media_type_for("xml")


def test_filename_is_ascii_and_time_bounded() -> None:
    name = export_filename("audit", "csv", now=datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC))

    assert name == "truesight-audit-20260102-030405.csv"
    assert name.isascii()
