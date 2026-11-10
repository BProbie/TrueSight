"""``app.services.list_import`` 的单元测试（纯离线）。"""

from __future__ import annotations

import json

import pytest
from app.core.errors import InputError
from app.services.list_import import (
    MAX_FILE_BYTES,
    MAX_LINES,
    MAX_VALUE_CHARS,
    parse_list_file,
)


def test_txt_file_skips_comments_and_duplicates() -> None:
    content = "\n".join(
        [
            "# 这是注释",
            "Example.COM",
            "example.com",
            "  第二个  ",
            "// 也是注释",
            "",
        ]
    ).encode()

    assert parse_list_file("dict.txt", content) == ["example.com", "第二个"]


def test_csv_file_uses_the_first_column_and_skips_header() -> None:
    content = "value,note\nexample.com,品牌\nexample-login.top,仿冒\n".encode()

    assert parse_list_file("dict.csv", content) == ["example.com", "example-login.top"]


def test_json_file_accepts_strings_and_objects() -> None:
    content = json.dumps(["a.example", {"value": "b.example"}]).encode()

    assert parse_list_file("dict.json", content) == ["a.example", "b.example"]


def test_gb18030_file_is_decoded() -> None:
    content = "示例银行\n仿冒站点".encode("gb18030")

    assert parse_list_file("dict.txt", content) == ["示例银行", "仿冒站点"]


def test_unsupported_suffix_is_rejected() -> None:
    with pytest.raises(InputError):
        parse_list_file("dict.exe", b"example.com")


def test_oversized_file_is_rejected() -> None:
    with pytest.raises(InputError):
        parse_list_file("dict.txt", b"a" * (MAX_FILE_BYTES + 1))


def test_empty_file_is_rejected() -> None:
    with pytest.raises(InputError):
        parse_list_file("dict.txt", b"# only comments\n")


def test_too_many_lines_is_rejected() -> None:
    content = "\n".join(f"item{index}.example" for index in range(MAX_LINES + 1)).encode()

    with pytest.raises(InputError):
        parse_list_file("dict.txt", content)


def test_too_long_value_is_rejected() -> None:
    content = ("x" * (MAX_VALUE_CHARS + 1)).encode()

    with pytest.raises(InputError):
        parse_list_file("dict.txt", content)


def test_binary_content_is_rejected() -> None:
    with pytest.raises(InputError):
        parse_list_file("dict.txt", b"example\x00.com")
