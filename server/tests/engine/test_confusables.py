"""``app.utils.text`` 与 ``app.engine.dga.confusables`` 的单元测试。"""

from __future__ import annotations

import pytest
from app.engine.dga.confusables import (
    CONFUSABLE_CHARS,
    NON_ASCII_TO_ASCII,
    ascii_lookalikes,
    describe_homoglyph,
    is_confusable_ascii,
    unicode_homoglyphs,
)
from app.utils.text import (
    contains_any,
    count_matches,
    count_occurrences,
    levenshtein,
    normalize_needles,
    similarity,
)

# ---------------------------------------------------------------------------
# 编辑距离
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("", "", 0),
        ("a", "", 1),
        ("", "abc", 3),
        ("example", "example", 0),
        ("example", "exmple", 1),
        ("example", "exampel", 2),  # 换位 = 2 次替换
        ("kitten", "sitting", 3),
        ("google", "g00gle", 2),
    ],
)
def test_levenshtein(left: str, right: str, expected: int) -> None:
    assert levenshtein(left, right) == expected


def test_levenshtein_is_symmetric() -> None:
    assert levenshtein("example", "exmple") == levenshtein("exmple", "example")


def test_levenshtein_respects_cutoff() -> None:
    assert levenshtein("example", "totallydifferent", cutoff=3) == 3
    assert levenshtein("example", "exmple", cutoff=3) == 1


def test_similarity_bounds_and_edge_cases() -> None:
    assert similarity("", "") == 1.0
    assert similarity("abc", "") == 0.0
    assert similarity("example", "example") == 1.0
    assert 0.8 < similarity("example", "exmple") < 1.0
    assert similarity("example", "zzzzzzz") == 0.0


# ---------------------------------------------------------------------------
# 子串命中
# ---------------------------------------------------------------------------


def test_contains_any_returns_matched_needle() -> None:
    assert contains_any("example-bank", ["bank", "fund"]) == "bank"
    assert contains_any("example-bank", ["fund"]) is None
    assert contains_any("EXAMPLE-BANK", ["bank"]) == "bank"
    assert contains_any("anything", []) is None
    assert contains_any("anything", ["", "  "]) is None


def test_count_matches() -> None:
    assert count_matches("bank-invest", ["bank", "invest", "fund"]) == 2
    assert count_matches("nothing", ["bank"]) == 0
    # 大小写变体只算一次命中
    assert count_matches("bank", ["Bank", "bank", "BANK"]) == 1


def test_normalize_needles_dedupes_case_and_whitespace() -> None:
    assert normalize_needles([" Example ", "example", "", "  ", "Other"]) == ("example", "other")


def test_count_occurrences_counts_total_appearances() -> None:
    # "example" 出现 3 次；重复关键词不会重复累加
    assert count_occurrences("Example and example and EXAMPLE", ["Example", "example"]) == 3
    assert count_occurrences("nothing here", ["bank"]) == 0
    assert count_occurrences("anything", []) == 0


# ---------------------------------------------------------------------------
# 形近字表
# ---------------------------------------------------------------------------


def test_ascii_lookalikes_are_valid_label_characters() -> None:
    for source, targets in {
        "o": ascii_lookalikes("o"),
        "l": ascii_lookalikes("l"),
        "s": ascii_lookalikes("s"),
    }.items():
        assert targets, source
        for target in targets:
            assert target.isalnum(), target


def test_ascii_lookalikes_lookup() -> None:
    assert "0" in ascii_lookalikes("o")
    assert "1" in ascii_lookalikes("l")
    assert "5" in ascii_lookalikes("s")
    assert ascii_lookalikes("*") == ()


def test_unicode_homoglyphs_are_non_ascii() -> None:
    for char, homoglyphs in (("a", unicode_homoglyphs("a")), ("e", unicode_homoglyphs("e"))):
        assert homoglyphs, char
        for homoglyph in homoglyphs:
            assert not homoglyph.isascii(), homoglyph


def test_homoglyph_reverse_map_is_consistent() -> None:
    assert NON_ASCII_TO_ASCII["\u0430"] == "a"  # 西里尔 а
    assert NON_ASCII_TO_ASCII["\u043e"] == "o"  # 西里尔 о
    assert frozenset(NON_ASCII_TO_ASCII) == CONFUSABLE_CHARS


def test_is_confusable_ascii() -> None:
    assert is_confusable_ascii("o")
    assert is_confusable_ascii("m")
    assert not is_confusable_ascii("*")


def test_describe_homoglyph_reads_like_an_attack() -> None:
    description = describe_homoglyph("\u0430")
    assert "西里尔字母" in description
    assert "→ 拉丁 a" in description


def test_describe_homoglyph_returns_empty_for_plain_char() -> None:
    assert describe_homoglyph("a") == ""
