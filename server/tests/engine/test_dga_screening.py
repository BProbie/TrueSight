"""``app.engine.dga.screening`` 的单元测试。

关注点：每一项可疑度加分都能被单独触发、结论可解释、分档边界正确、
以及「同 SLD 不同 TLD」「同形异义字」「DGA 高熵」这三类核心手法的识别。
"""

from __future__ import annotations

import pytest
from app.engine.dga.screening import (
    HIGH_ENTROPY_THRESHOLD,
    WEIGHTS,
    brand_sld_in,
    detect_homoglyphs,
    screen_batch,
    screen_domain,
    suspicion_band,
)

BRAND = "example.com"
FINANCE_KEYWORDS = ("finance", "bank", "invest")


def test_no_brand_no_keyword_gives_low_score() -> None:
    signals = screen_domain("unrelatedsite.test", brand_domains=[BRAND])
    assert signals.suspicion == 0
    assert signals.band == "none"
    assert signals.reasons == ()


def test_ordinary_compound_domain_stays_below_threshold() -> None:
    """普通复合词不应因「熵值」被误报为 DGA。"""
    signals = screen_domain("unrelated-site.test", brand_domains=[BRAND])
    assert signals.band == "none"
    assert "high_entropy" not in signals.factors


def test_brand_word_itself_is_not_flagged_as_dga() -> None:
    """短标签的归一化熵天然偏高，不能据此判定为 DGA。"""
    signals = screen_domain("example.com", brand_domains=[BRAND])
    assert signals.suspicion == 0
    assert "high_entropy" not in signals.factors


def test_exact_brand_on_other_tld_is_heavily_penalised() -> None:
    signals = screen_domain("example.xyz", brand_domains=[BRAND])
    assert "tld_impersonation" in signals.factors
    assert signals.suspicion >= WEIGHTS["tld_impersonation"]
    assert any("仅顶级域不同" in reason for reason in signals.reasons)
    assert signals.band in {"high", "critical"}


def test_same_brand_same_tld_is_not_flagged() -> None:
    signals = screen_domain(BRAND, brand_domains=[BRAND])
    assert signals.suspicion == 0
    assert signals.edit_distance == 0


@pytest.mark.parametrize(
    ("domain", "factor"),
    [
        ("exmple.com", "distance_1"),  # 少一个 a
        ("examp1e.com", "distance_1"),  # l → 1
    ],
)
def test_single_edit_variants_are_flagged(domain: str, factor: str) -> None:
    signals = screen_domain(domain, brand_domains=[BRAND])
    # 注意：1 个字符差可能同时命中 ascii lookalike 类特征之外的距离因子
    assert signals.suspicion > 0
    assert signals.reasons


def test_two_and_three_edit_distance_weights_decrease() -> None:
    one = screen_domain("exmple.com", brand_domains=[BRAND]).suspicion
    two = screen_domain("exmpl.com", brand_domains=[BRAND]).suspicion
    three = screen_domain("exml.com", brand_domains=[BRAND]).suspicion
    assert one > two > three > 0


def test_homoglyph_domain_is_detected() -> None:
    # 西里尔 а 冒充拉丁 a → punycode
    punycode = "\u0430pple.com".encode("idna").decode("ascii")
    signals = screen_domain(punycode, brand_domains=[BRAND])

    assert "homoglyph" in signals.factors
    assert signals.mixed_script is True
    assert signals.is_punycode is True
    assert signals.homoglyph_hits
    assert any("同形异义字" in reason for reason in signals.reasons)


def test_high_entropy_random_looking_domain_is_flagged() -> None:
    signals = screen_domain("x7k2q9z1m4.com", brand_domains=[BRAND])
    assert signals.normalized_entropy >= HIGH_ENTROPY_THRESHOLD
    assert "high_entropy" in signals.factors
    assert any("熵值" in reason for reason in signals.reasons)


def test_digit_heavy_domain_is_flagged() -> None:
    signals = screen_domain("example123456.com", brand_domains=[BRAND])
    assert "digit_heavy" in signals.factors


def test_hyphenated_brand_impostor_is_flagged() -> None:
    signals = screen_domain("example-secure.com", brand_domains=[BRAND])
    assert "hyphenated" in signals.factors
    assert "brand_in_label" in signals.factors
    assert any("品牌词" in reason for reason in signals.reasons)


def test_keyword_only_domain_gets_keyword_weight() -> None:
    signals = screen_domain(
        "best-finance.test", brand_domains=["other.com"], keywords=FINANCE_KEYWORDS
    )
    assert "keyword_in_label" in signals.factors
    assert signals.keyword == "finance"


def test_brand_in_label_takes_precedence_over_keyword() -> None:
    signals = screen_domain("example-bank.com", brand_domains=[BRAND], keywords=["bank"])
    assert "brand_in_label" in signals.factors
    assert "keyword_in_label" not in signals.factors


def test_score_is_capped_at_one_hundred() -> None:
    signals = screen_domain(
        "example-finance-123456789.example.xyz", brand_domains=[BRAND], keywords=FINANCE_KEYWORDS
    )
    assert signals.suspicion <= 100


def test_subdomain_of_brand_is_not_over_penalised() -> None:
    """官方子域（www.example.com）不应被当成仿冒。"""
    signals = screen_domain("www.example.com", brand_domains=[BRAND])
    assert signals.suspicion == 0


def test_signals_are_serialisable_and_explainable() -> None:
    signals = screen_domain("example-secure.xyz", brand_domains=[BRAND])
    payload = signals.as_dict()
    assert payload["band"] in {"low", "medium", "high", "critical"}
    assert isinstance(payload["reasons"], list)
    assert payload["suspicion"] == signals.suspicion


# ---------------------------------------------------------------------------
# 分档与批量
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0, "none"),
        (14, "none"),
        (15, "low"),
        (34, "low"),
        (35, "medium"),
        (59, "medium"),
        (60, "high"),
        (79, "high"),
        (80, "critical"),
        (100, "critical"),
    ],
)
def test_suspicion_band_boundaries(score: int, expected: str) -> None:
    assert suspicion_band(score) == expected


def test_detect_homoglyphs_deduplicates() -> None:
    hits = detect_homoglyphs("\u0430\u0430\u043e")
    assert len(hits) == 2


def test_detect_homoglyphs_empty_for_ascii() -> None:
    assert detect_homoglyphs("example.com") == ()


def test_screen_batch_sorts_by_suspicion_desc() -> None:
    results = screen_batch(
        ["example.xyz", "unrelatedsite.test", "example-secure.com"],
        brand_domains=[BRAND],
    )
    scores = [item.suspicion for item in results]
    assert scores == sorted(scores, reverse=True)
    assert results[0].domain == "example.xyz"


def test_screen_batch_applies_min_suspicion() -> None:
    results = screen_batch(
        ["example.xyz", "unrelated.test"], brand_domains=[BRAND], min_suspicion=50
    )
    assert all(item.suspicion >= 50 for item in results)
    assert "unrelated.test" not in {item.domain for item in results}


def test_screen_batch_handles_empty_input() -> None:
    assert screen_batch([], brand_domains=[BRAND]) == []


def test_brand_sld_in_ignores_exact_equality() -> None:
    assert brand_sld_in("example-secure", "example")
    assert brand_sld_in("ex", "example")  # 反向包含（候选比品牌词短）
    # 完全相等 = 品牌本尊，不算「包含」
    assert not brand_sld_in("example", "example")
    assert not brand_sld_in("", "example")
    assert not brand_sld_in("example", "")
