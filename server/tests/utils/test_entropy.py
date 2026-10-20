"""``app.utils.entropy`` 的单元测试。"""

from __future__ import annotations

import math

import pytest
from app.utils.entropy import (
    char_distribution,
    digit_ratio,
    hyphen_ratio,
    normalized_entropy,
    shannon_entropy,
)


def test_shannon_entropy_degenerate_inputs() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("a") == 0.0
    assert shannon_entropy("aaaaaaa") == 0.0


def test_shannon_entropy_known_values() -> None:
    assert shannon_entropy("ab") == pytest.approx(1.0)
    assert shannon_entropy("abcd") == pytest.approx(2.0)
    assert shannon_entropy("aabb") == pytest.approx(1.0)
    assert shannon_entropy("abcd" * 2) == pytest.approx(2.0)


def test_normalized_entropy_bounds() -> None:
    assert normalized_entropy("") == 0.0
    assert normalized_entropy("a") == 0.0
    assert normalized_entropy("aaaa") == 0.0
    assert normalized_entropy("abcd") == pytest.approx(1.0)
    assert normalized_entropy("aabb") == pytest.approx(0.5)


def test_normalized_entropy_is_never_above_one() -> None:
    for text in ("a", "ab", "abc", "abcdefghij", "aaaaaaaaab"):
        assert 0.0 <= normalized_entropy(text) <= 1.0


def test_normalized_entropy_discriminates_brand_from_dga() -> None:
    brand_like = "example"
    dga_like = "x7k2q9z1m4"
    assert normalized_entropy(dga_like) > normalized_entropy(brand_like)


def test_char_distribution_is_deterministic_and_sorted() -> None:
    distribution = char_distribution("banana")
    assert list(distribution) == sorted(distribution)
    assert distribution == {"a": 3, "b": 1, "n": 2}
    assert sum(distribution.values()) == len("banana")


def test_digit_and_hyphen_ratios() -> None:
    assert digit_ratio("") == 0.0
    assert digit_ratio("abcd") == 0.0
    assert digit_ratio("a1b2") == pytest.approx(0.5)
    assert hyphen_ratio("a-b-c") == pytest.approx(2 / 5)
    assert hyphen_ratio("") == 0.0


def test_entropy_of_uniform_alphabet_matches_log2() -> None:
    text = "abcdefgh"
    assert shannon_entropy(text) == pytest.approx(math.log2(8))
