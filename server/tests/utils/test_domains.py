"""``app.utils.domains`` 的单元测试。"""

from __future__ import annotations

import pytest
from app.core.errors import InputError
from app.utils.domains import (
    MULTI_PART_SUFFIXES,
    contains_mixed_script,
    idna_decode,
    idna_encode,
    is_ip_address,
    is_punycode_host,
    is_valid_domain,
    is_valid_hostname,
    normalize_host,
    parent_domains,
    registrable_domain,
    script_of,
    scripts_in,
)

# ---------------------------------------------------------------------------
# IP 识别
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("1.2.3.4", (True, 4)),
        ("0.0.0.0", (True, 4)),
        ("::1", (True, 6)),
        ("[::1]", (True, 6)),
        ("2001:db8::1", (True, 6)),
        ("example.com", (False, None)),
        ("1.2.3.4.5", (False, None)),
        ("", (False, None)),
    ],
)
def test_is_ip_address(host: str, expected: tuple[bool, int | None]) -> None:
    assert is_ip_address(host) == expected


# ---------------------------------------------------------------------------
# 合法性
# ---------------------------------------------------------------------------


def test_valid_hostnames() -> None:
    for host in ("example.com", "a.b.c.example.com", "localhost", "xn--bcher-kva.example"):
        assert is_valid_hostname(host), host


def test_invalid_hostnames() -> None:
    long_label = "a" * 64
    too_long = ".".join(["a" * 60] * 5)
    for host in ("", "-bad.com", "bad-.com", "a..b", "bad_char.com", f"{long_label}.com", too_long):
        assert not is_valid_hostname(host), host


def test_is_valid_domain_requires_real_tld() -> None:
    assert is_valid_domain("example.com")
    assert is_valid_domain("sub.example.co.uk")
    assert not is_valid_domain("localhost")
    assert not is_valid_domain("1.2.3.4")
    assert not is_valid_domain("example.c")
    assert not is_valid_domain("example.123")


# ---------------------------------------------------------------------------
# IDNA
# ---------------------------------------------------------------------------


def test_idna_encode_lowercases_and_punycodes() -> None:
    assert idna_encode("Example.COM") == "example.com"
    assert idna_encode("bücher.example") == "xn--bcher-kva.example"


def test_idna_encode_rejects_empty() -> None:
    with pytest.raises(InputError):
        idna_encode("   ")


def test_idna_round_trip() -> None:
    assert idna_decode("xn--bcher-kva.example") == "bücher.example"


def test_idna_decode_falls_back_on_garbage() -> None:
    assert idna_decode("example.com") == "example.com"


def test_is_punycode_host() -> None:
    assert is_punycode_host("xn--bcher-kva.example")
    assert is_punycode_host("a.xn--80ak6aa92e.com")
    assert not is_punycode_host("example.com")


# ---------------------------------------------------------------------------
# 可注册域
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("example.com", "example.com"),
        ("a.b.example.com", "example.com"),
        ("example.co.uk", "example.co.uk"),
        ("www.example.co.uk", "example.co.uk"),
        ("login.sso.example.com.cn", "example.com.cn"),
        ("deep.sub.example.co.jp", "example.co.jp"),
        ("1.2.3.4", "1.2.3.4"),
        ("::1", "::1"),
        ("localhost", "localhost"),
    ],
)
def test_registrable_domain(host: str, expected: str) -> None:
    assert registrable_domain(host) == expected


def test_registrable_domain_supports_extra_suffixes() -> None:
    # 不注入额外后缀时退化为「最后两段」
    assert registrable_domain("a.b.example.internal") == "example.internal"
    # 把 "internal" 当作单段公共后缀
    assert (
        registrable_domain("a.example.internal", extra_suffixes=["internal"]) == "example.internal"
    )
    # 把 "example.internal" 当作两段公共后缀
    assert (
        registrable_domain("a.b.example.internal", extra_suffixes=["example.internal"])
        == "b.example.internal"
    )


def test_multi_part_suffix_table_is_non_trivial() -> None:
    assert "co.uk" in MULTI_PART_SUFFIXES
    assert "com.cn" in MULTI_PART_SUFFIXES
    assert len(MULTI_PART_SUFFIXES) > 20


def test_parent_domains_chain() -> None:
    assert parent_domains("a.b.example.com") == ("b.example.com", "example.com")
    assert parent_domains("example.com") == ()
    assert parent_domains("") == ()


# ---------------------------------------------------------------------------
# 文字系统与同形异义字
# ---------------------------------------------------------------------------


def test_script_of_classifies_letters() -> None:
    assert script_of("a") == "LATIN"
    assert script_of("\u0430") == "CYRILLIC"  # 西里尔字母 а
    assert script_of("\u03b1") == "GREEK"  # 希腊字母 α
    assert script_of("汉") == "CJK"
    assert script_of("1") is None
    assert script_of("-") is None


def test_contains_mixed_script_detects_homoglyph_attack() -> None:
    # 用西里尔字母 а(U+0430) 冒充拉丁 a
    assert contains_mixed_script("apple.com") is False
    assert contains_mixed_script("\u0430pple.com") is True
    assert contains_mixed_script("p\u0430ypal.com") is True


def test_scripts_in_returns_all_scripts() -> None:
    assert scripts_in("abc123") == frozenset({"LATIN"})
    assert scripts_in("\u0430a") == frozenset({"CYRILLIC", "LATIN"})
    assert scripts_in("123-") == frozenset()


# ---------------------------------------------------------------------------
# normalize_host
# ---------------------------------------------------------------------------


def test_normalize_host_happy_paths() -> None:
    assert normalize_host("Example.COM.") == "example.com"
    assert normalize_host("  1.2.3.4  ") == "1.2.3.4"
    assert normalize_host("[::1]") == "::1"
    assert normalize_host("bücher.example") == "xn--bcher-kva.example"


@pytest.mark.parametrize("bad", ["", "   ", "a..b", "bad_char.com", "ex%41mple.com"])
def test_normalize_host_rejects_invalid(bad: str) -> None:
    with pytest.raises(InputError):
        normalize_host(bad)
