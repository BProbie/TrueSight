"""``app.utils.urls`` 的单元测试。

这里覆盖的是「防开放重定向 / 防 SSRF 绕过」的结构性关卡，
每一条拒绝用例都对应一种真实存在的绕过手法。
"""

from __future__ import annotations

import dataclasses

import pytest
from app.core.errors import InputError
from app.utils.urls import (
    DEFAULT_PORTS,
    UrlInfo,
    host_in_set,
    is_subdomain_of,
    normalize_url,
    same_registrable_domain,
)

# ---------------------------------------------------------------------------
# 正常规范化
# ---------------------------------------------------------------------------


def test_normalize_full_url() -> None:
    info = normalize_url("https://Example.COM/Path?q=1#frag")
    assert info.scheme == "https"
    assert info.host == "example.com"
    assert info.path == "/Path"
    assert info.query == "q=1"
    assert info.fragment == "frag"
    assert info.port is None
    assert info.effective_port == 443
    assert info.registrable_domain == "example.com"
    assert info.is_ip is False
    assert info.is_default_port is True
    assert info.origin == "https://example.com:443"


def test_normalize_defaults_scheme_and_path() -> None:
    info = normalize_url("example.com")
    assert info.scheme == "https"
    assert info.path == "/"
    assert info.effective_port == DEFAULT_PORTS["https"]


def test_normalize_honours_http_default_port() -> None:
    info = normalize_url("http://example.com/x")
    assert info.scheme == "http"
    assert info.effective_port == 80
    assert info.is_default_port is True


def test_normalize_host_port_and_path() -> None:
    info = normalize_url("example.com:8080/deep/path")
    assert info.scheme == "https"
    assert info.port == 8080
    assert info.effective_port == 8080
    assert info.is_default_port is False
    assert info.path == "/deep/path"


def test_normalize_scheme_relative_url() -> None:
    info = normalize_url("//evil.example/x")
    assert info.scheme == "https"
    assert info.host == "evil.example"


def test_normalize_strips_surrounding_whitespace() -> None:
    assert normalize_url("  https://example.com/  ").host == "example.com"


def test_normalize_unicode_host_becomes_punycode() -> None:
    info = normalize_url("http://bücher.example/")
    assert info.host == "xn--bcher-kva.example"
    assert info.host_unicode == "bücher.example"
    assert info.is_punycode is True


def test_normalize_ipv6_literal() -> None:
    info = normalize_url("http://[::1]:8080/x")
    assert info.host == "::1"
    assert info.is_ip is True
    assert info.ip_version == 6
    assert info.effective_port == 8080


def test_normalize_ipv4_literal() -> None:
    info = normalize_url("http://93.184.216.34/")
    assert info.host == "93.184.216.34"
    assert info.is_ip is True
    assert info.ip_version == 4


def test_normalize_trailing_dot_host() -> None:
    assert normalize_url("https://example.com./x").host == "example.com"


# ---------------------------------------------------------------------------
# 拒绝用例（每一条都是一种绕过手法）
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "   ",
        "javascript:alert(1)",
        "data:text/html,<h1>x</h1>",
        "ftp://example.com/x",
        "file:///etc/passwd",
        "http://user:pass@example.com/",
        "http://example.com\\@evil.example/",  # 反斜杠混淆
        "http://exa mple.com/",  # 原始空白
        "http://example.com/\nSet-Cookie: x",  # 控制字符注入
        "http://ex%41mple.com/",  # 主机名百分号编码
        "http:///no-host",
        "https://example.com:99999/",
        "https://example.com:abc/",
    ],
)
def test_normalize_rejects_dangerous_inputs(bad: str) -> None:
    with pytest.raises(InputError):
        normalize_url(bad)


def test_normalize_rejects_overlong_url() -> None:
    with pytest.raises(InputError):
        normalize_url("https://example.com/" + "a" * 5000)


def test_normalize_allows_custom_scheme_whitelist() -> None:
    info = normalize_url("ftp://example.com/x", allowed_schemes=("ftp",))
    assert info.scheme == "ftp"


def test_normalize_honours_custom_default_scheme() -> None:
    assert normalize_url("example.com", default_scheme="http").scheme == "http"


# ---------------------------------------------------------------------------
# 规范化输出与比较
# ---------------------------------------------------------------------------


def test_canonical_omits_default_port_and_query_by_default() -> None:
    info = normalize_url("https://example.com/a/b?x=1#f")
    assert info.canonical() == "https://example.com/a/b"
    assert info.canonical(include_query=True) == "https://example.com/a/b?x=1"


def test_canonical_keeps_non_default_port() -> None:
    assert normalize_url("https://example.com:8443/a").canonical() == "https://example.com:8443/a"


def test_same_registrable_domain() -> None:
    assert same_registrable_domain(
        normalize_url("https://a.example.com/"), normalize_url("https://b.example.com/")
    )
    assert not same_registrable_domain(
        normalize_url("https://a.example.com/"), normalize_url("https://a.example.net/")
    )


def test_is_subdomain_of() -> None:
    parent = normalize_url("https://example.com/")
    assert is_subdomain_of(normalize_url("https://a.b.example.com/"), parent)
    assert is_subdomain_of(parent, parent)
    assert not is_subdomain_of(normalize_url("https://evil-example.com/"), parent)
    assert not is_subdomain_of("example.com", "other.com")


def test_host_in_set_matches_exact_and_subdomain_only() -> None:
    allowed = {"example.com", "trusted.org"}
    assert host_in_set("example.com", allowed)
    assert host_in_set("a.example.com", allowed)
    assert not host_in_set("evil-example.com", allowed)
    assert not host_in_set("example.com.evil.net", allowed)


def test_url_info_is_frozen() -> None:
    info: UrlInfo = normalize_url("https://example.com/")
    with pytest.raises(dataclasses.FrozenInstanceError):
        info.host = "mutated"  # type: ignore[misc]
