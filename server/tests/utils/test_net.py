"""客户端地址解析测试（X-Forwarded-For 防伪造）。"""

from __future__ import annotations

import pytest
from app.utils.net import parse_trusted_proxies, resolve_client_host


def test_parse_trusted_proxies_accepts_ip_and_cidr() -> None:
    networks = parse_trusted_proxies("127.0.0.1, 10.0.0.0/8,::1")

    assert len(networks) == 3


def test_parse_trusted_proxies_rejects_invalid_entry() -> None:
    with pytest.raises(ValueError, match="非法受信代理地址"):
        parse_trusted_proxies("127.0.0.1,not-an-ip")


def test_untrusted_peer_ignores_forwarded_header() -> None:
    """直连对端不可信时，X-Forwarded-For 完全不可采信。"""
    networks = parse_trusted_proxies("10.0.0.1")

    assert resolve_client_host("203.0.113.9", "1.2.3.4", networks) == "203.0.113.9"


def test_empty_trusted_proxies_ignores_forwarded_header() -> None:
    assert resolve_client_host("203.0.113.9", "1.2.3.4", ()) == "203.0.113.9"


def test_trusted_peer_picks_rightmost_untrusted_address() -> None:
    """代理链从左到右追加；最右侧才是最近一跳写入的地址。"""
    networks = parse_trusted_proxies("10.0.0.0/8")
    forwarded = "198.51.100.7, 203.0.113.5, 10.0.0.3"

    assert resolve_client_host("10.0.0.2", forwarded, networks) == "203.0.113.5"


def test_trusted_peer_uses_x_real_ip_value() -> None:
    networks = parse_trusted_proxies("127.0.0.1")

    assert resolve_client_host("127.0.0.1", "203.0.113.5", networks) == "203.0.113.5"


def test_all_hops_trusted_falls_back_to_leftmost() -> None:
    networks = parse_trusted_proxies("10.0.0.0/8")

    assert resolve_client_host("10.0.0.2", "10.0.0.9, 10.0.0.8", networks) == "10.0.0.9"


def test_invalid_forwarded_values_are_skipped() -> None:
    networks = parse_trusted_proxies("10.0.0.0/8")

    assert (
        resolve_client_host("10.0.0.2", "not-an-ip, 203.0.113.5, 10.0.0.3", networks)
        == "203.0.113.5"
    )


def test_ipv4_mapped_ipv6_is_normalized() -> None:
    networks = parse_trusted_proxies("127.0.0.1")

    assert resolve_client_host("127.0.0.1", "::ffff:203.0.113.5", networks) == "203.0.113.5"
