"""``app.utils.ssrf`` 的单元测试。

使用注入式解析器，全部用例离线可跑，无需真实 DNS。
"""

from __future__ import annotations

import dataclasses

import pytest
from app.core.config import Settings
from app.core.errors import InputError, SsrfBlockedError
from app.utils.ssrf import (
    ALWAYS_BLOCKED_NETWORKS,
    PRIVATE_EXTRA_NETWORKS,
    SsrfGuard,
    is_blocked_ip,
    parse_ip,
    resolve_host,
)
from app.utils.urls import normalize_url


def _public_resolver(ip: str):
    def resolver(_host: str) -> tuple[str, ...]:
        return (ip,)

    return resolver


def _failing_resolver(*_args: object, **_kwargs: object) -> tuple[str, ...]:
    raise OSError("dns down")


# ---------------------------------------------------------------------------
# IP 判定
# ---------------------------------------------------------------------------


def test_parse_ip_normalizes_ipv4_mapped_ipv6() -> None:
    parsed = parse_ip("::ffff:127.0.0.1")
    assert parsed is not None
    assert str(parsed) == "127.0.0.1"


def test_parse_ip_rejects_non_ip() -> None:
    assert parse_ip("example.com") is None
    assert parse_ip("") is None
    assert parse_ip("999.1.1.1") is None


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.5.5",
        "192.168.1.1",
        "169.254.169.254",  # 云元数据
        "100.64.0.1",  # CGNAT
        "0.0.0.0",
        "224.0.0.1",
        "240.0.0.1",
        "203.0.113.7",  # TEST-NET-3
        "::1",
        "::ffff:127.0.0.1",
        "fc00::1",
        "fe80::1",
        "ff02::1",
    ],
)
def test_blocked_ips(ip: str) -> None:
    assert is_blocked_ip(ip) is True


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700::1111"])
def test_public_ips_are_allowed(ip: str) -> None:
    assert is_blocked_ip(ip) is False


def test_non_ip_is_not_blocked_by_helper() -> None:
    assert is_blocked_ip("example.com") is False


def test_relaxing_private_flag_still_blocks_metadata_and_loopback() -> None:
    assert is_blocked_ip("169.254.169.254", block_private_networks=False) is True
    assert is_blocked_ip("127.0.0.1", block_private_networks=False) is True
    assert is_blocked_ip("10.0.0.1", block_private_networks=False) is False


def test_network_tables_are_consistent() -> None:
    assert len(ALWAYS_BLOCKED_NETWORKS) >= 10
    assert len(PRIVATE_EXTRA_NETWORKS) >= 5


# ---------------------------------------------------------------------------
# 解析器
# ---------------------------------------------------------------------------


def test_resolve_host_uses_injected_resolver() -> None:
    assert resolve_host("example.com", resolver=_public_resolver("1.2.3.4")) == ("1.2.3.4",)


# ---------------------------------------------------------------------------
# 裁决
# ---------------------------------------------------------------------------


@pytest.fixture()
def guard() -> SsrfGuard:
    return SsrfGuard(
        allowed_schemes=("http", "https"),
        allowed_ports=(80, 443),
        block_private_networks=True,
        resolver=_public_resolver("93.184.216.34"),
    )


def test_public_domain_is_allowed(guard: SsrfGuard) -> None:
    info, verdict = guard.check_url_string("https://example.com/")
    assert verdict.allowed is True
    assert verdict.resolved_ips == ("93.184.216.34",)
    assert info.host == "example.com"


def test_public_ip_literal_is_allowed(guard: SsrfGuard) -> None:
    _info, verdict = guard.check_url_string("http://93.184.216.34/")
    assert verdict.allowed is True
    assert verdict.resolved_ips == ("93.184.216.34",)


@pytest.mark.parametrize(
    "target",
    [
        "http://127.0.0.1/",
        "http://10.1.2.3/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
    ],
)
def test_private_ip_literals_are_blocked(guard: SsrfGuard, target: str) -> None:
    _info, verdict = guard.check_url_string(target)
    assert verdict.allowed is False
    assert verdict.reason


def test_domain_resolving_to_private_ip_is_blocked() -> None:
    blocking_guard = SsrfGuard(resolver=_public_resolver("10.0.0.5"))
    _info, verdict = blocking_guard.check_url_string("https://rebind.example/")
    assert verdict.allowed is False
    assert "受限网段" in verdict.reason


def test_non_whitelisted_port_is_blocked(guard: SsrfGuard) -> None:
    _info, verdict = guard.check_url_string("http://example.com:8080/")
    assert verdict.allowed is False
    assert "端口" in verdict.reason


def test_non_whitelisted_scheme_is_blocked(guard: SsrfGuard) -> None:
    info = normalize_url("https://example.com/")
    tampered = dataclasses.replace(info, scheme="ftp")
    verdict = guard.check(tampered)
    assert verdict.allowed is False
    assert "协议" in verdict.reason


def test_metadata_hostname_is_blocked(guard: SsrfGuard) -> None:
    _info, verdict = guard.check_url_string("http://metadata.google.internal/computeMetadata/")
    assert verdict.allowed is False
    assert "元数据" in verdict.reason


def test_provided_resolved_ips_bypass_internal_resolution() -> None:
    guard = SsrfGuard(resolver=_failing_resolver)
    info = normalize_url("https://example.com/")
    verdict = guard.check(info, resolved_ips=["93.184.216.34"])
    assert verdict.allowed is True
    assert verdict.resolved_ips == ("93.184.216.34",)


def test_dns_rebinding_is_caught_by_provided_ips() -> None:
    guard = SsrfGuard(resolver=_public_resolver("93.184.216.34"))
    info = normalize_url("https://rebind.example/")
    verdict = guard.check(info, resolved_ips=["127.0.0.1"])
    assert verdict.allowed is False


def test_empty_provided_ips_fails_closed() -> None:
    guard = SsrfGuard(resolver=_public_resolver("93.184.216.34"))
    info = normalize_url("https://example.com/")
    assert guard.check(info, resolved_ips=[]).allowed is False


def test_resolve_failure_blocks_by_default() -> None:
    guard = SsrfGuard(resolver=_failing_resolver)
    info = normalize_url("https://unresolvable.example/")
    with pytest.raises(SsrfBlockedError) as excinfo:
        guard.assert_allowed(info)
    assert excinfo.value.code.value == "blocked_ssrf"
    assert excinfo.value.detail["host"] == "unresolvable.example"
    # 解析失败有独立原因标记：上层据此区分「域名没解析」与「命中受限网段」。
    assert excinfo.value.detail["reason"] == "dns_resolve_failed"
    # 公网可见文案里不允许出现目标主机名
    assert "unresolvable.example" not in excinfo.value.to_dict()["message"]


def test_resolve_failure_can_be_relaxed() -> None:
    guard = SsrfGuard(resolver=_failing_resolver, on_resolve_error="allow")
    info = normalize_url("https://unresolvable.example/")
    verdict = guard.check(info)
    assert verdict.allowed is True


def test_assert_allowed_returns_verdict_when_ok(guard: SsrfGuard) -> None:
    info = normalize_url("https://example.com/")
    verdict = guard.assert_allowed(info)
    assert verdict.allowed is True


def test_assert_allowed_raises_for_private_target(guard: SsrfGuard) -> None:
    info = normalize_url("http://127.0.0.1/")
    with pytest.raises(SsrfBlockedError):
        guard.assert_allowed(info)


def test_verdict_dict_is_safe_to_expose(guard: SsrfGuard) -> None:
    _info, verdict = guard.check_url_string("http://10.0.0.1/")
    payload = verdict.to_dict()
    assert payload["allowed"] is False
    assert "10.0.0.1" not in str(payload)


# ---------------------------------------------------------------------------
# 配置注入与校验
# ---------------------------------------------------------------------------


def test_guard_from_settings_uses_ssrf_section() -> None:
    settings = Settings(_env_file=None)
    guard = SsrfGuard.from_settings(settings, resolver=_public_resolver("1.2.3.4"))
    assert guard.allowed_ports == frozenset({80, 443})
    assert guard.block_private_networks is True


def test_guard_from_settings_allows_overrides() -> None:
    settings = Settings(_env_file=None)
    guard = SsrfGuard.from_settings(settings, allowed_ports=(8080,))
    assert guard.allowed_ports == frozenset(
        {
            8080,
        }
    )


@pytest.mark.parametrize(
    ("schemes", "ports", "policy"),
    [((), (80,), "block"), (("http",), (), "block"), (("http",), (80,), "maybe")],
)
def test_guard_rejects_invalid_configuration(
    schemes: tuple[str, ...], ports: tuple[int, ...], policy: str
) -> None:
    with pytest.raises(InputError):
        SsrfGuard(allowed_schemes=schemes, allowed_ports=ports, on_resolve_error=policy)
