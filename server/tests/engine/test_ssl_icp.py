"""``app.engine.analyzers.ssl_icp`` 的单元测试。

核心契约：**「查不到」绝不等于「违规」**——未检查 / 不可达 / 服务不可用时，
不得产出任何指控性结论与风险分。
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx
import pytest
import respx
from app.core.errors import CapabilityUnavailableError, UpstreamError
from app.engine.analyzers.ssl_icp import (
    FREE_CA_MARKERS,
    HttpIcpProvider,
    IcpRecord,
    NullIcpProvider,
    TlsInfo,
    analyze_icp,
    analyze_tls,
    parse_icp_payload,
)

NOW = datetime(2026, 10, 20, 12, 0, 0, tzinfo=UTC)


def tls(
    *,
    host: str = "fake.example",
    issuer: str = "C=US, O=DigiCert Inc, CN=DigiCert TLS RSA SHA256 2020 CA1",
    organization: str = "Fake Holdings Ltd",
    days_to_expiry: int = 200,
    san: tuple[str, ...] = ("fake.example",),
    self_signed: bool = False,
    error: str = "",
) -> TlsInfo:
    return TlsInfo(
        host=host,
        issuer=issuer,
        subject=f"CN={host}",
        organization=organization,
        not_before=NOW - timedelta(days=30),
        not_after=NOW + timedelta(days=days_to_expiry),
        san_domains=san,
        is_self_signed=self_signed,
        protocol="TLSv1.3",
        error=error,
    )


# ---------------------------------------------------------------------------
# 未检查 / 不可达
# ---------------------------------------------------------------------------


def test_none_info_reports_not_checked_without_score() -> None:
    signals = analyze_tls(None)
    assert signals.checked is False
    assert signals.score == 0
    assert signals.reasons == ()


def test_unreachable_host_is_not_accused() -> None:
    """握手失败只能报「不可达」，绝不能推断为伪造证书。"""
    signals = analyze_tls(tls(error="ConnectionRefusedError: refused"))
    assert signals.checked is True
    assert signals.reachable is False
    assert signals.score == 0
    assert signals.self_signed is False
    assert any("握手失败" in reason for reason in signals.reasons)


# ---------------------------------------------------------------------------
# 正常证书
# ---------------------------------------------------------------------------


def test_healthy_certificate_scores_low() -> None:
    signals = analyze_tls(tls(), expected_domains=["fake.example"], now=NOW)
    assert signals.reachable is True
    assert signals.host_covered is True
    assert signals.self_signed is False
    assert signals.expired is False
    assert signals.days_to_expiry == 200
    # 有组织信息 → 无 OV 缺失扣分
    assert signals.organization_missing is False


def test_certificate_covering_brand_parent_is_ok() -> None:
    signals = analyze_tls(
        tls(host="login.example.com", san=("*.example.com",)),
        expected_domains=["example.com"],
        now=NOW,
    )
    assert signals.host_covered is True


def test_no_expected_domains_means_no_judgement() -> None:
    signals = analyze_tls(tls(host="anything.test", san=("anything.test",)), now=NOW)
    assert signals.host_covered is True


# ---------------------------------------------------------------------------
# 异常证书
# ---------------------------------------------------------------------------


def test_self_signed_certificate_is_penalised() -> None:
    signals = analyze_tls(tls(self_signed=True), now=NOW)
    assert signals.self_signed is True
    assert signals.score >= 30
    assert any("自签名" in reason for reason in signals.reasons)


def test_expired_certificate_is_penalised() -> None:
    signals = analyze_tls(tls(days_to_expiry=-1), now=NOW)
    assert signals.expired is True
    assert any("已过期" in reason for reason in signals.reasons)


def test_soon_expiring_certificate_is_a_weak_signal() -> None:
    signals = analyze_tls(tls(days_to_expiry=5), now=NOW)
    assert signals.expired is False
    assert 0 < signals.score < 30
    assert any("天后过期" in reason for reason in signals.reasons)


def test_domain_mismatch_is_penalised() -> None:
    signals = analyze_tls(
        tls(host="unrelated.test", san=("unrelated.test",)),
        expected_domains=["example.com"],
        now=NOW,
    )
    assert signals.host_covered is False
    assert signals.score >= 25
    assert any("不匹配" in reason for reason in signals.reasons)


def test_free_ca_is_only_a_weak_signal() -> None:
    signals = analyze_tls(tls(issuer="C=US, O=Let's Encrypt, CN=R3"), now=NOW)
    assert signals.free_ca is True
    assert signals.score <= 20
    assert any("弱信号" in reason for reason in signals.reasons)


def test_organization_missing_is_flagged() -> None:
    signals = analyze_tls(tls(organization=""), now=NOW)
    assert signals.organization_missing is True
    assert any("组织信息" in reason for reason in signals.reasons)


def test_free_ca_plus_missing_org_does_not_double_count() -> None:
    """免费 CA 通常本来就没有组织信息，不应叠加两个扣分。"""
    signals = analyze_tls(tls(issuer="Let's Encrypt R3", organization=""), now=NOW)
    assert signals.organization_missing is True
    assert not any("组织信息" in reason for reason in signals.reasons)


def test_naive_not_after_is_treated_as_utc() -> None:
    naive = TlsInfo(host="x.test", not_after=(NOW + timedelta(days=10)).replace(tzinfo=None))
    signals = analyze_tls(naive, now=NOW)
    assert signals.days_to_expiry == 10


def test_tls_signals_are_serialisable() -> None:
    payload = analyze_tls(tls(self_signed=True), now=NOW).summary()
    assert payload["self_signed"] is True
    assert isinstance(payload["reasons"], list)


def test_free_ca_markers_include_letsencrypt() -> None:
    assert any("encrypt" in marker for marker in FREE_CA_MARKERS)


# ---------------------------------------------------------------------------
# ICP
# ---------------------------------------------------------------------------


def test_unchecked_icp_produces_no_score() -> None:
    signals = analyze_icp(None, checked=False)
    assert signals.checked is False
    assert signals.score == 0


def test_missing_record_is_flagged() -> None:
    signals = analyze_icp(None, checked=True)
    assert signals.checked is True
    assert signals.has_record is False
    assert signals.score > 0
    assert any("未查询到" in reason for reason in signals.reasons)


def test_present_record_is_clean() -> None:
    signals = analyze_icp(
        IcpRecord(domain="example.com", license_no="京ICP备12345678号"), checked=True
    )
    assert signals.has_record is True
    assert signals.score == 0
    assert signals.license_no == "京ICP备12345678号"


async def test_null_provider_raises_capability_unavailable() -> None:
    with pytest.raises(CapabilityUnavailableError):
        await NullIcpProvider().lookup("example.com")


@pytest.mark.parametrize(
    "payload",
    [
        {"data": {"license_no": "京ICP备1号", "entity": "某公司"}},
        {"data": [{"icp_no": "沪ICP备2号", "unit": "另一公司"}]},
        {"icp": "粤ICP备3号", "company": "第三公司"},
    ],
)
def test_parse_icp_payload_handles_common_shapes(payload: dict) -> None:
    record = parse_icp_payload("example.com", payload)
    assert record is not None
    assert record.license_no
    assert record.entity


def test_parse_icp_payload_returns_none_for_empty() -> None:
    assert parse_icp_payload("example.com", {}) is None
    assert parse_icp_payload("example.com", {"data": []}) is None
    assert parse_icp_payload("example.com", "not a dict") is None


# ---------------------------------------------------------------------------
# HTTP ICP provider
# ---------------------------------------------------------------------------


@respx.mock
async def test_http_icp_provider_parses_response() -> None:
    respx.get("https://icp.api.test/query").mock(
        return_value=httpx.Response(
            200, json={"data": {"license_no": "京ICP备999号", "entity": "测试公司"}}
        )
    )
    async with httpx.AsyncClient() as client:
        provider = HttpIcpProvider(endpoint="https://icp.api.test/query", client=client)
        record = await provider.lookup("example.com")

    assert record is not None
    assert record.entity == "测试公司"


@respx.mock
async def test_http_icp_provider_sends_api_key_header() -> None:
    route = respx.get("https://icp.api.test/query").mock(
        return_value=httpx.Response(200, json={"data": {"license_no": "x"}})
    )
    async with httpx.AsyncClient() as client:
        provider = HttpIcpProvider(
            endpoint="https://icp.api.test/query", api_key="secret-token", client=client
        )
        await provider.lookup("example.com")

    assert route.calls[0].request.headers["authorization"] == "Bearer secret-token"


@respx.mock
async def test_http_icp_provider_normalises_errors() -> None:
    respx.get("https://icp.api.test/query").mock(return_value=httpx.Response(503))
    async with httpx.AsyncClient() as client:
        provider = HttpIcpProvider(endpoint="https://icp.api.test/query", client=client)
        with pytest.raises(UpstreamError):
            await provider.lookup("example.com")


@respx.mock
async def test_http_icp_provider_normalises_non_json() -> None:
    respx.get("https://icp.api.test/query").mock(
        return_value=httpx.Response(200, text="<html>oops</html>")
    )
    async with httpx.AsyncClient() as client:
        provider = HttpIcpProvider(endpoint="https://icp.api.test/query", client=client)
        with pytest.raises(UpstreamError):
            await provider.lookup("example.com")


def test_http_icp_provider_requires_endpoint() -> None:
    with pytest.raises(ValueError):
        HttpIcpProvider(endpoint="")
