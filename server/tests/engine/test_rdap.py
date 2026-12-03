"""RDAP 注册信息解析、缓存与流水线集成测试（全程离线）。"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from app.core.errors import UpstreamRejectedError
from app.engine.analyzers.rdap import (
    HttpRdapProvider,
    RdapRecord,
    RdapSignals,
    analyze_rdap,
    parse_rdap,
)
from app.engine.contracts import Verdict
from app.engine.crawler.fetcher import FetchResult
from app.engine.pipeline import EngineAssessor
from app.engine.scoring import ScoreInput, score
from app.services.lists import ListSnapshot, StaticListRepository
from app.utils.urls import normalize_url

RDAP_JSON = """
{
  "objectClassName": "domain",
  "ldhName": "evil-login.top",
  "status": ["active"],
  "events": [
    {"eventAction": "registration", "eventDate": "2026-11-20T00:00:00Z"},
    {"eventAction": "expiration", "eventDate": "2027-11-20T00:00:00Z"}
  ],
  "entities": [
    {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]]}
  ],
  "nameservers": [{"ldhName": "NS1.EXAMPLE.TOP"}, {"ldhName": "ns2.example.top"}]
}
"""


class FakeFetcher:
    name = "fake"

    def __init__(self, payload: str = RDAP_JSON, *, error: Exception | None = None) -> None:
        self._payload = payload
        self._error = error
        self.calls: list[str] = []

    async def fetch(self, url: str, *, respect_robots: bool | None = None) -> FetchResult:
        self.calls.append(url)
        if self._error is not None:
            raise self._error
        return FetchResult(
            requested_url=url,
            final_url=url,
            status_code=200,
            content_type="application/rdap+json",
            text=self._payload,
            headers={"content-type": "application/rdap+json"},
            hops=0,
            elapsed_ms=3.0,
            truncated=False,
        )


class FakeRdap:
    name = "fake-rdap"

    def __init__(self, record: RdapRecord | None) -> None:
        self._record = record
        self.calls: list[str] = []

    async def lookup(self, domain: str) -> RdapRecord | None:
        self.calls.append(domain)
        return self._record


def test_parse_rdap_extracts_registration_and_registrar() -> None:
    record = parse_rdap(RDAP_JSON, domain="evil-login.top")

    assert record.domain == "evil-login.top"
    assert record.registration == datetime(2026, 11, 20)
    assert record.registrar == "Example Registrar"
    assert record.nameservers == ("ns1.example.top", "ns2.example.top")
    assert record.statuses == ("active",)


@pytest.mark.parametrize(
    ("days", "expected_score"),
    [(10, 70), (60, 45), (200, 20), (800, 0)],
)
def test_analyze_rdap_age_thresholds(days: int, expected_score: int) -> None:
    now = datetime(2026, 12, 3)
    record = RdapRecord(domain="evil-login.top", registration=now - timedelta(days=days))

    signals = analyze_rdap(record, now=now)

    assert signals.checked is True
    assert signals.age_days == days
    assert signals.score == expected_score
    assert signals.reasons


def test_analyze_rdap_without_registration_is_neutral() -> None:
    signals = analyze_rdap(RdapRecord(domain="evil-login.top"))

    assert signals.checked is True
    assert signals.age_days is None
    assert signals.score == 0
    assert any("未返回注册时间" in reason for reason in signals.reasons)


async def test_http_provider_parses_and_caches() -> None:
    fetcher = FakeFetcher()
    provider = HttpRdapProvider(fetcher=fetcher)

    first = await provider.lookup("evil-login.top")
    second = await provider.lookup("evil-login.top")

    assert first is not None
    assert first.domain == "evil-login.top"
    assert second is first
    assert len(fetcher.calls) == 1
    assert "evil-login.top" in fetcher.calls[0]


async def test_http_provider_treats_404_as_no_record() -> None:
    fetcher = FakeFetcher(error=UpstreamRejectedError("not found", detail={"status_code": 404}))
    provider = HttpRdapProvider(fetcher=fetcher)

    assert await provider.lookup("not-registered.top") is None


def test_rdap_factor_is_explainable_and_additive() -> None:
    signals = RdapSignals(
        checked=True,
        age_days=10,
        score=70,
        reasons=("域名注册不足 30 天，属于新注册域名",),
    )

    result = score(ScoreInput(rdap_signals=signals))

    assert result.score == 14
    assert "rdap" in result.covered_layers
    assert any(factor.name == "rdap" for factor in result.factors)
    assert sum(factor.weight for factor in result.factors) == result.score


def _snapshot() -> ListSnapshot:
    return ListSnapshot(
        protected_domains=frozenset({"example-bank.com"}),
        brand_labels=frozenset({"示例银行"}),
        brand_keywords=frozenset({"示例银行"}),
    )


async def test_deep_path_uses_rdap_and_live_path_skips_it() -> None:
    record = RdapRecord(
        domain="evil-login.top",
        registration=datetime.now(UTC).replace(tzinfo=None) - timedelta(days=10),
    )
    provider = FakeRdap(record)
    assessor = EngineAssessor(
        lists=StaticListRepository(_snapshot()),
        rdap=provider,
    )

    live = await assessor.assess(normalize_url("https://evil-login.top/login"), protection_level=2)
    assert "rdap_whois" in live.skipped_capabilities
    assert provider.calls == []

    deep = await assessor.assess(
        normalize_url("https://evil-login.top/login"),
        protection_level=2,
        allow_llm=True,
    )
    assert "rdap_whois" in deep.executed_capabilities
    assert deep.factors["rdap"]["age_days"] == 10
    assert deep.score >= 14
    assert deep.verdict is not Verdict.INDETERMINATE


async def test_missing_rdap_provider_is_visible() -> None:
    assessor = EngineAssessor(lists=StaticListRepository(_snapshot()))

    result = await assessor.assess(
        normalize_url("https://evil-login.top/login"),
        protection_level=2,
        allow_llm=True,
    )

    assert "rdap_whois" in result.skipped_capabilities
    assert any("RDAP" in reason for reason in result.reasons)
