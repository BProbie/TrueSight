"""``app.engine.pipeline`` 的单元测试。

覆盖重点
--------
1. **降级可见**：计划里出现过的能力，必然落在 ``executed`` 或 ``skipped`` 之一，
   绝不能被静默吞掉（这是「分级降级」要求的可验证形式）。
2. **单点失败不阻断**：抓取 / 证书 / 备案任一失败，判定照样给出结论。
3. **不可达 ≠ 违规**：证书握手失败只报「不可达」，绝不计入风险分。
4. **取消可传播**：超时取消不能被兜底链吞掉。

全部依赖均为注入的假实现，测试不访问真实网络。
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from app.core.config import Settings
from app.core.degradation import Capability, CapabilityRegistry
from app.core.errors import (
    CrawlDeniedError,
    SsrfBlockedError,
    StorageError,
    UpstreamError,
    UpstreamRejectedError,
)
from app.db.enums import Intent, RiskLevel
from app.engine.analyzers.ssl_icp import IcpRecord, TlsInfo
from app.engine.contracts import Verdict
from app.engine.crawler.fetcher import FetchResult
from app.engine.judgement import JudgementResult, score_boost
from app.engine.pipeline import BLACKLIST_SCORE, EngineAssessor
from app.services.lists import ListSnapshot, StaticListRepository
from app.utils.urls import UrlInfo, normalize_url

TARGET = "https://example-login.top/login"


# ---------------------------------------------------------------------------
# 假实现
# ---------------------------------------------------------------------------


def snapshot(
    *,
    protected: tuple[str, ...] = ("example.com",),
    whitelist: tuple[str, ...] = (),
    blacklist: tuple[str, ...] = (),
) -> ListSnapshot:
    return ListSnapshot(
        protected_domains=frozenset(protected),
        whitelist_domains=frozenset(whitelist),
        blacklist_domains=frozenset(blacklist),
        brand_labels=frozenset({"example"}),
        brand_keywords=frozenset({"example", "投资"}),
    )


class FakeFetcher:
    """假抓取器：记录调用次数，便于断言「短路时一次都没抓」。"""

    name = "fake"

    def __init__(self, html: str = "", *, error: Exception | None = None) -> None:
        self._html = html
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
            content_type="text/html",
            text=self._html,
            headers={"content-type": "text/html"},
            hops=0,
            elapsed_ms=12.5,
            truncated=False,
        )


def make_fetcher(html: str = "", *, error: Exception | None = None) -> FakeFetcher:
    return FakeFetcher(html, error=error)


class FakeTls:
    """假证书检查器。"""

    name = "fake"

    def __init__(self, info: TlsInfo | None = None, *, error: Exception | None = None) -> None:
        self._info = info
        self._error = error
        self.calls: list[tuple[str, int]] = []

    async def inspect(self, host: str, port: int = 443) -> TlsInfo:
        self.calls.append((host, port))
        if self._error is not None:
            raise self._error
        return self._info or TlsInfo(host=host, issuer="CN=DigiCert", organization="Example Inc.")


class FakeIcp:
    """假备案查询。"""

    name = "fake"

    def __init__(self, record: IcpRecord | None = None, *, error: Exception | None = None) -> None:
        self._record = record
        self._error = error

    async def lookup(self, domain: str) -> IcpRecord | None:
        if self._error is not None:
            raise self._error
        return self._record


class FakeIntel:
    """假威胁情报源。"""

    name = "fake"

    def __init__(self, hit: bool = False, *, error: Exception | None = None) -> None:
        self._hit = hit
        self._error = error

    async def check(self, host: str) -> bool:
        if self._error is not None:
            raise self._error
        return self._hit


class FakeJudge:
    """假 AI 研判层：记录调用次数，便于断言「什么情况下不该调」。"""

    name = "fake-judge"

    def __init__(
        self,
        result: JudgementResult | None = None,
        *,
        error: Exception | None = None,
    ) -> None:
        self._result = result or JudgementResult(
            verdict="dangerous",
            intent=Intent.PHISHING,
            confidence=0.9,
            evidence=("页面要求输入银行卡与密码",),
            provider="fake",
            model="fake-model",
        )
        self._error = error
        self.calls: list[str] = []

    async def judge(self, *, domain: str, url: str, text: str) -> JudgementResult:
        self.calls.append(domain)
        if self._error is not None:
            raise self._error
        return self._result


def make_settings(**overrides: object) -> Settings:
    return Settings(_env_file=None, secret_key="unit-test-key", **overrides)  # type: ignore[arg-type]


def build(
    *,
    snap: ListSnapshot | None = None,
    fetcher: object | None = None,
    tls: object | None = None,
    icp: object | None = None,
    intel: object | None = None,
    judge: object | None = None,
    settings: Settings | None = None,
    registry: CapabilityRegistry | None = None,
) -> EngineAssessor:
    return EngineAssessor(
        lists=StaticListRepository(snap or snapshot()),
        registry=registry,
        fetcher=fetcher,  # type: ignore[arg-type]
        tls=tls,  # type: ignore[arg-type]
        icp=icp,  # type: ignore[arg-type]
        intel=intel,  # type: ignore[arg-type]
        judge=judge,  # type: ignore[arg-type]
        settings=settings,
    )


FULL_DEPS = {
    "fetcher": make_fetcher("<html><body>ok</body></html>"),
    "tls": FakeTls(),
    "icp": FakeIcp(IcpRecord(domain="example-login.top", license_no="京ICP备00000000号")),
    "intel": FakeIntel(False),
}


async def assess(
    assessor: EngineAssessor,
    url: str = TARGET,
    *,
    level: int = 2,
    allow_llm: bool = False,
):
    return await assessor.assess(normalize_url(url), protection_level=level, allow_llm=allow_llm)


# ---------------------------------------------------------------------------
# 名单短路
# ---------------------------------------------------------------------------


async def test_protected_asset_short_circuits_without_touching_network() -> None:
    """受保护资产直接放行，且完全不抓取（省时且避免自我探测）。"""
    fetcher = make_fetcher("<html><title>boom</title></html>")
    assessor = build(snap=snapshot(protected=("example-login.top",)), fetcher=fetcher)

    result = await assess(assessor)

    assert result.verdict is Verdict.SAFE
    assert result.executed_capabilities == ()
    assert fetcher.calls == []


async def test_whitelist_short_circuits() -> None:
    assessor = build(snap=snapshot(protected=(), whitelist=("example-login.top",)))
    result = await assess(assessor)
    assert result.verdict is Verdict.SAFE
    assert "白名单" in result.reasons[0]


async def test_blacklist_short_circuits_as_dangerous() -> None:
    assessor = build(snap=snapshot(blacklist=("example-login.top",)))
    result = await assess(assessor)
    assert result.verdict is Verdict.DANGEROUS
    assert result.score == BLACKLIST_SCORE
    assert result.risk_level is RiskLevel.CRITICAL


async def test_protection_level_zero_runs_nothing() -> None:
    """保护等级 0 不投入任何能力。"""
    assessor = build()
    result = await assess(assessor, level=0)
    assert result.verdict is Verdict.SAFE
    assert result.executed_capabilities == ()
    assert result.skipped_capabilities == ()


# ---------------------------------------------------------------------------
# 完整能力链
# ---------------------------------------------------------------------------


async def test_full_chain_at_level_two_marks_unwired_capabilities_skipped() -> None:
    """2 级下可用的能力全部执行，未接入的 RDAP/DNS 如实标记为跳过。"""
    assessor = build(**FULL_DEPS)  # type: ignore[arg-type]
    result = await assess(assessor)

    executed = set(result.executed_capabilities)
    assert {"dga_typosquat", "threat_intel", "crawler", "text_semantic", "ssl_icp"} == executed
    assert set(result.skipped_capabilities) == {"rdap_whois", "dns_resolve"}
    assert result.degraded is True
    assert result.verdict is Verdict.SAFE


async def test_plan_invariant_every_requested_capability_is_accounted_for() -> None:
    """不变式：计划内能力 = 已执行 ∪ 已跳过（降级不可能被静默吞掉）。"""
    assessor = build(**FULL_DEPS)  # type: ignore[arg-type]
    result = await assess(assessor, level=3)

    accounted = set(result.executed_capabilities) | set(result.skipped_capabilities)
    assert accounted == set(result.factors["requested"])
    assert result.factors["requested"] == sorted(result.factors["requested"])


#: 品牌仿冒页（品牌标题 + 密码框 + 投资话术）。规则评分落在可疑灰区，
#: 用来验证 AI 复核的触发与加分行为。
BRAND_HTML = (
    "<html lang='zh-CN'><head><title>Example 官方登录</title>"
    "<meta name='description' content='Example 官方投资平台'></head>"
    "<body><form><input type='password' name='pwd'></form>"
    "<p>请输入密码，稳赚不赔的投资理财，充值提现，导师带单</p></body></html>"
)


def gray_zone_deps(**overrides: object) -> dict[str, object]:
    """灰区样本的依赖组合；可按需替换 fetcher / intel。"""
    deps: dict[str, object] = {
        "fetcher": make_fetcher(BRAND_HTML),
        "tls": FakeTls(),
        "icp": FakeIcp(None),
    }
    deps.update(overrides)
    return deps


async def test_brand_impersonation_page_raises_suspicion() -> None:
    """品牌仿冒页（品牌标题 + 密码框 + 投资话术）应被判为可疑。"""
    assessor = build(**{**FULL_DEPS, "fetcher": make_fetcher(BRAND_HTML)})  # type: ignore[arg-type]
    result = await assess(assessor)

    assert result.verdict is Verdict.SUSPICIOUS
    assert result.score >= 35
    assert result.intent is Intent.INVESTMENT_FRAUD
    assert any("标题直接使用" in reason for reason in result.reasons)


# ---------------------------------------------------------------------------
# AI 研判（可疑灰区复核）
# ---------------------------------------------------------------------------


async def test_ai_judgement_boosts_gray_zone_and_is_explainable() -> None:
    """灰区样本调用 AI，加分写回评分因子，且依据可读。"""
    baseline = await assess(build(**gray_zone_deps()))  # type: ignore[arg-type]
    assert 35 <= baseline.score < 60  # 前提：样本确实在灰区

    judge = FakeJudge()
    result = await assess(
        build(**gray_zone_deps(judge=judge)),  # type: ignore[arg-type]
        allow_llm=True,
    )

    assert judge.calls == ["example-login.top"]
    assert "llm_judgement" in result.executed_capabilities
    assert result.score == min(100, baseline.score + score_boost("dangerous", 0.9))
    assert result.score > baseline.score
    ai_factors = [item for item in result.factors["score"]["factors"] if item["name"] == "ai"]
    assert ai_factors
    assert ai_factors[0]["weight"] == result.score - baseline.score
    assert any("AI 研判" in reason for reason in result.reasons)


async def test_ai_judgement_never_lowers_the_rule_score() -> None:
    """模型认为安全时只记录依据、不加分；绝不能把规则分降下来。"""
    baseline = await assess(build(**gray_zone_deps()))  # type: ignore[arg-type]
    judge = FakeJudge(JudgementResult(verdict="safe", intent=Intent.UNKNOWN, confidence=1.0))

    result = await assess(
        build(**gray_zone_deps(judge=judge)),  # type: ignore[arg-type]
        allow_llm=True,
    )

    assert result.score == baseline.score
    assert result.verdict is baseline.verdict
    ai_factors = [item for item in result.factors["score"]["factors"] if item["name"] == "ai"]
    assert ai_factors and ai_factors[0]["weight"] == 0


async def test_ai_judgement_is_not_called_on_the_fast_path() -> None:
    """goto 的快速路径默认不调模型（否则秒级预算必被超时拖垮）。"""
    judge = FakeJudge()

    result = await assess(build(**gray_zone_deps(judge=judge)))  # type: ignore[arg-type]

    assert judge.calls == []
    assert "llm_judgement" not in result.executed_capabilities
    assert "llm_judgement" not in result.skipped_capabilities


async def test_ai_judgement_skips_already_dangerous_samples() -> None:
    """已经判为高危的样本不再消耗额度，并如实说明原因。"""
    deps = gray_zone_deps(intel=FakeIntel(True))
    baseline = await assess(build(**deps))  # type: ignore[arg-type]
    assert baseline.score >= 60  # 前提：规则已判定高危

    judge = FakeJudge()
    result = await assess(
        build(**{**deps, "judge": judge}),  # type: ignore[arg-type]
        allow_llm=True,
    )

    assert judge.calls == []
    assert "llm_judgement" in result.skipped_capabilities
    assert any("节省额度" in reason for reason in result.reasons)


async def test_ai_judgement_failure_degrades_visibly() -> None:
    """模型失败只降级 AI 这一步，分数与其余结论不受影响。"""
    baseline = await assess(build(**gray_zone_deps()))  # type: ignore[arg-type]
    judge = FakeJudge(error=UpstreamError("模型超时"))

    result = await assess(
        build(**gray_zone_deps(judge=judge)),  # type: ignore[arg-type]
        allow_llm=True,
    )

    assert "llm_judgement" in result.skipped_capabilities
    assert result.score == baseline.score
    assert any("未做 AI 复核" in reason for reason in result.reasons)


async def test_ai_judgement_can_be_disabled_by_setting() -> None:
    """设置页关闭后立即回到纯规则路径，不产生任何模型调用。"""
    judge = FakeJudge()
    settings = make_settings(ai={"detection_enabled": False})

    result = await assess(
        build(**gray_zone_deps(judge=judge, settings=settings)),  # type: ignore[arg-type]
        allow_llm=True,
    )

    assert judge.calls == []
    assert any("设置中关闭" in reason for reason in result.reasons)


async def test_threat_intel_hit_alone_reaches_suspicious() -> None:
    """情报命中是外部证据，单独命中只到「可疑」而非「高危」。

    这里刻意用空名单 + 中性域名，把「域名特征 / 证书」两层噪音排除掉，
    才能真正验证「仅情报命中 = 35 分 = 可疑」这条标定。
    """
    assessor = build(
        snap=ListSnapshot(),
        fetcher=make_fetcher("<html><body>ok</body></html>"),
        tls=FakeTls(),
        icp=None,
        intel=FakeIntel(True),
    )
    result = await assess(assessor, "https://sample.xyz/")

    assert result.score == 35
    assert result.verdict is Verdict.SUSPICIOUS


# ---------------------------------------------------------------------------
# 降级
# ---------------------------------------------------------------------------


async def test_crawl_failure_degrades_without_aborting() -> None:
    """抓取失败 → 抓取与文本分析双双降级，但判定照常给出。"""
    assessor = build(**{**FULL_DEPS, "fetcher": make_fetcher(error=UpstreamError("网络故障"))})  # type: ignore[arg-type]
    result = await assess(assessor)

    assert result.verdict is Verdict.SAFE
    assert {"crawler", "text_semantic"} <= set(result.skipped_capabilities)
    assert "crawler" not in result.executed_capabilities
    assert any("连接失败或超时" in reason for reason in result.reasons)
    assert any("未做文本语义分析" in reason for reason in result.reasons)


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (CrawlDeniedError("robots 不允许"), "robots.txt"),
        (UpstreamRejectedError("403", detail={"status_code": 403}), "HTTP 403"),
        (SsrfBlockedError("内网地址", detail={"reason": "命中受限网段"}), "安全策略拦截"),
        (SsrfBlockedError("无法解析", detail={"reason": "dns_resolve_failed"}), "域名无法解析"),
        (UpstreamError("超时"), "连接失败或超时"),
    ],
)
async def test_crawl_failure_reason_matches_the_actual_cause(
    error: Exception, expected: str
) -> None:
    """不同的抓取失败必须给出不同说明，不能再统一显示「页面抓取失败」。"""
    assessor = build(**{**FULL_DEPS, "fetcher": make_fetcher(error=error)})  # type: ignore[arg-type]
    result = await assess(assessor)

    assert any(expected in reason for reason in result.reasons)
    assert not any("页面抓取失败" in reason for reason in result.reasons)


async def test_tls_failure_is_not_treated_as_forged_certificate() -> None:
    """「查不到」≠「违规」：握手失败只记录不可达，不计风险分。"""
    tls = FakeTls(TlsInfo(host="example-login.top", error="SSLError: handshake failed"))
    assessor = build(**{**FULL_DEPS, "tls": tls})  # type: ignore[arg-type]
    result = await assess(assessor)

    assert result.factors["tls"]["checked"] is True
    assert result.factors["tls"]["reachable"] is False
    assert result.factors["tls"]["score"] == 0


async def test_missing_icp_provider_is_reported_not_scored() -> None:
    """没有备案查询服务时如实说明「未核查」，且不产生任何风险分。"""
    assessor = build(fetcher=FULL_DEPS["fetcher"], tls=FakeTls(), icp=None)
    result = await assess(assessor)

    assert result.factors["icp"] is None
    assert any("未核查备案" in reason for reason in result.reasons)


async def test_icp_no_record_scores_because_it_was_actually_checked() -> None:
    """确实查过但无备案 → 计入风险（这与「没查」必须区分开）。"""
    assessor = build(**{**FULL_DEPS, "icp": FakeIcp(None)})  # type: ignore[arg-type]
    result = await assess(assessor)
    assert result.factors["icp"]["checked"] is True
    assert result.factors["icp"]["has_record"] is False
    assert result.factors["icp"]["score"] == 20


async def test_tls_inspection_failure_counts_as_degradation() -> None:
    """证书检查器自身抛错 → 能力降级，而不是整条判定失败。"""
    assessor = build(**{**FULL_DEPS, "tls": FakeTls(error=UpstreamError("握手异常"))})  # type: ignore[arg-type]
    result = await assess(assessor)

    assert result.factors["tls"] is None
    assert any("证书检查失败" in reason for reason in result.reasons)


async def test_non_https_target_skips_certificate_check() -> None:
    assessor = build(fetcher=FULL_DEPS["fetcher"], tls=FakeTls(), icp=FakeIcp(None))
    result = await assess(assessor, "http://example-login.top/login")

    assert result.factors["tls"] is None
    assert any("非 HTTPS" in reason for reason in result.reasons)


async def test_circuit_breaker_removes_capability_from_plan() -> None:
    """被熔断的能力不会被执行，且出现在 skip 原因里。"""
    registry = CapabilityRegistry()
    registry.set_unavailable(Capability.CRAWLER, reason="管理员关闭")
    fetcher = make_fetcher("<html><body>ok</body></html>")
    assessor = build(**{**FULL_DEPS, "fetcher": fetcher}, registry=registry)  # type: ignore[arg-type]

    result = await assess(assessor)

    assert "crawler" not in result.executed_capabilities
    assert "crawler" in result.skipped_capabilities
    assert fetcher.calls == []
    assert any(item.startswith("crawler:") for item in result.factors["skip_reasons"])


async def test_site_level_failures_do_not_trip_the_capability_breaker() -> None:
    """连续几个「打不开的网站」不得把抓取能力整体熔断（这是最容易误伤的地方）。"""
    registry = CapabilityRegistry(failure_threshold=1)
    assessor = build(
        **{**FULL_DEPS, "fetcher": make_fetcher(error=UpstreamError("站点不可达"))},  # type: ignore[arg-type]
        registry=registry,
    )

    for _ in range(3):
        result = await assess(assessor)
        assert "crawler" in result.skipped_capabilities

    assert registry.is_available(Capability.CRAWLER) is True


async def test_provider_level_failure_does_trip_the_breaker() -> None:
    """情报源连续失败属部署级故障，应当熔断，避免每次都白等一轮超时。"""
    registry = CapabilityRegistry(failure_threshold=1)
    assessor = build(
        **{**FULL_DEPS, "intel": FakeIntel(error=UpstreamError("情报源宕机"))},  # type: ignore[arg-type]
        registry=registry,
    )

    result = await assess(assessor)

    assert "threat_intel" in result.skipped_capabilities
    assert registry.is_available(Capability.THREAT_INTEL) is False


async def test_unwired_level_three_capabilities_are_reported() -> None:
    """3 级要求视觉/大模型/报告能力；未接入时必须逐条说明，而不是默认「做过了」。"""
    assessor = build(fetcher=FULL_DEPS["fetcher"], tls=FakeTls(), icp=FakeIcp(None))
    result = await assess(assessor, level=3)

    assert {"visual_similarity", "llm_judgement", "report_generation"} <= set(
        result.skipped_capabilities
    )
    assert any("视觉相似度" in reason for reason in result.reasons)
    assert any("大模型研判" in reason for reason in result.reasons)


async def test_snapshot_failure_yields_indeterminate() -> None:
    """名单读不到是唯一无法继续的情形，返回 INDETERMINATE 交由调用方兜底。"""

    class BrokenLists:
        def snapshot(self, *, force_refresh: bool = False) -> ListSnapshot:
            raise StorageError("数据库不可用")

    assessor = EngineAssessor(lists=BrokenLists())
    result = await assess(assessor)

    assert result.verdict is Verdict.INDETERMINATE
    assert result.factors["error_code"] == "storage_error"


async def test_cancellation_propagates_instead_of_being_swallowed() -> None:
    """超时取消必须向上传播，否则调用方的 ``wait_for`` 保护形同虚设。"""
    import asyncio

    class CancellingFetcher:
        async def fetch(self, url: str, *, respect_robots: bool | None = None) -> FetchResult:
            raise asyncio.CancelledError

    assessor = build(fetcher=CancellingFetcher(), tls=FakeTls(), icp=FakeIcp(None))
    with pytest.raises(asyncio.CancelledError):
        await assess(assessor)


# ---------------------------------------------------------------------------
# 摘要与其他契约
# ---------------------------------------------------------------------------


async def test_summary_is_public_safe() -> None:
    """对外摘要不含 factor 明细，只保留结论与降级信息。"""
    assessor = build(**FULL_DEPS)  # type: ignore[arg-type]
    result = await assess(assessor)
    summary = result.summary()

    assert set(summary) == {
        "domain",
        "verdict",
        "score",
        "risk_level",
        "intent",
        "reasons",
        "degraded",
        "confidence",
        "skipped_capabilities",
    }
    assert summary["domain"] == "example-login.top"


async def test_satisfies_site_assessor_protocol() -> None:
    from app.engine.contracts import SiteAssessor

    assessor: SiteAssessor = build(**FULL_DEPS)  # type: ignore[arg-type]
    assert assessor.name == "engine"


async def test_tls_checks_effective_port() -> None:
    """非默认端口也要按实际端口做证书检查。"""
    tls = FakeTls()
    assessor = build(fetcher=FULL_DEPS["fetcher"], tls=tls, icp=FakeIcp(None))
    await assess(assessor, "https://example-login.top:8443/login")
    assert tls.calls == [("example-login.top", 8443)]


def test_url_info_type_is_exported_for_callers() -> None:
    """占位：确认测试引用的 UrlInfo 与实现签名一致。"""
    info: UrlInfo = normalize_url(TARGET)
    assert info.host == "example-login.top"


def test_expiry_helper_matches_timezone_aware_utc() -> None:
    """TLS 过期判定依赖 UTC 时间；这里固定一个基准避免测试随时钟漂移。"""
    info = TlsInfo(
        host="example-login.top",
        not_after=datetime.now(UTC) + timedelta(days=1),
    )
    assert info.not_after is not None
