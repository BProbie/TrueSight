"""``app.engine.scoring`` 的单元测试。

最重要的不变式：**分数 = 各层因子权重之和（不超过 100）**，
而不是「理由条数 × 层级满分」。
"""

from __future__ import annotations

import pytest
from app.db.enums import Intent, RiskLevel
from app.engine.analyzers.ssl_icp import IcpSignals, TlsSignals
from app.engine.analyzers.text_semantic import TextSignals
from app.engine.contracts import Verdict
from app.engine.dga.screening import DomainSignals
from app.engine.scoring import (
    BLACKLIST_WEIGHT,
    DANGEROUS_THRESHOLD,
    SUSPICIOUS_THRESHOLD,
    THREAT_INTEL_WEIGHT,
    ScoreInput,
    classify_intent,
    risk_level_for,
    score,
    verdict_for,
)


def domain(suspicion: int = 0, reasons: tuple[str, ...] = ("域名形近品牌",)) -> DomainSignals:
    return DomainSignals(
        domain="fake.example",
        display="fake.example",
        sld="fake",
        tld="example",
        suspicion=suspicion,
        reasons=reasons,
    )


def tld_swap_domain(suspicion: int = 60) -> DomainSignals:
    """「与品牌同名、仅换顶级域」的域名层信号（带结构化 tld_impersonation 因子）。"""
    return DomainSignals(
        domain="example.org",
        display="example.org",
        sld="example",
        tld="org",
        brand="example.com",
        suspicion=suspicion,
        reasons=("与品牌域名 example.com 完全同名，仅顶级域不同（.org）",),
        factors={"tld_impersonation": 60},
    )


def text_signals(
    value: int = 0,
    *,
    reasons: tuple[str, ...] = ("页面含诱导输入凭证的文案",),
    credential_form: bool = False,
    credential_hits: tuple[str, ...] = (),
    investment_hits: tuple[str, ...] = (),
) -> TextSignals:
    return TextSignals(
        score=value,
        reasons=reasons,
        credential_form=credential_form,
        credential_hits=credential_hits,
        investment_hits=investment_hits,
    )


def tls_signals(value: int = 0, reasons: tuple[str, ...] = ("使用自签名证书",)) -> TlsSignals:
    return TlsSignals(checked=True, reachable=True, score=value, reasons=reasons)


def icp_signals(
    value: int = 0, reasons: tuple[str, ...] = ("未查询到 ICP 备案记录",)
) -> IcpSignals:
    return IcpSignals(checked=True, score=value, reasons=reasons)


# ---------------------------------------------------------------------------
# 合成不变式
# ---------------------------------------------------------------------------


def test_empty_input_scores_zero() -> None:
    result = score(ScoreInput())
    assert result.score == 0
    assert result.risk_level is RiskLevel.UNKNOWN
    assert result.verdict is Verdict.SAFE
    assert result.factors == ()
    assert result.covered_layers == ()


def test_score_equals_sum_of_factor_weights() -> None:
    result = score(
        ScoreInput(
            domain_signals=domain(60),
            text_signals=text_signals(80),
            tls_signals=tls_signals(50),
            icp_signals=icp_signals(20),
        )
    )
    assert sum(factor.weight for factor in result.factors) == result.score


def test_multiple_reasons_do_not_multiply_the_score() -> None:
    """同一层有多条理由时，层级权重仍只计一次。"""
    one = score(ScoreInput(domain_signals=domain(60, reasons=("理由A",))))
    many = score(
        ScoreInput(domain_signals=domain(60, reasons=("理由A", "理由B", "理由C", "理由D")))
    )
    assert one.score == many.score
    assert len(many.reasons) == 4
    assert len(many.factors) == 1


# ---------------------------------------------------------------------------
# 策略下限：同名换后缀必须至少「可疑」
# ---------------------------------------------------------------------------


def test_tld_swap_alone_reaches_the_suspicious_band() -> None:
    """只看域名层也不许静默放行：``brand.org`` 必须至少落到可疑档。"""
    result = score(ScoreInput(domain_signals=tld_swap_domain()))

    assert result.score == SUSPICIOUS_THRESHOLD
    assert result.verdict is Verdict.SUSPICIOUS
    assert result.risk_level is RiskLevel.MEDIUM
    assert result.needs_review is False


def test_tld_swap_floor_is_visible_as_a_factor() -> None:
    """下限必须可解释：以「补差因子」出现在因子列表里，而不是凭空多出来的分。"""
    result = score(ScoreInput(domain_signals=tld_swap_domain()))

    floor = next(item for item in result.factors if item.name == "tld_impersonation_floor")
    assert floor.weight == SUSPICIOUS_THRESHOLD - int(60 * 0.40)
    assert floor.source == "policy"
    assert "下限" in floor.reason
    # 可解释性不变式依然成立
    assert sum(item.weight for item in result.factors) == result.score


def test_tld_swap_floor_does_not_apply_when_other_layers_raise_the_score() -> None:
    """其它层已经把分数抬过阈值时，不再补下限（避免重复计分）。"""
    result = score(ScoreInput(domain_signals=tld_swap_domain(), text_signals=text_signals(80)))

    assert result.score > SUSPICIOUS_THRESHOLD
    assert not any(item.name == "tld_impersonation_floor" for item in result.factors)
    assert sum(item.weight for item in result.factors) == result.score


def test_tld_swap_floor_never_lowers_an_existing_score() -> None:
    """下限只抬不压：分数已经达标时不补，也不会因为下限而丢分。"""
    result = score(ScoreInput(domain_signals=tld_swap_domain(), blacklist_hit=True))

    # 黑名单固定 60 + 域名层折算 24 = 84（各层相加，下限无需介入）
    assert result.score == BLACKLIST_WEIGHT + 24
    assert result.verdict is Verdict.DANGEROUS
    assert not any(item.name == "tld_impersonation_floor" for item in result.factors)
    assert sum(item.weight for item in result.factors) == result.score


def test_floor_needs_the_structured_signal_not_just_text() -> None:
    """没有结构化 tld_impersonation 因子（只有文字理由）时不触发下限。"""
    signals = DomainSignals(
        domain="example.org",
        display="example.org",
        sld="example",
        tld="org",
        suspicion=60,
        reasons=("与品牌域名 example.com 完全同名，仅顶级域不同（.org）",),
    )
    result = score(ScoreInput(domain_signals=signals))

    assert result.score == 24
    assert result.verdict is Verdict.SAFE
    assert not any(item.name == "tld_impersonation_floor" for item in result.factors)


def test_other_domain_signals_still_scale_by_weight() -> None:
    """下限只针对「同名换后缀」这一种信号，其它域名信号仍按权重折算（刻意的边界）。"""
    result = score(ScoreInput(domain_signals=domain(60)))

    assert result.score == 24
    assert result.verdict is Verdict.SAFE
    assert result.risk_level is RiskLevel.LOW


def test_layer_scaling_is_applied() -> None:
    result = score(ScoreInput(domain_signals=domain(100)))
    assert result.score == 40  # 100 × 0.40


def test_layers_combine_additively() -> None:
    result = score(ScoreInput(domain_signals=domain(50), text_signals=text_signals(40)))
    assert result.score == 20 + 10  # 50×0.4 + 40×0.25


def test_blacklist_dominates() -> None:
    result = score(ScoreInput(blacklist_hit=True))
    assert result.score == BLACKLIST_WEIGHT
    assert any(factor.name == "blacklist" for factor in result.factors)
    assert "命中本地黑名单" in result.reasons
    # 黑名单是人工确认的证据，单条命中即应达到「需人审」档位
    assert result.score >= DANGEROUS_THRESHOLD


def test_threat_intel_alone_is_suspicious_but_not_conclusive() -> None:
    """外部情报有误报，单独命中只到「可疑」，需与其它证据叠加。"""
    alone = score(ScoreInput(threat_intel_hit=True))
    assert alone.score == THREAT_INTEL_WEIGHT
    assert alone.score < DANGEROUS_THRESHOLD

    combined = score(ScoreInput(threat_intel_hit=True, domain_signals=domain(70)))
    assert combined.score >= DANGEROUS_THRESHOLD


def test_score_is_capped_at_one_hundred() -> None:
    result = score(
        ScoreInput(
            blacklist_hit=True,
            threat_intel_hit=True,
            domain_signals=domain(100),
            text_signals=text_signals(100),
            tls_signals=tls_signals(100),
            icp_signals=icp_signals(100),
        )
    )
    assert result.score == 100


def test_zero_score_layer_without_reasons_produces_no_factor() -> None:
    result = score(ScoreInput(domain_signals=domain(0, reasons=())))
    assert result.factors == ()
    assert result.score == 0


def test_covered_layers_reports_degradation_visibility() -> None:
    result = score(ScoreInput(domain_signals=domain(50)))
    assert result.covered_layers == ("domain",)


def test_all_layers_reported_when_provided() -> None:
    result = score(
        ScoreInput(
            domain_signals=domain(10),
            text_signals=text_signals(10),
            tls_signals=tls_signals(10),
            icp_signals=icp_signals(10),
        )
    )
    assert set(result.covered_layers) == {"domain", "text", "tls", "icp"}


# ---------------------------------------------------------------------------
# 分档与结论
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (0, RiskLevel.UNKNOWN),
        (14, RiskLevel.UNKNOWN),
        (15, RiskLevel.LOW),
        (34, RiskLevel.LOW),
        (35, RiskLevel.MEDIUM),
        (59, RiskLevel.MEDIUM),
        (60, RiskLevel.HIGH),
        (79, RiskLevel.HIGH),
        (80, RiskLevel.CRITICAL),
        (100, RiskLevel.CRITICAL),
    ],
)
def test_risk_level_boundaries(value: int, expected: RiskLevel) -> None:
    assert risk_level_for(value) is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (0, Verdict.SAFE),
        (34, Verdict.SAFE),
        (35, Verdict.SUSPICIOUS),
        (59, Verdict.SUSPICIOUS),
        (60, Verdict.DANGEROUS),
        (100, Verdict.DANGEROUS),
    ],
)
def test_verdict_boundaries(value: int, expected: Verdict) -> None:
    assert verdict_for(value) is expected


def test_thresholds_are_consistent() -> None:
    assert SUSPICIOUS_THRESHOLD < DANGEROUS_THRESHOLD
    assert verdict_for(SUSPICIOUS_THRESHOLD) is Verdict.SUSPICIOUS
    assert verdict_for(DANGEROUS_THRESHOLD) is Verdict.DANGEROUS


def test_needs_review_aligns_with_dangerous_threshold() -> None:
    assert score(ScoreInput(blacklist_hit=True)).needs_review is True
    assert score(ScoreInput()).needs_review is False


# ---------------------------------------------------------------------------
# 意图分类
# ---------------------------------------------------------------------------


def test_investment_language_wins_over_phishing() -> None:
    inputs = ScoreInput(
        text_signals=text_signals(
            80, credential_form=True, credential_hits=("login",), investment_hits=("usdt",)
        )
    )
    assert classify_intent(inputs, score=80) is Intent.INVESTMENT_FRAUD


def test_credential_form_implies_phishing() -> None:
    inputs = ScoreInput(text_signals=text_signals(60, credential_form=True))
    assert classify_intent(inputs, score=60) is Intent.PHISHING


def test_credential_keywords_imply_phishing() -> None:
    inputs = ScoreInput(text_signals=text_signals(40, credential_hits=("password",)))
    assert classify_intent(inputs, score=40) is Intent.PHISHING


def test_domain_only_implies_brand_infringement() -> None:
    inputs = ScoreInput(domain_signals=domain(60))
    assert classify_intent(inputs, score=25) is Intent.BRAND_INFRINGEMENT


def test_blacklist_without_text_implies_brand_infringement() -> None:
    assert classify_intent(ScoreInput(blacklist_hit=True), score=45) is Intent.BRAND_INFRINGEMENT


def test_no_evidence_yields_unknown_intent() -> None:
    assert classify_intent(ScoreInput(), score=0) is Intent.UNKNOWN


def test_text_layer_without_evidence_does_not_claim_intent() -> None:
    inputs = ScoreInput(text_signals=text_signals(0, reasons=()))
    assert classify_intent(inputs, score=0) is Intent.UNKNOWN


# ---------------------------------------------------------------------------
# 序列化
# ---------------------------------------------------------------------------


def test_result_is_serialisable() -> None:
    result = score(ScoreInput(blacklist_hit=True, domain_signals=domain(60)))
    payload = result.as_dict()
    assert payload["version"] == "scoring-1.2.0"
    assert payload["score"] == result.score
    assert payload["risk_level"] == result.risk_level.value
    assert isinstance(payload["factors"], list)
    assert payload["factors"][0]["details"]


def test_factor_reason_joins_details() -> None:
    result = score(ScoreInput(domain_signals=domain(60, reasons=("A", "B"))))
    assert result.factors[0].reason == "A；B"


def test_reasons_are_deduplicated() -> None:
    result = score(
        ScoreInput(
            domain_signals=domain(50, reasons=("重复理由",)),
            text_signals=text_signals(50, reasons=("重复理由",)),
        )
    )
    assert result.reasons == ("重复理由",)
