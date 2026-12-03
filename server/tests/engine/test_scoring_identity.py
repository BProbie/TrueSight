"""身份闸门的评分测试。

核心契约
--------
1. 身份证据命中时按层计分，并保留“分数 = 因子之和”的不变式；
2. 有基线、已完成比对、却没有复制证据时，关键词/域名分数被封顶到“低”档；
3. 没有基线（``applicable=False``）时不做封顶 —— “没得比”不是“比对未命中”。
"""

from __future__ import annotations

from app.db.enums import RiskLevel
from app.engine.analyzers.brand_identity import IdentitySignals
from app.engine.analyzers.text_semantic import TextSignals
from app.engine.contracts import Verdict
from app.engine.dga.screening import DomainSignals
from app.engine.scoring import SUSPICIOUS_THRESHOLD, ScoreInput, score


def domain(suspicion: int = 60) -> DomainSignals:
    return DomainSignals(
        domain="example-login.top",
        display="example-login.top",
        sld="example-login",
        tld="top",
        suspicion=suspicion,
        reasons=("域名包含品牌词",),
    )


def text_signals(value: int = 80) -> TextSignals:
    return TextSignals(
        score=value,
        reasons=("页面含诱导输入凭证的文案",),
        credential_form=True,
    )


def identity(*, matched: bool, applicable: bool = True, value: int = 90) -> IdentitySignals:
    return IdentitySignals(
        applicable=applicable,
        matched=matched,
        score=value,
        template_similarity=90 if matched else 0,
        asset_overlap=80 if matched else 0,
        visual_match="hash" if matched else "",
        brand_mention=not matched,
        baseline_domain="example-bank.com",
        reasons=("与官方页面模板相似度 90%",) if matched else ("仅有品牌提及，未发现复制证据",),
    )


def test_identity_match_adds_a_factor_and_changes_verdict() -> None:
    result = score(
        ScoreInput(
            domain_signals=domain(),
            text_signals=text_signals(),
            identity_signals=identity(matched=True),
        )
    )

    assert result.verdict is Verdict.DANGEROUS
    assert any(factor.name == "identity" for factor in result.factors)
    assert sum(factor.weight for factor in result.factors) == result.score


def test_identity_not_matched_caps_keyword_driven_score() -> None:
    """关键词/域名分数再高，只要身份比对未命中，就不能升级为高危。"""
    result = score(
        ScoreInput(
            domain_signals=domain(),
            text_signals=text_signals(),
            identity_signals=identity(matched=False),
        )
    )

    assert result.score == SUSPICIOUS_THRESHOLD - 1
    assert result.verdict is Verdict.SAFE
    assert result.risk_level is RiskLevel.LOW
    gate = next(factor for factor in result.factors if factor.name == "identity_gate")
    assert gate.weight < 0
    assert "封顶" in gate.reason
    assert sum(factor.weight for factor in result.factors) == result.score


def test_identity_not_applicable_does_not_cap() -> None:
    """没有基线/没有页面时不做封顶，避免把降级变成误判。"""
    result = score(
        ScoreInput(
            domain_signals=domain(),
            text_signals=text_signals(),
            identity_signals=identity(matched=False, applicable=False, value=0),
        )
    )

    assert result.score == 44
    assert not any(factor.name == "identity_gate" for factor in result.factors)
    assert sum(factor.weight for factor in result.factors) == result.score


def test_identity_match_alone_reaches_suspicious_band() -> None:
    """纯图片克隆没有文本/域名分时，身份命中仍须至少落到“可疑”。"""
    signals = IdentitySignals(
        applicable=True,
        matched=True,
        score=45,
        template_similarity=0,
        asset_overlap=0,
        visual_match="hash",
        brand_mention=False,
        baseline_domain="example-bank.com",
        reasons=("favicon/Logo 与官方图片完全一致",),
    )

    result = score(ScoreInput(identity_signals=signals))

    assert result.verdict is Verdict.SUSPICIOUS
    assert result.score == SUSPICIOUS_THRESHOLD
    floor = next(factor for factor in result.factors if factor.name == "identity_floor")
    assert floor.weight > 0
    assert sum(factor.weight for factor in result.factors) == result.score


def test_identity_absent_keeps_existing_behaviour() -> None:
    """未注入身份能力时，评分与旧版本完全一致。"""
    result = score(ScoreInput(domain_signals=domain(), text_signals=text_signals()))

    assert result.score == 44
    assert not any(factor.name == "identity" for factor in result.factors)
