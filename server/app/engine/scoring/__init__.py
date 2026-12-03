"""风险评分与意图分类（方案 §4④）。

合成策略
--------
各分析器产出的是 **本领域的 0-100 分**，这里按「证据强度」加权合成总分：

==============  ====  ==========================================
来源             权重  说明
==============  ====  ==========================================
本地黑名单        固定  命中即定论，权重最高
威胁情报          固定  外部情报命中
L0 域名特征       ×0.40 形近/同形异义/DGA
RDAP 注册信息     ×0.20 新域年龄（仅深检）
身份证据族        ×0.50 视觉/模板/资源复制（可选）
L1 文本特征       ×0.25 品牌文案/凭证表单/诱导话术
TLS 证书          ×0.20 自签名/域名不匹配/过期
ICP 备案          ×0.15 未查到备案（仅「查过且没有」才计分）
==============  ====  ==========================================

每一项都会产出 :class:`RiskFactor`，使结论可逐条追溯 —— 这是方案
§4⑤「可解释性 AI」要求的落地方式。

策略下限（唯一的例外通道）
--------------------------
合成权重会把「域名层单独命中」压得很低（×0.40），于是最典型的
「与品牌同名、只换顶级域」会被判 ``SAFE`` 放行。因此对**这一种**信号加了下限：
总分不得低于 :data:`SUSPICIOUS_THRESHOLD`，且以「补差因子」形式出现在因子列表里
（见 :func:`_tld_impersonation_floor`），可解释性不变式因此仍然成立。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.db.enums import Intent, RiskLevel
from app.engine.analyzers.brand_identity import IdentitySignals
from app.engine.analyzers.rdap import RdapSignals
from app.engine.analyzers.ssl_icp import IcpSignals, TlsSignals
from app.engine.analyzers.text_semantic import TextSignals
from app.engine.contracts import Verdict
from app.engine.dga.screening import DomainSignals

#: 评分规则版本。改动权重、闸门或因子时必须同步更新，便于历史命中复算与审计。
SCORING_VERSION = "scoring-1.2.0"

#: 固定权重（不随来源分值缩放）。
#:
#: 标定依据：黑名单是**人工维护的高置信证据**，单条命中就必须达到
#: :data:`DANGEROUS_THRESHOLD`（60）从而进入人审；外部威胁情报存在误报，
#: 单独命中只到「可疑」，需与域名/文本证据叠加才升级。
BLACKLIST_WEIGHT = 60
THREAT_INTEL_WEIGHT = 35

#: 各来源分值的缩放系数。
DOMAIN_SCALE = 0.40
#: 身份证据族（视觉/模板/资源复制）的缩放系数。
#:
#: 身份证据是“它是否在冒充谁”的直接证据，权重高于单一文本/证书层；
#: 单个克隆登录页的身份分通常在 90–100，折算后即可独立进入“可疑”档，
#: 叠加凭证表单等意图证据后进入“高危”。族内仍由比对模块做相关性折扣，
#: 避免一个克隆页拿多份满分。该系数是初始先验，后续由离线评测集校准。
IDENTITY_SCALE = 0.50
#: RDAP 注册信息（新域年龄）的缩放系数；只在深检路径有值。
RDAP_SCALE = 0.20
TEXT_SCALE = 0.25
TLS_SCALE = 0.20
ICP_SCALE = 0.15

#: 总分分档。
RISK_LEVEL_THRESHOLDS: tuple[tuple[int, RiskLevel], ...] = (
    (80, RiskLevel.CRITICAL),
    (60, RiskLevel.HIGH),
    (35, RiskLevel.MEDIUM),
    (15, RiskLevel.LOW),
)

#: 结论阈值（与 `app.services.findings.REVIEW_THRESHOLD` 对齐）。
DANGEROUS_THRESHOLD = 60
SUSPICIOUS_THRESHOLD = 35


@dataclass(frozen=True, slots=True)
class RiskFactor:
    """一条评分依据（按 **分析层** 聚合，而不是按理由条数）。

    注意：一个分析层只产出一个因子，``weight`` 是该层的总分贡献。
    若按「每条理由各记一次满分」，分数会被理由条数放大成错误值。
    """

    name: str
    weight: int
    source: str
    details: tuple[str, ...] = ()

    @property
    def reason(self) -> str:
        """人可读的依据描述。"""
        return "；".join(self.details)

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "weight": self.weight,
            "source": self.source,
            "details": list(self.details),
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class ScoreInput:
    """评分输入：全部字段可选，缺哪一层就少算哪一层。"""

    domain_signals: DomainSignals | None = None
    #: RDAP 注册信息（深检路径）；``None`` 表示本次未查询。
    rdap_signals: RdapSignals | None = None
    text_signals: TextSignals | None = None
    tls_signals: TlsSignals | None = None
    icp_signals: IcpSignals | None = None
    #: 品牌身份证据；``None`` 表示本次未做身份比对（与“比对未命中”不同）。
    identity_signals: IdentitySignals | None = None
    blacklist_hit: bool = False
    threat_intel_hit: bool = False
    protected_asset: str = ""

    @property
    def covered_layers(self) -> tuple[str, ...]:
        """本次实际覆盖到的分析层（用于「降级可见」）。"""
        layers: list[str] = []
        if self.domain_signals is not None:
            layers.append("domain")
        if self.rdap_signals is not None:
            layers.append("rdap")
        if self.identity_signals is not None and self.identity_signals.applicable:
            layers.append("identity")
        if self.text_signals is not None:
            layers.append("text")
        if self.tls_signals is not None:
            layers.append("tls")
        if self.icp_signals is not None:
            layers.append("icp")
        return tuple(layers)


@dataclass(frozen=True, slots=True)
class ScoreResult:
    """评分结果。"""

    score: int
    risk_level: RiskLevel
    intent: Intent
    verdict: Verdict
    factors: tuple[RiskFactor, ...] = ()
    reasons: tuple[str, ...] = ()
    covered_layers: tuple[str, ...] = ()

    @property
    def needs_review(self) -> bool:
        return self.score >= DANGEROUS_THRESHOLD

    def as_dict(self) -> dict[str, Any]:
        return {
            "version": SCORING_VERSION,
            "score": self.score,
            "risk_level": self.risk_level.value,
            "intent": self.intent.value,
            "verdict": self.verdict.value,
            "needs_review": self.needs_review,
            "covered_layers": list(self.covered_layers),
            "factors": [factor.as_dict() for factor in self.factors],
            "reasons": list(self.reasons),
        }


def score(inputs: ScoreInput) -> ScoreResult:
    """合成风险分、风险等级与意图分类。

    不变式：``sum(factor.weight for factor in factors)`` 在不超过 100 时
    等于 ``result.score``。
    """
    factors: list[RiskFactor] = []

    if inputs.blacklist_hit:
        factors.append(
            RiskFactor(
                name="blacklist",
                weight=BLACKLIST_WEIGHT,
                source="policy",
                details=("命中本地黑名单",),
            )
        )
    if inputs.threat_intel_hit:
        factors.append(
            RiskFactor(
                name="threat_intel",
                weight=THREAT_INTEL_WEIGHT,
                source="intel",
                details=("命中外部威胁情报",),
            )
        )

    factors.extend(
        _layer_factor(
            name="domain",
            source="domain",
            raw_score=inputs.domain_signals.suspicion if inputs.domain_signals else 0,
            scale=DOMAIN_SCALE,
            details=inputs.domain_signals.reasons if inputs.domain_signals else (),
        )
    )
    factors.extend(
        _layer_factor(
            name="rdap",
            source="rdap",
            raw_score=inputs.rdap_signals.score if inputs.rdap_signals else 0,
            scale=RDAP_SCALE,
            details=inputs.rdap_signals.reasons if inputs.rdap_signals else (),
        )
    )
    factors.extend(
        _layer_factor(
            name="identity",
            source="identity",
            raw_score=(
                inputs.identity_signals.score
                if inputs.identity_signals is not None and inputs.identity_signals.applicable
                else 0
            ),
            scale=IDENTITY_SCALE,
            details=(
                inputs.identity_signals.reasons
                if inputs.identity_signals is not None and inputs.identity_signals.applicable
                else ()
            ),
        )
    )
    factors.extend(
        _layer_factor(
            name="text",
            source="text",
            raw_score=inputs.text_signals.score if inputs.text_signals else 0,
            scale=TEXT_SCALE,
            details=inputs.text_signals.reasons if inputs.text_signals else (),
        )
    )
    factors.extend(
        _layer_factor(
            name="tls",
            source="tls",
            raw_score=inputs.tls_signals.score if inputs.tls_signals else 0,
            scale=TLS_SCALE,
            details=inputs.tls_signals.reasons if inputs.tls_signals else (),
        )
    )
    factors.extend(
        _layer_factor(
            name="icp",
            source="icp",
            raw_score=inputs.icp_signals.score if inputs.icp_signals else 0,
            scale=ICP_SCALE,
            details=inputs.icp_signals.reasons if inputs.icp_signals else (),
        )
    )

    total = min(100, sum(factor.weight for factor in factors))

    # 策略下限：与品牌同名、仅换顶级域 —— 这类候选必须至少落到「可疑」。
    # 理由见 :func:`_tld_impersonation_floor` 的说明。
    floor = _tld_impersonation_floor(inputs, total)
    if floor is not None:
        factors.append(floor)
        total = min(100, total + floor.weight)

    # 身份闸门：已经做了身份比对、但没有任何“复制”证据时，不能仅凭关键词
    # 或弱域名信号升级为高危。封顶通过一个负权因子实现，保持“分数=因子之和”。
    total = _apply_identity_gate(inputs, total, factors)
    # 身份下限：身份证据已经命中时，哪怕其它层很弱，也不能判成“安全”。
    total = _apply_identity_floor(inputs, total, factors)

    intent = classify_intent(inputs, score=total)

    return ScoreResult(
        score=total,
        risk_level=risk_level_for(total),
        intent=intent,
        verdict=verdict_for(total),
        factors=tuple(factors),
        reasons=tuple(dict.fromkeys(d for f in factors for d in f.details)),
        covered_layers=inputs.covered_layers,
    )


def _layer_factor(
    *,
    name: str,
    source: str,
    raw_score: int,
    scale: float,
    details: tuple[str, ...],
) -> list[RiskFactor]:
    """把某一层的原始分折算成一个因子；该层无分或无理由时不产出。"""
    weight = _scaled(raw_score, scale)
    if weight <= 0 or not details:
        return []
    return [RiskFactor(name=name, weight=weight, source=source, details=tuple(details))]


def _tld_impersonation_floor(inputs: ScoreInput, total: int) -> RiskFactor | None:
    """「同名换后缀」的策略下限因子。

    为什么需要下限
    --------------
    域名层单独命中的合成分要被 ×0.40 折算：``brand.org``（与受保护 ``brand.com``
    完全同名、只换后缀）原始可疑度 60，折算后只剩 24 分，落在「低」档并被判 ``SAFE``
    —— 于是最典型的品牌仿冒形态之一会被**静默放行**。合成权重的初衷是压制
    「域名里带品牌词」这类弱信号，但「同名换 TLD」不属于弱信号：竞争者不会无缘无故
    注册你品牌名的另一个后缀。

    为什么不做成「直接抬分」
    ------------------------
    本项目有一条可解释性不变式：**分数 = 各因子权重之和**（不超过 100）。
    因此下限以「补差因子」的形式实现：它出现在因子列表里，人能看到
    「这 11 分是策略下限补的」，而不是莫名多出来的分数。

    :return: 需要补的因子；总分已达阈值或没有该信号时返回 ``None``。
    """
    signals = inputs.domain_signals
    if signals is None or not signals.factors.get("tld_impersonation"):
        return None
    if total >= SUSPICIOUS_THRESHOLD:
        return None
    return RiskFactor(
        name="tld_impersonation_floor",
        weight=SUSPICIOUS_THRESHOLD - total,
        source="policy",
        details=(
            f"与品牌域名同名、仅换顶级域，按策略抬至「可疑」档（下限 {SUSPICIOUS_THRESHOLD} 分）",
        ),
    )


def _apply_identity_gate(inputs: ScoreInput, total: int, factors: list[RiskFactor]) -> int:
    """身份闸门：有基线、已比对、却没有“复制”证据时封顶。

    为什么只封顶、不抬分
    --------------------
    “页面提到品牌”是弱证据，正常新闻、经销商、教程都会命中；而“复制了品牌
    身份”才是仿冒的直接证据。既然本次已经拿到基线并完成比对，那么未命中
    就应当明确压制分数，而不是让关键词/域名层的零散分把它推到高危。

    只在 ``applicable=True`` 时生效：没有基线或没抓到页面属于“没得比”，
    不能据此下结论，否则会把降级变成误判。
    """
    signals = inputs.identity_signals
    if signals is None or not signals.applicable or signals.matched:
        return total
    cap = SUSPICIOUS_THRESHOLD - 1
    if total <= cap:
        return total
    factors.append(
        RiskFactor(
            name="identity_gate",
            weight=cap - total,
            source="policy",
            details=(
                f"已完成身份比对但未发现模板/资源复制证据，按策略封顶 {cap} 分"
                "（品牌提及不等于品牌冒用）",
            ),
        )
    )
    return cap


def _apply_identity_floor(inputs: ScoreInput, total: int, factors: list[RiskFactor]) -> int:
    """身份下限：身份证据命中时，结论至少落到“可疑”。

    为什么需要它：纯图片克隆可能没有文本、没有品牌词、域名也不形近，只有
    图标/模板命中；如果按线性相加，它可能停在 20 分并被放行。身份复制本身
    就是仿冒的直接证据，因此给它一个与“同名换 TLD”同级的策略下限。
    """
    signals = inputs.identity_signals
    if signals is None or not signals.applicable or not signals.matched:
        return total
    if total >= SUSPICIOUS_THRESHOLD:
        return total
    factors.append(
        RiskFactor(
            name="identity_floor",
            weight=SUSPICIOUS_THRESHOLD - total,
            source="policy",
            details=("身份证据已命中，按策略至少列为「可疑」",),
        )
    )
    return SUSPICIOUS_THRESHOLD


def classify_intent(inputs: ScoreInput, *, score: int) -> Intent:
    """判定仿冒意图。

    优先级：投资诈骗 > 钓鱼诈骗 > 品牌侵权。
    依据来自「文本证据 + 域名证据」的组合，而不是单看某一层。
    """
    text = inputs.text_signals
    domain = inputs.domain_signals

    if text is not None and text.has_lure_language:
        return Intent.INVESTMENT_FRAUD
    if text is not None and (text.credential_form or text.credential_hits):
        return Intent.PHISHING

    if domain is not None and score > 0:
        return Intent.BRAND_INFRINGEMENT
    if inputs.blacklist_hit or inputs.threat_intel_hit:
        return Intent.BRAND_INFRINGEMENT
    return Intent.UNKNOWN


def risk_level_for(score_value: int) -> RiskLevel:
    """把分数映射到风险等级。"""
    for threshold, level in RISK_LEVEL_THRESHOLDS:
        if score_value >= threshold:
            return level
    return RiskLevel.UNKNOWN


def verdict_for(score_value: int) -> Verdict:
    """把分数映射到引擎结论。"""
    if score_value >= DANGEROUS_THRESHOLD:
        return Verdict.DANGEROUS
    if score_value >= SUSPICIOUS_THRESHOLD:
        return Verdict.SUSPICIOUS
    return Verdict.SAFE


def _scaled(value: int, scale: float) -> int:
    """按系数缩放并向下取整；0 保持 0。"""
    if value <= 0:
        return 0
    return max(0, int(value * scale))


__all__ = [
    "BLACKLIST_WEIGHT",
    "DANGEROUS_THRESHOLD",
    "IDENTITY_SCALE",
    "RDAP_SCALE",
    "RISK_LEVEL_THRESHOLDS",
    "SCORING_VERSION",
    "SUSPICIOUS_THRESHOLD",
    "RiskFactor",
    "ScoreInput",
    "ScoreResult",
    "classify_intent",
    "risk_level_for",
    "score",
    "verdict_for",
]
