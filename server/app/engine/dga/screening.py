"""候选域名可疑度筛查。

方案 §4①-II 要求「通过域名字符分布熵值、形近字符替换特征甄别恶意高仿域名」。
本模块把这两类特征与编辑距离、品牌词包含、TLD 仿冒等一起，合成一个
**可解释** 的 0-100 可疑度评分。

设计原则
--------
* 纯函数、无副作用、无网络：输入域名与品牌信息，输出结构化结论；
* 每一项加分都对应一条人可读的 ``reasons``，直接支撑「检测结果可解释」；
* 分数与阈值分离：阈值由上层按保护等级决定，本模块只负责度量。
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from app.engine.dga.confusables import CONFUSABLE_CHARS, describe_homoglyph
from app.engine.dga.generator import split_domain
from app.utils.domains import contains_mixed_script, idna_decode, is_punycode_host
from app.utils.entropy import digit_ratio, hyphen_ratio, normalized_entropy
from app.utils.text import contains_any, levenshtein, similarity

#: 归一化熵的判定阈值。
#:
#: 说明：归一化熵随标签变短而天然升高（例如 ``example`` 就有 0.90），
#: 因此必须 **配合最小长度** 使用，否则会把正常品牌词全部误报。
HIGH_ENTROPY_THRESHOLD = 0.90

#: 启用熵判定的最小标签长度。
DGA_MIN_LENGTH = 10

#: 各特征的权重（百分比）。分档：
#: ``>=60`` 高危（进人审/可拦截）、``35-59`` 可疑、``15-34`` 轻微、``<15`` 忽略。
WEIGHTS: dict[str, int] = {
    "tld_impersonation": 60,  # 与品牌 SLD 完全相同，仅换了 TLD —— 最强信号
    "distance_1": 45,
    "distance_2": 25,
    "distance_3": 12,
    "homoglyph": 45,
    "mixed_script": 20,
    "punycode": 10,
    "brand_in_label": 35,
    "keyword_in_label": 10,
    "high_entropy": 15,
    "digit_heavy": 8,
    "hyphenated": 6,
}

#: 可疑度分档阈值。
SUSPICION_THRESHOLDS: tuple[tuple[int, str], ...] = (
    (80, "critical"),
    (60, "high"),
    (35, "medium"),
    (15, "low"),
)


@dataclass(frozen=True, slots=True)
class DomainSignals:
    """一个候选域名的全部筛查特征。"""

    domain: str
    display: str
    sld: str
    tld: str
    brand: str = ""
    edit_distance: int = 0
    similarity: float = 0.0
    normalized_entropy: float = 0.0
    digit_ratio: float = 0.0
    hyphen_ratio: float = 0.0
    homoglyph_hits: tuple[str, ...] = ()
    mixed_script: bool = False
    is_punycode: bool = False
    brand_in_label: bool = False
    keyword: str = ""
    suspicion: int = 0
    reasons: tuple[str, ...] = ()
    factors: dict[str, int] = field(default_factory=dict)

    @property
    def band(self) -> str:
        """可疑度分档（``low`` / ``medium`` / ``high`` / ``critical`` / ``none``）。"""
        return suspicion_band(self.suspicion)

    def as_dict(self) -> dict[str, object]:
        return {
            "domain": self.domain,
            "display": self.display,
            "brand": self.brand,
            "edit_distance": self.edit_distance,
            "similarity": round(self.similarity, 4),
            "normalized_entropy": round(self.normalized_entropy, 4),
            "homoglyph_hits": list(self.homoglyph_hits),
            "mixed_script": self.mixed_script,
            "is_punycode": self.is_punycode,
            "brand_in_label": self.brand_in_label,
            "suspicion": self.suspicion,
            "band": self.band,
            "reasons": list(self.reasons),
        }


def suspicion_band(score: int) -> str:
    """把可疑度映射为分档名。"""
    for threshold, name in SUSPICION_THRESHOLDS:
        if score >= threshold:
            return name
    return "none"


def detect_homoglyphs(display: str) -> tuple[str, ...]:
    """找出展示形式中的同形异义字，并给出人可读描述。"""
    hits: list[str] = []
    for char in display:
        if char in CONFUSABLE_CHARS:
            description = describe_homoglyph(char)
            if description:
                hits.append(description)
    # 去重且保持顺序
    return tuple(dict.fromkeys(hits))


def screen_domain(
    domain: str,
    *,
    brand_domains: Sequence[str] = (),
    keywords: Sequence[str] = (),
) -> DomainSignals:
    """对单个域名做可疑度筛查。

    :param domain: 待筛查域名（可含子域、可为 punycode）。
    :param brand_domains: 受保护的品牌域名，例如 ``("example.com",)``。
    :param keywords: 品牌/行业关键词，例如 ``("example", "shop")``。
    """
    normalized = domain.strip().lower().rstrip(".")
    sld, tld = split_domain(normalized)

    # 展示形式：把 punycode 还原，才能看出同形异义字。
    display_host = idna_decode(normalized)

    best_brand = ""
    best_brand_sld = ""
    best_brand_tld = ""
    best_distance = 99
    best_similarity = 0.0
    for brand in brand_domains:
        candidate_sld, candidate_tld = split_domain(brand)
        if not candidate_sld:
            continue
        distance = levenshtein(sld, candidate_sld, cutoff=10)
        if distance < best_distance:
            best_brand = brand.strip().lower().rstrip(".")
            best_brand_sld = candidate_sld
            best_brand_tld = candidate_tld
            best_distance = distance
            best_similarity = similarity(sld, candidate_sld)

    brand_in_label = bool(best_brand) and brand_sld_in(sld, best_brand_sld)
    keyword = contains_any(sld, keywords) or ""
    homoglyphs = detect_homoglyphs(display_host)

    factors: dict[str, int] = {}
    reasons: list[str] = []

    def add(factor: str, reason: str) -> None:
        factors[factor] = WEIGHTS[factor]
        reasons.append(reason)

    # 1) 同 SLD 不同 TLD —— 最典型的「换后缀仿冒」
    if best_brand and best_distance == 0 and tld != best_brand_tld:
        add("tld_impersonation", f"与品牌域名 {best_brand} 完全同名，仅顶级域不同（.{tld}）")
    elif best_distance == 1:
        add("distance_1", f"与品牌域名 {best_brand} 仅相差 1 个字符")
    elif best_distance == 2:
        add("distance_2", f"与品牌域名 {best_brand} 相差 2 个字符")
    elif best_distance == 3:
        add("distance_3", f"与品牌域名 {best_brand} 相差 3 个字符")

    # 2) 形近字符与同形异义字
    if homoglyphs:
        add("homoglyph", "使用同形异义字仿冒：" + "、".join(homoglyphs))
    if contains_mixed_script(display_host):
        add("mixed_script", "域名混用多种文字系统（同形异义字攻击特征）")
    if is_punycode_host(normalized):
        add("punycode", "域名为 punycode 形式（IDNA 编码，常见于非 ASCII 仿冒域名）")

    # 3) 品牌词/关键词包含
    if brand_in_label:
        add("brand_in_label", f"域名中包含品牌词 {best_brand_sld} 但不完全一致")
    elif keyword:
        add("keyword_in_label", f"域名中包含行业/品牌关键词 {keyword}")

    # 4) 字符分布特征（DGA 特征）
    entropy_value = normalized_entropy(sld)
    if len(sld) >= DGA_MIN_LENGTH and entropy_value >= HIGH_ENTROPY_THRESHOLD:
        add("high_entropy", f"域名字符分布熵值偏高（{entropy_value:.2f}），呈随机化特征")
    digits = digit_ratio(sld)
    if digits > 0.15:
        add("digit_heavy", f"数字占比偏高（{digits:.0%}），常用于混淆")
    hyphens = hyphen_ratio(sld)
    if hyphens > 0:
        add("hyphenated", "域名含连字符，常用于拼接品牌词")

    suspicion = min(100, sum(factors.values()))

    return DomainSignals(
        domain=normalized,
        display=display_host,
        sld=sld,
        tld=tld,
        brand=best_brand,
        edit_distance=best_distance if best_brand else 0,
        similarity=best_similarity,
        normalized_entropy=entropy_value,
        digit_ratio=digits,
        hyphen_ratio=hyphens,
        homoglyph_hits=homoglyphs,
        mixed_script=contains_mixed_script(display_host),
        is_punycode=is_punycode_host(normalized),
        brand_in_label=brand_in_label,
        keyword=keyword,
        suspicion=suspicion,
        reasons=tuple(reasons),
        factors=factors,
    )


def brand_sld_in(sld: str, brand_sld: str) -> bool:
    """品牌词是否「以拼接形式」出现在候选 SLD 中。

    双向包含（覆盖 ``example-secure`` 与 ``ex`` 两种长度关系），
    但 **完全相等不算包含** —— 那就是品牌本尊，由调用方单独处理。
    """
    if not sld or not brand_sld or sld == brand_sld:
        return False
    return brand_sld in sld or sld in brand_sld


def screen_batch(
    domains: Sequence[str],
    *,
    brand_domains: Sequence[str] = (),
    keywords: Sequence[str] = (),
    min_suspicion: int = 0,
) -> list[DomainSignals]:
    """批量筛查，按可疑度降序返回。"""
    results = [
        screen_domain(domain, brand_domains=brand_domains, keywords=keywords) for domain in domains
    ]
    return sorted(
        (item for item in results if item.suspicion >= min_suspicion),
        key=lambda item: (-item.suspicion, item.domain),
    )


__all__ = [
    "HIGH_ENTROPY_THRESHOLD",
    "SUSPICION_THRESHOLDS",
    "WEIGHTS",
    "DomainSignals",
    "brand_sld_in",
    "detect_homoglyphs",
    "screen_batch",
    "screen_domain",
    "suspicion_band",
]
