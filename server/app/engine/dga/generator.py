"""形近域名生成器（DGA）。

方案 §4①-I 要求：基于编辑距离、形近字符替换、同形异义字等策略生成候选集，
并且 **必须引入随机**，避免每次运行的产出顺序固定、造成扫描资源浪费。

因此本模块：

* 生成阶段按「种类」穷举，但会对结果 **去重 + 随机打乱**；
* 对超大的候选空间按 ``max_variants`` **随机抽样**；
* 允许注入 ``random.Random(seed)``，让测试完全确定、生产完全随机。
"""

from __future__ import annotations

import enum
import random
from dataclasses import dataclass

from app.core.errors import InputError
from app.engine.dga.confusables import (
    ASCII_LOOKALIKES,
    MULTI_CHAR_SWAPS,
    UNICODE_HOMOGLYPHS,
    is_confusable_ascii,
)
from app.utils.domains import idna_encode, registrable_domain
from app.utils.text import levenshtein

#: 常见仿冒常用顶级域（与正统品牌域名形成「同 SLD 不同 TLD」的混淆）。
COMMON_TLDS: tuple[str, ...] = (
    "com",
    "net",
    "org",
    "co",
    "io",
    "info",
    "biz",
    "online",
    "site",
    "xyz",
    "top",
    "vip",
    "cc",
    "cn",
    "com.cn",
    "co.uk",
)

#: 常见前后缀（对应文档举例的 ``E-finance`` / ``E-uk`` / ``E-secure``）。
COMMON_AFFIXES: tuple[str, ...] = (
    "login",
    "secure",
    "verify",
    "account",
    "support",
    "service",
    "finance",
    "invest",
    "official",
    "app",
    "www",
    "my",
    "uk",
    "hk",
    "sg",
    "global",
    "online",
)

#: 常见的「看起来像官方入口」的子域前缀。
COMMON_SUBDOMAINS: tuple[str, ...] = (
    "www",
    "login",
    "secure",
    "account",
    "my",
    "portal",
    "sso",
    "web",
)

#: 默认候选上限。真实的形近域名空间在百万量级，必须限流。
DEFAULT_MAX_VARIANTS = 2000

#: 单次生成中，某一类策略允许产生的最大候选数（防止组合爆炸）。
_PER_KIND_CAP = 400


class VariantKind(enum.StrEnum):
    """候选域名的手法分类。"""

    HOMOGLYPH = "homoglyph"  # 同形异义字
    ASCII_LOOKALIKE = "ascii_lookalike"  # ASCII 形近字符
    MULTI_CHAR = "multi_char"  # 多字符混淆（rn/m、vv/w、cl/d）
    OMISSION = "omission"  # 少打一个字符
    REPETITION = "repetition"  # 多打一个字符
    TRANSPOSITION = "transposition"  # 相邻字符换位
    HYPHENATION = "hyphenation"  # 插入连字符
    AFFIX = "affix"  # 加前后缀
    TLD_SWAP = "tld_swap"  # 换顶级域
    SUBDOMAIN = "subdomain"  # 伪装成官方子域


@dataclass(frozen=True, slots=True)
class DomainVariant:
    """一个生成的候选域名。"""

    domain: str  # ASCII / punycode 形式（可直接用于 DNS 查询）
    display: str  # 便于人阅读的原始形式
    kind: VariantKind
    distance: int  # 相对品牌 SLD 的编辑距离
    description: str

    def as_dict(self) -> dict[str, object]:
        return {
            "domain": self.domain,
            "display": self.display,
            "kind": self.kind.value,
            "distance": self.distance,
            "description": self.description,
        }


def split_domain(domain: str) -> tuple[str, str]:
    """把域名拆成 ``(SLD, 后缀)``；后缀保留多段形式（如 ``co.uk``）。"""
    normalized = domain.strip().lower().rstrip(".")
    registrable = registrable_domain(normalized)
    label_count = registrable.count(".") + 1
    parts = registrable.split(".")
    if label_count == 1:  # 单标签（如 localhost）——按「整体 + 默认 com」处理
        return registrable, "com"
    return parts[0], ".".join(parts[1:])


class DomainGenerator:
    """生成品牌域名的形近候选集。"""

    def __init__(
        self,
        *,
        tlds: tuple[str, ...] = COMMON_TLDS,
        affixes: tuple[str, ...] = COMMON_AFFIXES,
        subdomains: tuple[str, ...] = COMMON_SUBDOMAINS,
        max_variants: int = DEFAULT_MAX_VARIANTS,
        rng: random.Random | None = None,
    ) -> None:
        if max_variants < 1:
            raise InputError("max_variants 必须 >= 1")
        if not tlds:
            raise InputError("tlds 不能为空")
        self._tlds = tuple(dict.fromkeys(tld.strip().lower() for tld in tlds))
        self._affixes = tuple(dict.fromkeys(a.strip().lower() for a in affixes))
        self._subdomains = tuple(dict.fromkeys(s.strip().lower() for s in subdomains))
        self._max_variants = max_variants
        self._rng = rng or random.Random()

    @property
    def max_variants(self) -> int:
        return self._max_variants

    def generate(
        self,
        brand_domain: str,
        *,
        max_variants: int | None = None,
        kinds: frozenset[VariantKind] | None = None,
    ) -> list[DomainVariant]:
        """生成候选并随机打乱。

        :param brand_domain: 品牌域名，例如 ``example.com``。
        :param max_variants: 覆盖实例上限。
        :param kinds: 只生成指定手法（缺省为全部）。
        :raises InputError: 品牌域名不合法。
        """
        if not brand_domain or not brand_domain.strip():
            raise InputError("品牌域名不能为空")

        sld, tld = split_domain(brand_domain)
        if not sld:
            raise InputError("无法解析品牌域名", detail={"domain": brand_domain})

        limit = max_variants if max_variants is not None else self._max_variants
        wanted = kinds

        candidates: dict[str, DomainVariant] = {}

        def add(candidate: DomainVariant) -> None:
            if len(candidates) >= limit * 4:
                return
            if candidate.domain == idna_encode(f"{sld}.{tld}"):
                return
            existing = candidates.get(candidate.domain)
            # 同一候选若由多种手法生成，保留编辑距离更小的那条。
            if existing is None or candidate.distance < existing.distance:
                candidates[candidate.domain] = candidate

        for builder in (
            self._homoglyph_variants,
            self._ascii_variants,
            self._multi_char_variants,
            self._omission_variants,
            self._repetition_variants,
            self._transposition_variants,
            self._hyphenation_variants,
            self._affix_variants,
            self._tld_variants,
            self._subdomain_variants,
        ):
            for variant in builder(sld, tld):
                if wanted is not None and variant.kind not in wanted:
                    continue
                add(variant)

        variants = list(candidates.values())
        self._rng.shuffle(variants)
        return variants[:limit]

    # -- 各手法 -----------------------------------------------------------

    def _homoglyph_variants(self, sld: str, tld: str) -> list[DomainVariant]:
        results: list[DomainVariant] = []
        for index, char in enumerate(sld):
            for replacement in UNICODE_HOMOGLYPHS.get(char, ()):
                mutated = sld[:index] + replacement + sld[index + 1 :]
                results.append(
                    self._make(
                        mutated,
                        tld,
                        sld,
                        VariantKind.HOMOGLYPH,
                        f"同形异义字：{char} → {replacement}",
                    )
                )
                if len(results) >= _PER_KIND_CAP:
                    return results
        return results

    def _ascii_variants(self, sld: str, tld: str) -> list[DomainVariant]:
        results: list[DomainVariant] = []
        for index, char in enumerate(sld):
            for replacement in ASCII_LOOKALIKES.get(char, ()):
                mutated = sld[:index] + replacement + sld[index + 1 :]
                results.append(
                    self._make(
                        mutated,
                        tld,
                        sld,
                        VariantKind.ASCII_LOOKALIKE,
                        f"形近字符替换：{char} → {replacement}",
                    )
                )
                if len(results) >= _PER_KIND_CAP:
                    return results
        return results

    def _multi_char_variants(self, sld: str, tld: str) -> list[DomainVariant]:
        results: list[DomainVariant] = []
        for pattern, replacement in MULTI_CHAR_SWAPS:
            if pattern not in sld:
                continue
            mutated = sld.replace(pattern, replacement)
            results.append(
                self._make(
                    mutated,
                    tld,
                    sld,
                    VariantKind.MULTI_CHAR,
                    f"多字符混淆：{pattern} → {replacement}",
                )
            )
            if len(results) >= _PER_KIND_CAP:
                return results
        return results

    def _omission_variants(self, sld: str, tld: str) -> list[DomainVariant]:
        results = [
            self._make(
                sld[:index] + sld[index + 1 :],
                tld,
                sld,
                VariantKind.OMISSION,
                f"漏字：缺少字符 {char}",
            )
            for index, char in enumerate(sld)
        ]
        return results[:_PER_KIND_CAP]

    def _repetition_variants(self, sld: str, tld: str) -> list[DomainVariant]:
        results = [
            self._make(
                sld[: index + 1] + char + sld[index + 1 :],
                tld,
                sld,
                VariantKind.REPETITION,
                f"叠字：重复字符 {char}",
            )
            for index, char in enumerate(sld)
        ]
        return results[:_PER_KIND_CAP]

    def _transposition_variants(self, sld: str, tld: str) -> list[DomainVariant]:
        results: list[DomainVariant] = []
        for index in range(len(sld) - 1):
            if sld[index] == sld[index + 1]:
                continue
            mutated = sld[:index] + sld[index + 1] + sld[index] + sld[index + 2 :]
            results.append(
                self._make(
                    mutated,
                    tld,
                    sld,
                    VariantKind.TRANSPOSITION,
                    f"换位：{sld[index]}{sld[index + 1]} → {sld[index + 1]}{sld[index]}",
                )
            )
        return results[:_PER_KIND_CAP]

    def _hyphenation_variants(self, sld: str, tld: str) -> list[DomainVariant]:
        results: list[DomainVariant] = []
        for index in range(1, len(sld)):
            if sld[index - 1] == "-" or sld[index] == "-":
                continue
            mutated = sld[:index] + "-" + sld[index:]
            results.append(self._make(mutated, tld, sld, VariantKind.HYPHENATION, "插入连字符"))
        return results[:_PER_KIND_CAP]

    def _affix_variants(self, sld: str, tld: str) -> list[DomainVariant]:
        results: list[DomainVariant] = []
        for affix in self._affixes:
            if affix == sld:
                continue
            results.append(
                self._make(f"{sld}-{affix}", tld, sld, VariantKind.AFFIX, f"后缀 -{affix}")
            )
            results.append(
                self._make(f"{affix}-{sld}", tld, sld, VariantKind.AFFIX, f"前缀 {affix}-")
            )
            if len(results) >= _PER_KIND_CAP:
                return results
        return results

    def _tld_variants(self, sld: str, tld: str) -> list[DomainVariant]:
        return [
            self._make(sld, other, sld, VariantKind.TLD_SWAP, f"仿冒顶级域 .{other}")
            for other in self._tlds
            if other != tld
        ][:_PER_KIND_CAP]

    def _subdomain_variants(self, sld: str, tld: str) -> list[DomainVariant]:
        return [
            DomainVariant(
                domain=idna_encode(f"{prefix}.{sld}.{tld}"),
                display=f"{prefix}.{sld}.{tld}",
                kind=VariantKind.SUBDOMAIN,
                distance=0,
                description=f"伪装成官方子域：{prefix}.",
            )
            for prefix in self._subdomains
        ][:_PER_KIND_CAP]

    @staticmethod
    def _make(
        mutated_sld: str,
        tld: str,
        original_sld: str,
        kind: VariantKind,
        description: str,
    ) -> DomainVariant:
        display = f"{mutated_sld}.{tld}"
        return DomainVariant(
            domain=idna_encode(display),
            display=display,
            kind=kind,
            distance=levenshtein(mutated_sld, original_sld, cutoff=8),
            description=description,
        )


def confusable_density(label: str) -> float:
    """标签中「可被形近替换」字符的占比（衡量候选空间大小）。"""
    if not label:
        return 0.0
    return sum(1 for char in label if is_confusable_ascii(char)) / len(label)
