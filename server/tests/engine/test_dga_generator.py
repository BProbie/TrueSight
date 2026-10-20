"""``app.engine.dga.generator`` 的单元测试。

重点：各类手法确实产出预期候选、候选合法且去重、随机性可控（同种子可复现、
不同种子顺序不同）、上限与抽样生效。
"""

from __future__ import annotations

import random

import pytest
from app.core.errors import InputError
from app.engine.dga.generator import (
    COMMON_TLDS,
    DomainGenerator,
    VariantKind,
    confusable_density,
    split_domain,
)
from app.utils.domains import is_valid_hostname

BRAND = "example.com"


def make_generator(seed: int = 20261020, **kwargs: object) -> DomainGenerator:
    return DomainGenerator(rng=random.Random(seed), **kwargs)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 域名拆分
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("domain", "expected"),
    [
        ("example.com", ("example", "com")),
        ("www.example.com", ("example", "com")),
        ("example.co.uk", ("example", "co.uk")),
        ("a.b.example.co.uk", ("example", "co.uk")),
        ("localhost", ("localhost", "com")),
        ("Example.COM.", ("example", "com")),
    ],
)
def test_split_domain(domain: str, expected: tuple[str, str]) -> None:
    assert split_domain(domain) == expected


# ---------------------------------------------------------------------------
# 基本契约
# ---------------------------------------------------------------------------


def test_generate_returns_deduplicated_valid_domains() -> None:
    variants = make_generator().generate(BRAND)

    assert variants, "应至少生成一批候选"
    assert len({variant.domain for variant in variants}) == len(variants)
    for variant in variants:
        assert is_valid_hostname(variant.domain), variant.domain
        assert variant.domain != BRAND


def test_generate_requires_brand_domain() -> None:
    with pytest.raises(InputError):
        make_generator().generate("")
    with pytest.raises(InputError):
        DomainGenerator(max_variants=0)


def test_generate_respects_max_variants() -> None:
    variants = make_generator().generate(BRAND, max_variants=25)
    assert len(variants) == 25


def test_generate_is_deterministic_with_fixed_seed() -> None:
    first = [v.domain for v in make_generator(seed=7).generate(BRAND)]
    second = [v.domain for v in make_generator(seed=7).generate(BRAND)]
    assert first == second


def test_generate_order_is_randomised_across_seeds() -> None:
    """方案要求：引入随机，避免产出顺序固定。"""
    first = [v.domain for v in make_generator(seed=1).generate(BRAND)]
    second = [v.domain for v in make_generator(seed=99).generate(BRAND)]
    assert first != second
    # 但集合应当一致（只是顺序不同）
    assert set(first) == set(second)


def test_generate_can_filter_by_kind() -> None:
    variants = make_generator().generate(BRAND, kinds=frozenset({VariantKind.TLD_SWAP}))
    assert variants
    assert {variant.kind for variant in variants} == {VariantKind.TLD_SWAP}
    assert {variant.domain.split(".", 1)[1] for variant in variants} <= set(COMMON_TLDS)


# ---------------------------------------------------------------------------
# 各手法的具体产出
# ---------------------------------------------------------------------------


def _domains(variants: list[object]) -> set[str]:
    return {variant.domain for variant in variants}  # type: ignore[attr-defined]


def test_homoglyph_variants_are_generated() -> None:
    variants = make_generator().generate(BRAND, kinds=frozenset({VariantKind.HOMOGLYPH}))
    assert variants
    # 至少有一批是 punycode（说明确实用了非 ASCII 同形异义字）
    assert any(variant.domain.startswith("xn--") for variant in variants)


def test_ascii_lookalike_variants_replace_sensitive_characters() -> None:
    generator = make_generator()
    # "example" 里 l 可被 1 / i 替换（注意它本身不含 o）
    domains = _domains(generator.generate(BRAND, kinds=frozenset({VariantKind.ASCII_LOOKALIKE})))
    assert "examp1e.com" in domains
    assert "exampie.com" in domains

    # 含 o 的品牌：o → 0 / q
    google = _domains(
        generator.generate("google.com", kinds=frozenset({VariantKind.ASCII_LOOKALIKE}))
    )
    assert "g0ogle.com" in google
    assert "go0gle.com" in google


def test_multi_char_variants_cover_documented_cases() -> None:
    """文档明确点名 rn↔m、vv↔w、cl↔d，且每种替换独立生效。"""
    generator = make_generator()
    kinds = frozenset({VariantKind.MULTI_CHAR})

    assert "rnail.com" in _domains(generator.generate("mail.com", kinds=kinds))  # m → rn
    assert "nnail.com" in _domains(generator.generate("mail.com", kinds=kinds))  # m → nn
    assert "vvolf.com" in _domains(generator.generate("wolf.com", kinds=kinds))  # w → vv
    assert "clark.com" in _domains(generator.generate("dark.com", kinds=kinds))  # d → cl

    # 反向：rn → m、vv → w、cl → d
    assert "am.com" in _domains(generator.generate("arn.com", kinds=kinds))  # rn → m
    assert "wine.com" in _domains(generator.generate("vvine.com", kinds=kinds))  # vv → w
    assert "dark.com" in _domains(generator.generate("clark.com", kinds=kinds))  # cl → d


def test_omission_variants() -> None:
    variants = make_generator().generate(BRAND, kinds=frozenset({VariantKind.OMISSION}))
    domains = _domains(variants)
    assert "xample.com" in domains  # 去掉 e
    assert "examle.com" in domains  # 去掉 p


def test_repetition_variants() -> None:
    domains = _domains(make_generator().generate(BRAND, kinds=frozenset({VariantKind.REPETITION})))
    assert "eexample.com" in domains
    assert "exxample.com" in domains


def test_transposition_variants() -> None:
    domains = _domains(
        make_generator().generate(BRAND, kinds=frozenset({VariantKind.TRANSPOSITION}))
    )
    assert "xeample.com" in domains  # ex → xe


def test_hyphenation_variants() -> None:
    domains = _domains(make_generator().generate(BRAND, kinds=frozenset({VariantKind.HYPHENATION})))
    assert "e-xample.com" in domains
    assert "exam-ple.com" in domains


def test_affix_variants_cover_security_words() -> None:
    domains = _domains(make_generator().generate(BRAND, kinds=frozenset({VariantKind.AFFIX})))
    assert "example-secure.com" in domains
    assert "example-login.com" in domains
    assert "login-example.com" in domains
    assert "example-finance.com" in domains


def test_tld_swap_variants() -> None:
    domains = _domains(make_generator().generate(BRAND, kinds=frozenset({VariantKind.TLD_SWAP})))
    assert "example.net" in domains
    assert "example.xyz" in domains
    assert "example.com.cn" in domains
    assert "example.com" not in domains  # 原域名不在候选内
    assert all(tld in COMMON_TLDS for tld in [d.split(".", 1)[1] for d in domains])


def test_subdomain_variants_look_official() -> None:
    domains = _domains(make_generator().generate(BRAND, kinds=frozenset({VariantKind.SUBDOMAIN})))
    assert "login.example.com" in domains
    assert "secure.example.com" in domains


# ---------------------------------------------------------------------------
# 距离与辅助
# ---------------------------------------------------------------------------


def test_distance_is_recorded_and_reasonable() -> None:
    variants = make_generator().generate(BRAND, kinds=frozenset({VariantKind.OMISSION}))
    assert all(variant.distance == 1 for variant in variants)


def test_affix_variants_have_larger_distance() -> None:
    variants = make_generator().generate(BRAND, kinds=frozenset({VariantKind.AFFIX}))
    assert all(variant.distance >= 1 for variant in variants)
    assert any(variant.distance > 3 for variant in variants)


def test_confusable_density() -> None:
    assert confusable_density("") == 0.0
    assert confusable_density("oooo") == 1.0
    # "examle" 的每个字符都可被形近替换
    assert confusable_density("example") == 1.0
    # r / f 既无一对一行近字，也不参与多字符混淆
    assert confusable_density("rrrr") == 0.0
    assert 0 < confusable_density("frx") < 1


def test_variant_dict_is_serialisable() -> None:
    variant = make_generator().generate(BRAND, max_variants=1)[0]
    payload = variant.as_dict()
    assert set(payload) == {"domain", "display", "kind", "distance", "description"}
