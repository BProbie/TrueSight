"""``app.engine.dga.watcher`` 的单元测试。

关注点：三重过滤（时效 / 相关性 / 可疑度）各自生效、统计口径正确、
数据源可插拔、以及注册时间缺失时不做臆造。
"""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from app.core.errors import InputError
from app.engine.dga.watcher import (
    DEFAULT_SECTOR_KEYWORDS,
    DomainRecord,
    DomainWatcher,
    StaticDomainFeed,
    WatchReport,
)

NOW = datetime(2026, 10, 20, 12, 0, 0)
BRAND = "example.com"
BRANDS = (BRAND,)
KEYWORDS = ("example",)


def make_watcher(**kwargs: object) -> DomainWatcher:
    params: dict[str, object] = {
        "brand_domains": BRANDS,
        "keywords": KEYWORDS,
        "min_suspicion": 35,
        "max_age_days": 7,
    }
    params.update(kwargs)
    return DomainWatcher(**params)  # type: ignore[arg-type]


def feed(*records: DomainRecord) -> StaticDomainFeed:
    return StaticDomainFeed(records)


def record(domain: str, *, days_ago: float | None = 1.0) -> DomainRecord:
    registered = None if days_ago is None else NOW - timedelta(days=days_ago)
    return DomainRecord(domain=domain, registered_at=registered, source="unit-test")


# ---------------------------------------------------------------------------
# 时效过滤
# ---------------------------------------------------------------------------


def test_recent_suspicious_domain_is_reported() -> None:
    report = make_watcher().scan(feed(record("example-finance.xyz", days_ago=2)), now=NOW)

    assert report.scanned == 1
    assert report.considered == 1
    assert report.hit_count == 1
    hit = report.hits[0]
    assert hit.domain == "example-finance.xyz"
    assert hit.suspicion >= 35
    assert hit.age_days == pytest.approx(2.0, abs=0.01)
    assert hit.reason


def test_domain_older_than_window_is_skipped() -> None:
    report = make_watcher().scan(feed(record("example-finance.xyz", days_ago=30)), now=NOW)
    assert report.hit_count == 0
    assert report.skipped["too_old"] == 1
    assert report.considered == 0


def test_boundary_age_is_inclusive() -> None:
    report = make_watcher(max_age_days=7).scan(
        feed(record("example-finance.xyz", days_ago=7)), now=NOW
    )
    assert report.skipped.get("too_old") is None
    assert report.considered == 1


def test_missing_registration_time_is_not_invented() -> None:
    """注册时间未知 → 不做年龄推断，仍进入相关性 + 可疑度判定。"""
    report = make_watcher().scan(feed(record("example-finance.xyz", days_ago=None)), now=NOW)
    assert report.hit_count == 1
    assert report.hits[0].registered_at is None
    assert report.hits[0].age_days is None


# ---------------------------------------------------------------------------
# 相关性过滤
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "domain",
    [
        "my-bank-secure.xyz",
        "best-invest-sg.xyz",
        "example-support.xyz",
        "支付安全.xyz",
        "my-shop-center.xyz",
        "game-login.xyz",
    ],
)
def test_sector_or_brand_related_domains_are_considered(domain: str) -> None:
    report = make_watcher().scan(feed(record(domain)), now=NOW)
    assert report.considered == 1


def test_irrelevant_domain_is_skipped() -> None:
    report = make_watcher().scan(feed(record("random-blog-post.xyz")), now=NOW)
    assert report.considered == 0
    assert report.skipped["irrelevant"] == 1


def test_require_relevance_can_be_disabled() -> None:
    report = make_watcher(require_relevance=False).scan(
        feed(record("example-finance.xyz")), now=NOW
    )
    assert report.considered == 1


# ---------------------------------------------------------------------------
# 可疑度过滤
# ---------------------------------------------------------------------------


def test_low_suspicion_domain_is_skipped() -> None:
    report = make_watcher(min_suspicion=60).scan(feed(record("my-finance-hub.xyz")), now=NOW)
    assert report.skipped["low_suspicion"] == 1
    assert report.hit_count == 0


def test_min_suspicion_threshold_is_configurable() -> None:
    strict = make_watcher(min_suspicion=90).scan(feed(record("example.xyz")), now=NOW)
    loose = make_watcher(min_suspicion=20).scan(feed(record("example.xyz")), now=NOW)
    assert loose.hit_count >= strict.hit_count


# ---------------------------------------------------------------------------
# 输出结构
# ---------------------------------------------------------------------------


def test_hits_are_sorted_by_suspicion_desc() -> None:
    records = [
        record("example.xyz", days_ago=1),  # 同 SLD 换 TLD → 高分
        record("example-support.xyz", days_ago=2),  # 加后缀 → 中分
        record("my-bank.xyz", days_ago=3),  # 仅行业词 → 低分
    ]
    report = make_watcher(min_suspicion=1).scan(feed(*records), now=NOW)
    scores = [hit.suspicion for hit in report.hits]
    assert scores == sorted(scores, reverse=True)


def test_max_hits_caps_output() -> None:
    records = [record(f"example-{index}.xyz", days_ago=1) for index in range(20)]
    report = make_watcher(max_hits=5, min_suspicion=1).scan(feed(*records), now=NOW)
    assert report.hit_count == 5


def test_report_is_serialisable() -> None:
    report = make_watcher(min_suspicion=1).scan(feed(record("example.xyz")), now=NOW)
    payload = report.as_dict()
    assert payload["feed"] == "static"
    assert isinstance(payload["hits"], list)
    assert "skipped" in payload


def test_report_carries_feed_name() -> None:
    report = make_watcher().scan(feed(record("example.xyz")), now=NOW)
    assert report.feed == "static"


def test_empty_feed_yields_empty_report() -> None:
    report = make_watcher().scan(feed(), now=NOW)
    assert isinstance(report, WatchReport)
    assert report.scanned == 0
    assert report.hit_count == 0


def test_invalid_domain_is_counted_separately() -> None:
    report = make_watcher().scan(feed(record("", days_ago=1)), now=NOW)
    assert report.skipped["invalid_domain"] == 1


# ---------------------------------------------------------------------------
# 配置校验
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kwargs", "expected_error"),
    [
        ({"brand_domains": ()}, "brand_domains"),
        ({"max_age_days": 0}, "max_age_days"),
        ({"min_suspicion": 101}, "min_suspicion"),
        ({"max_hits": 0}, "max_hits"),
    ],
)
def test_invalid_configuration_rejected(kwargs: dict[str, object], expected_error: str) -> None:
    params: dict[str, object] = {"brand_domains": BRANDS}
    params.update(kwargs)
    if "brand_domains" in kwargs:
        params = dict(kwargs)
    with pytest.raises(InputError):
        DomainWatcher(**params)  # type: ignore[arg-type]


def test_default_sector_keywords_cover_common_industries() -> None:
    """默认词表覆盖金融、电商、游戏等常见高价值行业，而不是只认金融。"""
    assert "银行" in DEFAULT_SECTOR_KEYWORDS
    assert "理财" in DEFAULT_SECTOR_KEYWORDS
    assert "bank" in DEFAULT_SECTOR_KEYWORDS
    assert "shop" in DEFAULT_SECTOR_KEYWORDS
    assert "game" in DEFAULT_SECTOR_KEYWORDS
