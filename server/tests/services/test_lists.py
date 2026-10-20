"""``app.services.lists`` 的单元测试。

重点验证快照的**派生品牌信息**：引擎要靠它做形近域名筛查与正文品牌比对，
一旦这里漏了就整条链都判不出仿冒。
"""

from __future__ import annotations

from datetime import timedelta

from app.db.base import utcnow
from app.db.enums import AssetKind, ListEntryKind, ListType
from app.db.models import ListEntry, ProtectedAsset
from app.db.session import Database
from app.services.lists import (
    EMPTY_SNAPSHOT,
    ListRepository,
    ListSnapshot,
    StaticListRepository,
    brand_label_from_domain,
)


def test_brand_label_from_domain_takes_first_registrable_label() -> None:
    assert brand_label_from_domain("example.com") == "example"
    assert brand_label_from_domain("mail.example.co.uk") == "example"
    assert brand_label_from_domain("EXAMPLE.COM") == "example"
    assert brand_label_from_domain("") == ""


def test_empty_snapshot_is_inert() -> None:
    """空名单不应误判任何东西（这是「无配置也能跑」的前提）。"""
    assert EMPTY_SNAPSHOT.is_empty()
    assert EMPTY_SNAPSHOT.is_protected("evil.example") is False
    assert EMPTY_SNAPSHOT.is_whitelisted("evil.example") is False
    assert EMPTY_SNAPSHOT.is_blacklisted("evil.example") is False
    assert EMPTY_SNAPSHOT.brand_keywords == frozenset()


def test_static_repository_echoes_snapshot() -> None:
    repo = StaticListRepository(EMPTY_SNAPSHOT)
    assert repo.snapshot() is EMPTY_SNAPSHOT
    assert repo.snapshot(force_refresh=True) is EMPTY_SNAPSHOT
    assert repo.invalidate() is None


def test_derives_brand_metadata_from_assets_and_dictionary(database: Database) -> None:
    """品牌名/关键词同时来自资产 label、自定义关键词、域名首段与词典集。"""
    with database.session_scope() as session:
        session.add(
            ProtectedAsset(
                kind=AssetKind.DOMAIN,
                value="example.com",
                registrable_domain="example.com",
                label="Example",
                brand_keywords=["示例", "example"],
            )
        )
        session.add(
            ProtectedAsset(
                kind=AssetKind.DOMAIN,
                value="acme.net",
                registrable_domain="acme.net",
            )
        )
        session.add(
            ListEntry(list_type=ListType.DICTIONARY, kind=ListEntryKind.KEYWORD, value="投资")
        )

    snapshot = ListRepository(database, ttl_seconds=0).snapshot()

    assert snapshot.protected_domains == frozenset({"example.com", "acme.net"})
    # 资产 label + 域名可注册域首段
    assert snapshot.brand_labels == frozenset({"example", "acme"})
    # 品牌名 + 自定义关键词 + 词典集
    assert snapshot.brand_keywords == frozenset({"example", "示例", "acme", "投资"})
    assert snapshot.dictionary_terms == frozenset({"投资"})


def test_expired_and_disabled_entries_are_ignored(database: Database) -> None:
    """过期与被停用的条目不得进入快照，否则会导致错误放行/拦截。"""
    with database.session_scope() as session:
        session.add(
            ListEntry(
                list_type=ListType.BLACKLIST,
                kind=ListEntryKind.DOMAIN,
                value="old-bad.example",
                expires_at=utcnow() - timedelta(minutes=1),
            )
        )
        session.add(
            ListEntry(
                list_type=ListType.BLACKLIST,
                kind=ListEntryKind.DOMAIN,
                value="disabled-bad.example",
                enabled=False,
            )
        )
        session.add(
            ListEntry(
                list_type=ListType.BLACKLIST, kind=ListEntryKind.DOMAIN, value="live-bad.example"
            )
        )

    snapshot = ListRepository(database, ttl_seconds=0).snapshot()

    assert snapshot.blacklist_domains == frozenset({"live-bad.example"})


def test_ttl_cache_reuses_snapshot_and_invalidate_forces_reload(database: Database) -> None:
    repository = ListRepository(database, ttl_seconds=300)
    first = repository.snapshot()

    with database.session_scope() as session:
        session.add(
            ListEntry(
                list_type=ListType.BLACKLIST, kind=ListEntryKind.DOMAIN, value="late-bad.example"
            )
        )

    assert repository.snapshot() is first  # 命中 TTL 缓存
    repository.invalidate()
    refreshed = repository.snapshot()
    assert "late-bad.example" in refreshed.blacklist_domains


def test_is_whitelisted_includes_protected_assets() -> None:
    """受保护资产自动锁白：这是「不误伤自家业务」的关键不变式。"""
    snapshot = ListSnapshot(
        protected_domains=frozenset({"example.com"}),
        whitelist_domains=frozenset({"partner.example.org"}),
    )
    assert snapshot.is_whitelisted("pay.example.com")
    assert snapshot.is_whitelisted("partner.example.org")
    assert not snapshot.is_whitelisted("example.net")
