"""名单快照与缓存。

``goto`` 是高频热路径，绝不能每个请求都查库。这里把白名单 / 黑名单 /
受保护资产 / 词典一次性读入内存，并按 TTL 缓存；管理后台改动名单后调用
:meth:`ListRepository.invalidate` 主动失效。
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import select

from app.core.logging import get_logger, log_event
from app.db.base import utcnow
from app.db.enums import ListType
from app.db.models import ListEntry, ProtectedAsset
from app.db.session import Database
from app.utils.domains import registrable_domain
from app.utils.urls import host_in_set

logger = get_logger(__name__)


def _normalize(values: Iterable[str]) -> frozenset[str]:
    return frozenset(item.strip().lower().rstrip(".") for item in values if item and item.strip())


def brand_label_from_domain(domain: str) -> str:
    """从受保护域名派生品牌名（取可注册域的第一段，例如 ``example.co.uk`` → ``example``）。

    之所以不引入域名切分工具（``split_domain``）而只取第一段，是为了让本模块
    保持在「服务层」，不反向依赖 ``app.engine``，避免两个包互相导入。
    """
    registrable = registrable_domain(domain.strip().lower().rstrip("."))
    return registrable.split(".")[0].strip() if registrable else ""


@dataclass(frozen=True, slots=True)
class ListSnapshot:
    """某一时刻的名单快照（不可变，可安全跨请求共享）。"""

    protected_domains: frozenset[str] = field(default_factory=frozenset)
    whitelist_domains: frozenset[str] = field(default_factory=frozenset)
    blacklist_domains: frozenset[str] = field(default_factory=frozenset)
    dictionary_terms: frozenset[str] = field(default_factory=frozenset)
    #: 品牌名称（人可读专名），由资产 ``label`` 与域名首段派生，用于「标题是否直接
    #: 冒用品牌名」这类判定。
    brand_labels: frozenset[str] = field(default_factory=frozenset)
    #: 品牌关键词（含品牌名、自定义关键词与词典集），用于域名关键词筛查与正文提及计数。
    brand_keywords: frozenset[str] = field(default_factory=frozenset)
    loaded_at: datetime = field(default_factory=utcnow)

    # -- 判定 -------------------------------------------------------------

    def is_protected(self, host: str) -> bool:
        """是否属于「需要保护的资产」（自动锁白）。"""
        return host_in_set(host, self.protected_domains)

    def is_whitelisted(self, host: str) -> bool:
        """是否命中白名单（含受保护资产）。"""
        return self.is_protected(host) or host_in_set(host, self.whitelist_domains)

    def is_blacklisted(self, host: str) -> bool:
        """是否命中黑名单。"""
        return host_in_set(host, self.blacklist_domains)

    def is_empty(self) -> bool:
        return not (self.protected_domains or self.whitelist_domains or self.blacklist_domains)


EMPTY_SNAPSHOT = ListSnapshot()


class ListRepository:
    """名单读取与缓存。"""

    def __init__(
        self,
        database: Database,
        *,
        ttl_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if ttl_seconds < 0:
            raise ValueError("ttl_seconds 不能为负")
        self._database = database
        self._ttl = ttl_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._cached: ListSnapshot | None = None
        self._cached_at: float = 0.0

    @property
    def ttl_seconds(self) -> float:
        return self._ttl

    def invalidate(self) -> None:
        """名单变更后调用，使缓存立即失效。"""
        with self._lock:
            self._cached = None
            self._cached_at = 0.0

    def snapshot(self, *, force_refresh: bool = False) -> ListSnapshot:
        """获取名单快照（带 TTL 缓存）。"""
        with self._lock:
            now = self._clock()
            if not force_refresh and self._cached is not None and now - self._cached_at < self._ttl:
                return self._cached

        snapshot = self._load()
        with self._lock:
            self._cached = snapshot
            self._cached_at = self._clock()
        return snapshot

    # -- 内部 -------------------------------------------------------------

    def _load(self) -> ListSnapshot:
        now = utcnow()
        with self._database.session_scope() as session:
            entries = list(
                session.execute(select(ListEntry).where(ListEntry.enabled.is_(True))).scalars()
            )
            assets = list(
                session.execute(
                    select(ProtectedAsset).where(ProtectedAsset.enabled.is_(True))
                ).scalars()
            )

        buckets: dict[ListType, list[str]] = {
            ListType.WHITELIST: [],
            ListType.BLACKLIST: [],
            ListType.DICTIONARY: [],
        }
        for entry in entries:
            if entry.expires_at is not None and entry.expires_at <= now:
                continue
            buckets.setdefault(entry.list_type, []).append(entry.value)

        protected_domains = _normalize(asset.value for asset in assets)
        dictionary_terms = _normalize(buckets[ListType.DICTIONARY])
        brand_labels: set[str] = set()
        brand_keywords: set[str] = set(dictionary_terms)
        for asset in assets:
            label = asset.label.strip()
            if label:
                brand_labels.add(label)
                brand_keywords.add(label)
            for keyword in asset.brand_keywords or []:
                if isinstance(keyword, str) and keyword.strip():
                    brand_keywords.add(keyword.strip())
            # 域名首段同样视为品牌词，使「example-secure.com」这类拼接域名可被筛查出来。
            derived = brand_label_from_domain(asset.value)
            if derived:
                brand_labels.add(derived)
                brand_keywords.add(derived)

        snapshot = ListSnapshot(
            protected_domains=protected_domains,
            whitelist_domains=_normalize(buckets[ListType.WHITELIST]),
            blacklist_domains=_normalize(buckets[ListType.BLACKLIST]),
            dictionary_terms=dictionary_terms,
            brand_labels=_normalize(brand_labels),
            brand_keywords=_normalize(brand_keywords),
            loaded_at=now,
        )
        log_event(
            logger,
            logging.DEBUG,
            "名单快照已刷新",
            protected=len(snapshot.protected_domains),
            whitelist=len(snapshot.whitelist_domains),
            blacklist=len(snapshot.blacklist_domains),
            brand_keywords=len(snapshot.brand_keywords),
        )
        return snapshot


class StaticListRepository:
    """进程内静态名单（测试与单元场景使用）。"""

    def __init__(self, snapshot: ListSnapshot | None = None) -> None:
        self._snapshot = snapshot or EMPTY_SNAPSHOT

    def snapshot(self, *, force_refresh: bool = False) -> ListSnapshot:
        return self._snapshot

    def invalidate(self) -> None:
        return None
