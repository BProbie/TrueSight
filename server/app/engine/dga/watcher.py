"""新注册域名监控。

方案 §4①-II：「对新注册 7 天以内的品牌相关域名自动启用 DGA 检测」。

关键工程决策：**「新注册域名」的获取是一个可插拔的外部依赖**，现实中
需要付费情报源或 CT 日志，不能写死在代码里。因此这里定义
:class:`DomainFeed` 协议，把「数据从哪来」与「如何研判」彻底解耦：

* 生产：可接注册局/情报源的增量接口，或证书透明日志（CT）；
* 离线/测试：用 :class:`StaticDomainFeed` 灌入样本。

这样即使情报源不可用，整个模块依然可以独立测试与运行（分级降级）。
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Protocol

from app.core.errors import InputError
from app.core.logging import get_logger, log_event
from app.db.base import utcnow
from app.engine.dga.screening import DomainSignals, screen_domain
from app.utils.domains import registrable_domain
from app.utils.text import contains_any

logger = get_logger(__name__)

#: 默认监控窗口：7 天（方案明确要求）。
DEFAULT_MAX_AGE_DAYS = 7

#: 默认可疑度门槛：低于该值的候选不产出告警，避免淹没人工审核。
DEFAULT_MIN_SUSPICION = 35

#: 默认行业关键词（中英双语）：高价值品牌集中出现的行业。
#:
#: 这里不是「只认金融」的白名单，而是新域相关性过滤的起点；部署方可以
#: 通过 ``sector_keywords`` 追加自己的行业与品牌词。
DEFAULT_SECTOR_KEYWORDS: tuple[str, ...] = (
    # 金融与支付
    "bank",
    "banking",
    "finance",
    "financial",
    "invest",
    "investment",
    "fund",
    "capital",
    "wealth",
    "trade",
    "trading",
    "forex",
    "crypto",
    "coin",
    "wallet",
    "payment",
    "pay",
    "securities",
    "broker",
    "asset",
    "证券",
    "银行",
    "基金",
    "理财",
    "投资",
    "支付",
    "钱包",
    "财富",
    # 电商与零售
    "shop",
    "store",
    "mall",
    "retail",
    "ecommerce",
    "market",
    "商城",
    "电商",
    "购物",
    # 通信、科技与游戏
    "telecom",
    "mobile",
    "cloud",
    "tech",
    "game",
    "gaming",
    "通信",
    "游戏",
    # 医疗与保险
    "health",
    "medical",
    "hospital",
    "insurance",
    "医疗",
    "保险",
    # 出行与物流
    "travel",
    "hotel",
    "airline",
    "flight",
    "logistics",
    "express",
    "出行",
    "物流",
    # 教育与公共服务
    "edu",
    "university",
    "gov",
    "energy",
    "power",
    "教育",
    "能源",
)


@dataclass(frozen=True, slots=True)
class DomainRecord:
    """一条域名注册记录。"""

    domain: str
    registered_at: datetime | None = None
    source: str = ""

    @property
    def registrable(self) -> str:
        return registrable_domain(self.domain)


class DomainFeed(Protocol):
    """新增域名来源。"""

    name: str

    def fetch(self, *, since: datetime) -> Sequence[DomainRecord]:
        """拉取自 ``since`` 之后新注册的域名。

        :raises TrueSightError: 数据源不可用时；调用方应按降级策略处理。
        """
        ...


class StaticDomainFeed:
    """进程内静态数据源（离线运行与单元测试使用）。"""

    def __init__(self, records: Iterable[DomainRecord], *, name: str = "static") -> None:
        self.name = name
        self._records = list(records)

    def fetch(self, *, since: datetime) -> Sequence[DomainRecord]:
        return list(self._records)


@dataclass(frozen=True, slots=True)
class WatchHit:
    """一条命中。"""

    domain: str
    signals: DomainSignals
    registered_at: datetime | None = None
    age_days: float | None = None
    reason: str = ""

    @property
    def suspicion(self) -> int:
        return self.signals.suspicion

    def as_dict(self) -> dict[str, object]:
        return {
            "domain": self.domain,
            "suspicion": self.suspicion,
            "band": self.signals.band,
            "registered_at": self.registered_at.isoformat() + "Z" if self.registered_at else None,
            "age_days": round(self.age_days, 2) if self.age_days is not None else None,
            "reason": self.reason,
            "signals": self.signals.as_dict(),
        }


@dataclass(frozen=True, slots=True)
class WatchReport:
    """一次监控扫描的完整结果（含被丢弃的原因统计，便于调参）。"""

    feed: str
    scanned: int = 0
    considered: int = 0
    hits: tuple[WatchHit, ...] = ()
    skipped: dict[str, int] = field(default_factory=dict)
    degraded: bool = False

    @property
    def hit_count(self) -> int:
        return len(self.hits)

    def as_dict(self) -> dict[str, object]:
        return {
            "feed": self.feed,
            "scanned": self.scanned,
            "considered": self.considered,
            "hits": [hit.as_dict() for hit in self.hits],
            "skipped": dict(self.skipped),
            "degraded": self.degraded,
        }


class DomainWatcher:
    """对新增域名做「时效 + 相关性 + 可疑度」三重过滤。"""

    def __init__(
        self,
        *,
        brand_domains: Sequence[str],
        keywords: Sequence[str] = (),
        sector_keywords: Sequence[str] = DEFAULT_SECTOR_KEYWORDS,
        max_age_days: int = DEFAULT_MAX_AGE_DAYS,
        min_suspicion: int = DEFAULT_MIN_SUSPICION,
        require_relevance: bool = True,
        max_hits: int = 200,
    ) -> None:
        if not brand_domains:
            raise InputError("brand_domains 不能为空")
        if max_age_days < 1:
            raise InputError("max_age_days 必须 >= 1")
        if not 0 <= min_suspicion <= 100:
            raise InputError("min_suspicion 必须落在 0-100")
        if max_hits < 1:
            raise InputError("max_hits 必须 >= 1")

        self._brand_domains = tuple(brand_domains)
        self._keywords = tuple(keywords)
        self._sector_keywords = tuple(sector_keywords)
        self._max_age_days = max_age_days
        self._min_suspicion = min_suspicion
        self._require_relevance = require_relevance
        self._max_hits = max_hits

    @property
    def max_age_days(self) -> int:
        return self._max_age_days

    def scan(self, feed: DomainFeed, *, now: datetime | None = None) -> WatchReport:
        """扫描一次。

        :raises InputError: ``now`` 与记录时间无法比较时。
        """
        moment = now or utcnow()
        since = moment - timedelta(days=self._max_age_days)

        records = feed.fetch(since=since)
        skipped: dict[str, int] = {}
        hits: list[WatchHit] = []
        considered = 0

        def bump(key: str) -> None:
            skipped[key] = skipped.get(key, 0) + 1

        for record in records:
            domain = registrable_domain(record.domain)
            if not domain:
                bump("invalid_domain")
                continue

            age_days = self._age_in_days(record.registered_at, moment)
            if age_days is not None and age_days > self._max_age_days:
                bump("too_old")
                continue

            if self._require_relevance and not self._is_relevant(domain):
                bump("irrelevant")
                continue

            considered += 1
            signals = screen_domain(
                domain, brand_domains=self._brand_domains, keywords=self._keywords
            )
            if signals.suspicion < self._min_suspicion:
                bump("low_suspicion")
                continue

            hits.append(
                WatchHit(
                    domain=domain,
                    signals=signals,
                    registered_at=record.registered_at,
                    age_days=age_days,
                    reason=signals.reasons[0] if signals.reasons else "命中可疑度阈值",
                )
            )

        hits.sort(key=lambda hit: (-hit.suspicion, hit.domain))
        report = WatchReport(
            feed=getattr(feed, "name", feed.__class__.__name__),
            scanned=len(records),
            considered=considered,
            hits=tuple(hits[: self._max_hits]),
            skipped=skipped,
        )
        log_event(
            logger,
            logging.INFO,
            "新增域名扫描完成",
            feed=report.feed,
            scanned=report.scanned,
            considered=report.considered,
            hits=report.hit_count,
            skipped_total=sum(skipped.values()),
        )
        return report

    # -- 内部 -------------------------------------------------------------

    def _age_in_days(self, registered_at: datetime | None, now: datetime) -> float | None:
        """注册时间未知时返回 ``None``（不臆造年龄，交由后续步骤判定）。"""
        if registered_at is None:
            return None
        reference = registered_at
        if reference.tzinfo is not None:
            reference = reference.astimezone(tz=None).replace(tzinfo=None)
        return max(0.0, (now - reference).total_seconds() / 86400.0)

    def _is_relevant(self, domain: str) -> bool:
        """是否与「高价值行业或受保护品牌」相关。"""
        if contains_any(domain, self._sector_keywords):
            return True
        if contains_any(domain, self._keywords):
            return True
        for brand in self._brand_domains:
            brand_label = brand.split(".")[0]
            if brand_label and brand_label in domain:
                return True
        return False


__all__ = [
    "DEFAULT_MAX_AGE_DAYS",
    "DEFAULT_MIN_SUSPICION",
    "DEFAULT_SECTOR_KEYWORDS",
    "DomainFeed",
    "DomainRecord",
    "DomainWatcher",
    "StaticDomainFeed",
    "WatchHit",
    "WatchReport",
]
