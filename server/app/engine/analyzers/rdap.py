"""RDAP 域名注册信息（深检路径）。

为什么放在「深检」而不是 goto 快路径
------------------------------------
RDAP 查询要走外部注册局/代理，单次通常几百毫秒到数秒；``goto`` 的预算是秒级，
不能为每个外链都查一次注册信息。因此只在后台扫描、人工复核等 ``allow_llm=True``
的深检路径执行，并把结果缓存；实时判定会明确记录「本次未查询」，而不是假装查过。

信号定位
--------
* 新注册域名（<30 天）是强信号，但不是定罪证据：老域名也可能被入侵；
* 查询失败、无记录都显式跳过，不推断「域名很老/很安全」；
* 所有解析都在本地完成，测试注入假 provider / 假 fetcher，不访问网络。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol, runtime_checkable
from urllib.parse import quote

from app.core.errors import UpstreamError, UpstreamRejectedError
from app.core.logging import get_logger, log_event
from app.utils.domains import registrable_domain

logger = get_logger(__name__)

#: 新注册域名阈值（天）：30 天内为强信号，90 天内为中等信号，一年内为弱信号。
NEW_DOMAIN_DAYS = 30
RECENT_DOMAIN_DAYS = 90
YOUNG_DOMAIN_DAYS = 365

#: 缓存时间（秒）：注册信息变化很慢，缓存 6 小时足够。
DEFAULT_CACHE_TTL_SECONDS = 6 * 60 * 60

#: 默认 RDAP 入口。它按 IANA bootstrap 重定向到对应注册局，避免在代码里硬编码各注册局地址。
DEFAULT_RDAP_ENDPOINT = "https://rdap.org/domain/{domain}"


@dataclass(frozen=True, slots=True)
class RdapRecord:
    """一次 RDAP 查询的结构化结果。"""

    domain: str
    registration: datetime | None = None
    registrar: str = ""
    nameservers: tuple[str, ...] = ()
    statuses: tuple[str, ...] = ()
    source: str = "rdap"

    def summary(self) -> dict[str, object]:
        return {
            "domain": self.domain,
            "registration": self.registration.isoformat() if self.registration else None,
            "registrar": self.registrar,
            "nameservers": list(self.nameservers),
            "statuses": list(self.statuses),
            "source": self.source,
        }


@dataclass(frozen=True, slots=True)
class RdapSignals:
    """RDAP 对评分的贡献（可解释、可降级）。"""

    checked: bool
    age_days: int | None
    score: int
    reasons: tuple[str, ...] = field(default_factory=tuple)

    def summary(self) -> dict[str, object]:
        return {
            "checked": self.checked,
            "age_days": self.age_days,
            "score": self.score,
            "reasons": list(self.reasons),
        }


@runtime_checkable
class RdapProvider(Protocol):
    """RDAP 查询接口；失败请抛项目错误类型。"""

    name: str

    async def lookup(self, domain: str) -> RdapRecord | None: ...


class HttpRdapProvider:
    """通过项目已有的合规抓取器查询 RDAP（逐跳 SSRF + 体积上限 + 超时）。

    复用 :class:`~app.engine.crawler.fetcher.SafeFetcher` 而不是自建 httpx 客户端，
    是为了让 RDAP 查询与页面抓取共享同一套出站安全策略；RDAP 是机器接口，
    不读取 robots（``respect_robots=False``），但仍受 SSRF 与体积上限约束。
    """

    name = "rdap"

    def __init__(
        self,
        *,
        fetcher: Any,
        endpoint: str = DEFAULT_RDAP_ENDPOINT,
        ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
        clock: Any | None = None,
    ) -> None:
        self._fetcher = fetcher
        self._endpoint = endpoint
        self._ttl = ttl_seconds
        self._clock = clock or (lambda: datetime.now(UTC).timestamp())
        self._cache: dict[str, tuple[float, RdapRecord | None]] = {}

    async def lookup(self, domain: str) -> RdapRecord | None:
        """查询域名注册信息；命中缓存直接返回，404/无记录返回 ``None``。"""
        host = registrable_domain(domain.strip().lower().rstrip(".")) or domain.strip().lower()
        if not host:
            return None

        now = float(self._clock())
        cached = self._cache.get(host)
        if cached is not None and now - cached[0] < self._ttl:
            return cached[1]

        url = self._endpoint.format(domain=quote(host))
        try:
            result = await self._fetcher.fetch(url, respect_robots=False)
        except UpstreamRejectedError as error:
            if error.detail.get("status_code") == 404:
                self._cache[host] = (now, None)
                return None
            raise

        record = parse_rdap(result.text, domain=host)
        self._cache[host] = (now, record)
        log_event(
            logger,
            20,
            "RDAP 查询完成",
            domain=host,
            age_days=(
                (datetime.now(UTC).replace(tzinfo=None) - record.registration).days
                if record.registration
                else None
            ),
        )
        return record


def parse_rdap(payload: str, *, domain: str) -> RdapRecord:
    """解析 RDAP JSON；字段缺失按空处理，格式错误抛项目错误。"""
    try:
        data = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise UpstreamError("RDAP 返回的不是合法 JSON", cause=exc) from exc
    if not isinstance(data, dict):
        raise UpstreamError("RDAP 返回结构不符合预期")

    registration = _event_date(data.get("events"), "registration")
    registrar = _registrar_name(data.get("entities"))
    nameservers = tuple(
        str(item.get("ldhName") or "").lower()
        for item in data.get("nameservers") or []
        if isinstance(item, dict) and item.get("ldhName")
    )
    statuses = tuple(str(item).lower() for item in data.get("status") or [] if item)
    return RdapRecord(
        domain=domain,
        registration=registration,
        registrar=registrar,
        nameservers=nameservers,
        statuses=statuses,
        source="rdap",
    )


def analyze_rdap(record: RdapRecord, *, now: datetime | None = None) -> RdapSignals:
    """把注册时间转成可解释的年龄信号。"""
    if record.registration is None:
        return RdapSignals(
            checked=True,
            age_days=None,
            score=0,
            reasons=("RDAP 未返回注册时间，本次不据此加分。",),
        )
    current = now or datetime.now(UTC).replace(tzinfo=None)
    age_days = max(0, (current - record.registration).days)
    reasons: list[str] = [
        f"域名注册于 {record.registration.date().isoformat()}（约 {age_days} 天）"
    ]
    if age_days <= NEW_DOMAIN_DAYS:
        score = 70
        reasons.append("域名注册不足 30 天，属于新注册域名")
    elif age_days <= RECENT_DOMAIN_DAYS:
        score = 45
        reasons.append("域名注册不足 90 天，时效性较强")
    elif age_days <= YOUNG_DOMAIN_DAYS:
        score = 20
        reasons.append("域名注册不足一年")
    else:
        score = 0
        reasons.append("域名注册时间较长，不据此加分")
    return RdapSignals(checked=True, age_days=age_days, score=score, reasons=tuple(reasons))


def _event_date(events: Any, action: str) -> datetime | None:
    if not isinstance(events, list):
        return None
    for event in events:
        if not isinstance(event, dict):
            continue
        if str(event.get("eventAction") or "").lower() != action:
            continue
        raw = event.get("eventDate")
        if not isinstance(raw, str):
            continue
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            continue
        if parsed.tzinfo is not None:
            return parsed.astimezone(UTC).replace(tzinfo=None)
        return parsed
    return None


def _registrar_name(entities: Any) -> str:
    if not isinstance(entities, list):
        return ""
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        roles = [str(role).lower() for role in entity.get("roles") or []]
        if "registrar" not in roles:
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for item in vcard[1]:
                if (
                    isinstance(item, list)
                    and item
                    and str(item[0]).lower() == "fn"
                    and len(item) >= 4
                ):
                    return str(item[3]).strip()
        handle = str(entity.get("handle") or "").strip()
        if handle:
            return handle
    return ""


__all__ = [
    "DEFAULT_CACHE_TTL_SECONDS",
    "DEFAULT_RDAP_ENDPOINT",
    "HttpRdapProvider",
    "RdapProvider",
    "RdapRecord",
    "RdapSignals",
    "analyze_rdap",
    "parse_rdap",
]
