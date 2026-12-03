"""品牌身份基线的读取、采集与持久化。

为什么单独成服务
----------------
* **引擎不直接查库**：:class:`BrandProfileRepository` 把基线做成带 TTL 的内存快照，
  与名单快照同构，``goto`` 热路径不会每个请求都查一次 SQLite。
* **采集需要抓取**：采集官方登录页的模板、资源与图标哈希，属于 I/O 操作，
  放在服务层便于注入假抓取器做离线测试。
* **基线变更必须可见**：采集/删除后主动失效缓存，并返回采集到的特征计数与
  失败说明，避免“以为采集成功了，其实什么都没拿到”。
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from typing import Any

from sqlalchemy import select

from app.core.errors import (
    CapabilityUnavailableError,
    InputError,
    TrueSightError,
)
from app.core.logging import get_logger, log_event
from app.db.base import utcnow
from app.db.models import BrandProfileRecord, ProtectedAsset
from app.db.session import Database
from app.engine.analyzers.brand_identity import (
    BrandBaseline,
    PageIdentity,
    extract_page_identity,
    hash_bytes,
    url_paths,
)
from app.services.lists import brand_label_from_domain
from app.utils.domains import registrable_domain
from app.utils.urls import normalize_url

logger = get_logger(__name__)

#: 单次采集最多抓取的图标/Logo 数量（避免把一次采集拖成图片爬虫）。
MAX_CAPTURE_ASSETS = 3

#: 单张图片的大小上限（256 KiB，足够覆盖 favicon 与常见 Logo）。
MAX_ASSET_BYTES = 262_144


def _normalize_domain(value: str) -> str:
    """域名归一化：小写、去尾点；不是域名时返回空串。"""
    text = (value or "").strip().lower().rstrip(".")
    if not text or "/" in text or ":" in text:
        return ""
    return text


class BrandProfileRepository:
    """品牌基线的持久化与快照缓存。"""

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
        self._cached: tuple[BrandBaseline, ...] | None = None
        self._cached_at: float = 0.0

    def invalidate(self) -> None:
        """采集、删除或资产变更后调用，使快照立即失效。"""
        with self._lock:
            self._cached = None
            self._cached_at = 0.0

    def baselines(self, *, force_refresh: bool = False) -> tuple[BrandBaseline, ...]:
        """返回全部品牌基线（带 TTL 缓存）。"""
        with self._lock:
            now = self._clock()
            if not force_refresh and self._cached is not None and now - self._cached_at < self._ttl:
                return self._cached

        loaded = self._load()
        with self._lock:
            self._cached = loaded
            self._cached_at = self._clock()
        return loaded

    def get(self, domain: str) -> BrandBaseline | None:
        """按域名取一条基线（从缓存中匹配，不额外查库）。"""
        normalized = _normalize_domain(domain)
        for baseline in self.baselines():
            if baseline.domain == normalized:
                return baseline
            if normalized and normalized in {
                _normalize_domain(item) for item in baseline.official_domains
            }:
                return baseline
        return None

    def upsert(self, baseline: BrandBaseline) -> None:
        """写入或更新一条基线。"""
        payload = baseline.as_payload()
        with self._database.session_scope() as session:
            row = session.execute(
                select(BrandProfileRecord).where(BrandProfileRecord.domain == baseline.domain)
            ).scalar_one_or_none()
            if row is None:
                session.add(
                    BrandProfileRecord(
                        domain=baseline.domain,
                        source_url=baseline.source_url,
                        payload=payload,
                        captured_at=utcnow(),
                    )
                )
            else:
                row.source_url = baseline.source_url
                row.payload = payload
                row.captured_at = utcnow()
        self.invalidate()
        log_event(
            logger,
            20,
            "品牌基线已保存",
            domain=baseline.domain,
            template_tokens=len(baseline.template_signature),
            asset_tokens=len(baseline.asset_tokens),
        )

    def delete(self, domain: str) -> bool:
        """删除一条基线；返回是否真的删除了记录。"""
        normalized = _normalize_domain(domain)
        with self._database.session_scope() as session:
            row = session.execute(
                select(BrandProfileRecord).where(BrandProfileRecord.domain == normalized)
            ).scalar_one_or_none()
            if row is None:
                return False
            session.delete(row)
        self.invalidate()
        log_event(logger, 20, "品牌基线已删除", domain=normalized)
        return True

    def records(self) -> list[dict[str, Any]]:
        """管理后台列表视图（直接读库，保证看到最新采集结果）。"""
        with self._database.session_scope() as session:
            rows = list(
                session.execute(
                    select(BrandProfileRecord).order_by(BrandProfileRecord.domain)
                ).scalars()
            )
            return [_record_view(row) for row in rows]

    # -- 内部 -------------------------------------------------------------

    def _load(self) -> tuple[BrandBaseline, ...]:
        with self._database.session_scope() as session:
            rows = list(session.execute(select(BrandProfileRecord)).scalars())
            baselines: list[BrandBaseline] = []
            for row in rows:
                payload = row.payload if isinstance(row.payload, dict) else {}
                baseline = BrandBaseline.from_payload(payload, domain=row.domain)
                if baseline.domain:
                    baselines.append(baseline)
        log_event(logger, logging.DEBUG, "品牌基线快照已刷新", count=len(baselines))
        return tuple(baselines)


class BrandProfileService:
    """基线采集编排（抓取官方页面 → 提取身份特征 → 落库）。"""

    def __init__(
        self,
        *,
        database: Database,
        repository: BrandProfileRepository,
        fetcher: Any | None = None,
    ) -> None:
        self._database = database
        self._repository = repository
        self._fetcher = fetcher

    @property
    def repository(self) -> BrandProfileRepository:
        return self._repository

    def list(self) -> dict[str, Any]:
        """管理后台：基线列表。"""
        items = self._repository.records()
        return {"items": items, "total": len(items)}

    async def capture(
        self,
        *,
        domain: str,
        source_url: str = "",
        aliases: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        """采集一条品牌基线。

        :raises InputError: 域名未登记为受保护资产，或来源地址不属于该资产
        :raises CapabilityUnavailableError: 未启用抓取能力
        """
        normalized = _normalize_domain(domain)
        if not normalized:
            raise InputError("请填写受保护域名（例如 example.com）。")

        asset = self._find_asset(normalized)
        if asset is None:
            raise InputError("请先在「受保护资产」中登记该域名，再采集品牌基线。")

        if self._fetcher is None:
            raise CapabilityUnavailableError("未启用抓取能力，无法采集品牌基线。")

        url = normalize_url(source_url.strip() or f"https://{normalized}/")
        asset_domain = _asset_host(asset.value)
        if registrable_domain(url.host) != asset_domain:
            raise InputError(
                "采集来源必须属于该受保护资产（或其子域），不能把其他站点采成基线。",
                detail={"source_host": url.host, "asset": asset.value},
            )

        fetch_result = await self._fetcher.fetch(url.full_url)
        page = extract_page_identity(fetch_result.text, fetch_result.final_url)

        asset_hashes, notes = await self._capture_asset_hashes(page)
        aliases_value = _collect_aliases(asset, aliases)
        baseline = BrandBaseline(
            domain=normalized,
            official_domains=tuple(dict.fromkeys([normalized, url.host])),
            aliases=aliases_value,
            favicon_hashes=tuple(asset_hashes.get("favicon", ())),
            logo_hashes=tuple(asset_hashes.get("logo", ())),
            favicon_paths=url_paths(page.favicon_urls),
            logo_paths=url_paths(page.logo_urls),
            template_signature=page.form_signature,
            resource_paths=page.resource_paths,
            asset_tokens=page.asset_tokens,
            source_url=url.full_url,
            captured_at=utcnow().isoformat(timespec="seconds"),
        )
        if not baseline.has_features:
            notes.append(
                "官方页面没有提取到可用的身份特征（可能由 JavaScript 渲染）；"
                "建议改用登录页或静态首页重新采集。"
            )

        self._repository.upsert(baseline)
        view = _baseline_view(baseline)
        view["notes"] = notes
        log_event(
            logger,
            20,
            "品牌基线采集完成",
            domain=normalized,
            template_tokens=len(baseline.template_signature),
            asset_tokens=len(baseline.asset_tokens),
            icon_hashes=len(baseline.favicon_hashes) + len(baseline.logo_hashes),
            notes=len(notes),
        )
        return view

    def delete(self, domain: str) -> dict[str, Any]:
        """删除基线；不存在时也返回成功（幂等）。"""
        normalized = _normalize_domain(domain)
        if not normalized:
            raise InputError("请填写要删除的受保护域名。")
        deleted = self._repository.delete(normalized)
        return {"domain": normalized, "deleted": deleted}

    async def _capture_asset_hashes(
        self, page: PageIdentity
    ) -> tuple[dict[str, list[str]], list[str]]:
        """抓取图标/Logo 字节并计算哈希；失败只记说明，不中断采集。"""
        hashes: dict[str, list[str]] = {"favicon": [], "logo": []}
        notes: list[str] = []
        fetch_asset = getattr(self._fetcher, "fetch_asset", None)
        if not callable(fetch_asset):
            if page.favicon_urls or page.logo_urls:
                notes.append("当前抓取器不支持图片字节抓取，视觉证据降级为资源路径比对。")
            return hashes, notes

        targets = [("favicon", url) for url in page.favicon_urls[:2]]
        targets += [("logo", url) for url in page.logo_urls[: MAX_CAPTURE_ASSETS - 2]]
        for kind, url in targets:
            if not url.startswith(("http://", "https://")):
                continue
            try:
                payload, _content_type = await fetch_asset(url, max_bytes=MAX_ASSET_BYTES)
            except (TrueSightError, TimeoutError):
                notes.append(f"图标抓取失败：{url[:120]}")
                continue
            if payload:
                hashes[kind].append(hash_bytes(payload))
        return hashes, notes

    def _find_asset(self, domain: str) -> ProtectedAsset | None:
        """找到域名对应的受保护资产（含子域；以可注册域匹配）。"""
        target = registrable_domain(domain)
        with self._database.session_scope() as session:
            assets = list(
                session.execute(
                    select(ProtectedAsset).where(ProtectedAsset.enabled.is_(True))
                ).scalars()
            )
            for asset in assets:
                if _asset_host(asset.value) == target:
                    return asset
        return None


def _asset_host(value: str) -> str:
    """受保护资产值可能是域名或 URL，统一取出可注册域。"""
    text = (value or "").strip().lower()
    if "://" in text:
        try:
            text = normalize_url(text).host
        except TrueSightError:
            return ""
    return registrable_domain(text.rstrip("."))


def _collect_aliases(asset: ProtectedAsset, extra: tuple[str, ...]) -> tuple[str, ...]:
    """合并资产展示名、关键词、域名首段与调用方补充的别名。"""
    values: list[str] = []
    keywords = asset.brand_keywords or []
    host = _asset_host(asset.value)
    for candidate in (asset.label, *keywords, brand_label_from_domain(host), *extra):
        if not isinstance(candidate, str):
            continue
        text = candidate.strip()
        if len(text) < 2:
            continue
        values.append(text)
    return tuple(dict.fromkeys(values))[:20]


def _record_view(row: BrandProfileRecord) -> dict[str, Any]:
    payload = row.payload if isinstance(row.payload, dict) else {}
    baseline = BrandBaseline.from_payload(payload, domain=row.domain)
    view = _baseline_view(baseline)
    view["source_url"] = row.source_url or baseline.source_url
    view["captured_at"] = (
        row.captured_at.isoformat(timespec="seconds") if row.captured_at else baseline.captured_at
    )
    return view


def _baseline_view(baseline: BrandBaseline) -> dict[str, Any]:
    """面向界面的基线摘要：只给计数与来源，不回传正文/图片。"""
    return {
        "domain": baseline.domain,
        "source_url": baseline.source_url,
        "captured_at": baseline.captured_at,
        "aliases": list(baseline.aliases),
        "template_tokens": len(baseline.template_signature),
        "resource_paths": len(baseline.resource_paths),
        "asset_tokens": len(baseline.asset_tokens),
        "favicon_hashes": len(baseline.favicon_hashes),
        "logo_hashes": len(baseline.logo_hashes),
        "has_features": baseline.has_features,
    }


__all__ = [
    "MAX_ASSET_BYTES",
    "MAX_CAPTURE_ASSETS",
    "BrandProfileRepository",
    "BrandProfileService",
]
