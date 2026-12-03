"""品牌基线服务与仓储的测试。

全部使用假抓取器与内存数据库，不访问网络。
"""

from __future__ import annotations

import pytest
from app.core.errors import CapabilityUnavailableError, InputError
from app.db.models import ProtectedAsset
from app.db.session import Database
from app.engine.contracts import Verdict
from app.engine.crawler.fetcher import FetchResult
from app.engine.pipeline import EngineAssessor
from app.services.brand_profiles import BrandProfileRepository, BrandProfileService
from app.services.lists import ListSnapshot, StaticListRepository
from app.utils.urls import normalize_url

HTML = """
<html><head>
  <title>示例银行 - 登录</title>
  <link rel="icon" href="/static/favicon-32.png">
  <meta property="og:image" content="/static/logo.png">
</head><body>
  <form method="post" action="/login">
    <input name="username" type="text">
    <input name="password" type="password">
    <button>登录</button>
  </form>
  <footer>© 2026 示例银行 客服 400-123-4567</footer>
</body></html>
"""


class FakeFetcher:
    name = "fake"

    def __init__(self, *, html: str = HTML, error: Exception | None = None) -> None:
        self._html = html
        self._error = error
        self.asset_calls: list[str] = []

    async def fetch(self, url: str, *, respect_robots: bool | None = None) -> FetchResult:
        if self._error is not None:
            raise self._error
        return FetchResult(
            requested_url=url,
            final_url=url,
            status_code=200,
            content_type="text/html",
            text=self._html,
            headers={"content-type": "text/html"},
            hops=0,
            elapsed_ms=3.0,
            truncated=False,
        )

    async def fetch_asset(self, url: str, *, max_bytes: int = 262_144) -> tuple[bytes, str]:
        self.asset_calls.append(url)
        return b"fake-image-bytes", "image/png"


def add_asset(database: Database) -> None:
    with database.session_scope() as session:
        session.add(
            ProtectedAsset(
                value="example-bank.com",
                label="示例银行",
                brand_keywords=["示例银行", "example-bank"],
                enabled=True,
                locked=True,
            )
        )


def make_service(database: Database, fetcher: FakeFetcher | None = None) -> BrandProfileService:
    repository = BrandProfileRepository(database)
    return BrandProfileService(
        database=database,
        repository=repository,
        fetcher=fetcher if fetcher is not None else FakeFetcher(),
    )


async def test_capture_builds_and_persists_baseline(database: Database) -> None:
    add_asset(database)
    fetcher = FakeFetcher()
    service = make_service(database, fetcher)

    view = await service.capture(domain="example-bank.com")

    assert view["domain"] == "example-bank.com"
    assert view["has_features"] is True
    assert view["template_tokens"] > 0
    assert view["favicon_hashes"] == 1
    assert view["logo_hashes"] == 1
    assert "示例银行" in view["aliases"]
    assert fetcher.asset_calls

    baselines = service.repository.baselines()
    assert len(baselines) == 1
    assert baselines[0].domain == "example-bank.com"
    assert baselines[0].template_signature
    assert baselines[0].asset_tokens


async def test_capture_requires_registered_asset(database: Database) -> None:
    service = make_service(database)

    with pytest.raises(InputError, match="受保护资产"):
        await service.capture(domain="unknown-brand.com")


async def test_capture_rejects_source_outside_asset(database: Database) -> None:
    add_asset(database)
    service = make_service(database)

    with pytest.raises(InputError, match="必须属于该受保护资产"):
        await service.capture(domain="example-bank.com", source_url="https://evil-login.top/login")


async def test_capture_without_fetcher_is_explicitly_unavailable(database: Database) -> None:
    add_asset(database)
    repository = BrandProfileRepository(database)
    service = BrandProfileService(database=database, repository=repository, fetcher=None)

    with pytest.raises(CapabilityUnavailableError):
        await service.capture(domain="example-bank.com")


async def test_delete_is_idempotent(database: Database) -> None:
    add_asset(database)
    service = make_service(database)
    await service.capture(domain="example-bank.com")

    first = service.delete("example-bank.com")
    second = service.delete("example-bank.com")

    assert first["deleted"] is True
    assert second["deleted"] is False
    assert service.repository.baselines() == ()


async def test_capture_with_js_only_page_warns_but_saves(database: Database) -> None:
    """JS 渲染页面可能没有可提取特征；要明确提示，而不是假装采集成功。"""
    add_asset(database)
    service = make_service(
        database, FakeFetcher(html="<html><body><div id='app'></div></body></html>")
    )

    view = await service.capture(domain="example-bank.com")

    assert view["has_features"] is False
    assert any("JavaScript" in note for note in view["notes"])


async def test_capture_failure_propagates(database: Database) -> None:
    add_asset(database)
    service = make_service(database, FakeFetcher(error=InputError("抓取失败")))

    with pytest.raises(InputError, match="抓取失败"):
        await service.capture(domain="example-bank.com")


async def test_captured_baseline_is_used_by_the_engine(database: Database) -> None:
    """从采集到判定的整条链路：基线落库 → 仓储缓存 → 引擎身份比对。"""
    add_asset(database)
    service = make_service(database)
    await service.capture(domain="example-bank.com")

    assessor = EngineAssessor(
        lists=StaticListRepository(
            ListSnapshot(
                protected_domains=frozenset({"example-bank.com"}),
                brand_labels=frozenset({"示例银行"}),
                brand_keywords=frozenset({"示例银行", "example-bank"}),
            )
        ),
        fetcher=FakeFetcher(),
        tls=None,
        icp=None,
        brands=service.repository,
    )

    result = await assessor.assess(
        normalize_url("https://evil-login.top/login"), protection_level=2
    )

    assert "brand_identity" in result.executed_capabilities
    assert result.factors["identity"]["matched"] is True
    assert result.verdict is Verdict.DANGEROUS
