"""评估流水线的品牌身份集成测试。

验证三件事：
1. 注入品牌基线后，身份比对进入执行计划并结算为 ``executed``；
2. 克隆登录页会被身份证据抬到高危；
3. 只有品牌提及的新闻页会被身份闸门压回低档，而不是凭关键词误报。
"""

from __future__ import annotations

from collections.abc import Sequence

from app.core.degradation import Capability
from app.engine.analyzers.brand_identity import (
    BrandBaseline,
    extract_page_identity,
    url_paths,
)
from app.engine.contracts import Verdict
from app.engine.crawler.fetcher import FetchResult
from app.engine.pipeline import EngineAssessor
from app.services.lists import ListSnapshot, StaticListRepository
from app.utils.urls import normalize_url

OFFICIAL_HTML = """
<html><head>
  <title>示例银行 - 安全登录</title>
  <link rel="icon" href="/static/brand/favicon-32.png">
  <script src="https://static.example.com/assets/portal.js"></script>
</head><body>
  <form method="post" action="/login">
    <input name="username" type="text" placeholder="用户名">
    <input name="password" type="password" placeholder="密码">
    <button>登录</button>
  </form>
  <footer>© 2026 示例银行 客服 400-123-4567</footer>
</body></html>
"""

CLONE_HTML = """
<html><head>
  <title>示例银行 - 登录</title>
  <link rel="icon" href="https://evil-login.top/static/brand/favicon-32.png">
  <script src="https://static.example.com/assets/portal.js"></script>
</head><body>
  <form method="post" action="/login">
    <input name="username" type="text" placeholder="用户名">
    <input name="password" type="password" placeholder="密码">
    <button>登录</button>
  </form>
  <footer>© 2026 示例银行 客服 400-123-4567</footer>
</body></html>
"""

NEWS_HTML = """
<html><head><title>示例银行发布年度报告</title></head>
<body><article>示例银行今日发布年度报告，仅讨论经营情况。</article></body></html>
"""


def snapshot() -> ListSnapshot:
    return ListSnapshot(
        protected_domains=frozenset({"example-bank.com"}),
        brand_labels=frozenset({"示例银行"}),
        brand_keywords=frozenset({"示例银行", "example-bank"}),
    )


class FakeFetcher:
    name = "fake"

    def __init__(self, html: str) -> None:
        self._html = html

    async def fetch(self, url: str, *, respect_robots: bool | None = None) -> FetchResult:
        return FetchResult(
            requested_url=url,
            final_url=url,
            status_code=200,
            content_type="text/html",
            text=self._html,
            headers={"content-type": "text/html"},
            hops=0,
            elapsed_ms=5.0,
            truncated=False,
        )


class StaticBrandProvider:
    def __init__(self, baselines: Sequence[BrandBaseline]) -> None:
        self._baselines = tuple(baselines)

    def baselines(self) -> tuple[BrandBaseline, ...]:
        return self._baselines


def baseline() -> BrandBaseline:
    page = extract_page_identity(OFFICIAL_HTML, "https://www.example-bank.com/login")
    return BrandBaseline(
        domain="example-bank.com",
        official_domains=("example-bank.com",),
        aliases=("示例银行", "example-bank"),
        favicon_paths=url_paths(page.favicon_urls),
        template_signature=page.form_signature,
        resource_paths=page.resource_paths,
        asset_tokens=page.asset_tokens,
        source_url="https://www.example-bank.com/login",
    )


def make_assessor(html: str, *, baselines: Sequence[BrandBaseline] = ()) -> EngineAssessor:
    return EngineAssessor(
        lists=StaticListRepository(snapshot()),
        fetcher=FakeFetcher(html),
        tls=None,
        icp=None,
        brands=StaticBrandProvider(baselines),
    )


async def test_clone_login_page_is_elevated_by_identity_evidence() -> None:
    assessor = make_assessor(CLONE_HTML, baselines=(baseline(),))

    result = await assessor.assess(
        normalize_url("https://evil-login.top/login"), protection_level=2
    )

    assert result.verdict is Verdict.DANGEROUS, {
        "score": result.factors.get("score"),
        "identity": result.factors.get("identity"),
    }
    assert "brand_identity" in result.executed_capabilities
    assert result.factors["identity"]["matched"] is True
    assert result.score >= 60


async def test_news_mention_is_capped_by_identity_gate() -> None:
    assessor = make_assessor(NEWS_HTML, baselines=(baseline(),))

    result = await assessor.assess(
        normalize_url("https://news.example.org/article"), protection_level=2
    )

    assert result.verdict is Verdict.SAFE
    assert result.score < 35
    assert result.factors["identity"]["matched"] is False
    assert any("品牌提及" in reason for reason in result.reasons)


async def test_no_baseline_marks_identity_as_skipped_not_silent() -> None:
    assessor = make_assessor(CLONE_HTML, baselines=())

    result = await assessor.assess(
        normalize_url("https://evil-login.top/login"), protection_level=2
    )

    assert Capability.BRAND_IDENTITY.value in result.skipped_capabilities
    assert any("尚未采集任何品牌基线" in reason for reason in result.reasons)
