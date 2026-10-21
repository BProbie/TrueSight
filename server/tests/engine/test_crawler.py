"""``app.engine.crawler`` 的单元测试：robots 合规与逐跳 SSRF 校验。

全部使用 ``respx`` 打桩，测试不产生任何真实网络请求。
"""

from __future__ import annotations

import httpx
import pytest
import respx
from app.core.config import Settings
from app.core.errors import (
    CrawlDeniedError,
    SsrfBlockedError,
    UpstreamError,
    UpstreamRejectedError,
)
from app.engine.crawler.fetcher import SafeFetcher
from app.engine.crawler.robots import RobotsCache
from app.utils.ssrf import SsrfGuard

PUBLIC_IP = "93.184.216.34"
SITE = "https://demo.test"
ROBOTS_URL = f"{SITE}/robots.txt"
ALLOW_ROBOTS = "User-agent: *\nDisallow: /private\n"
DENY_ROBOTS = "User-agent: *\nDisallow: /\n"


class FakeClock:
    def __init__(self, now: float = 0.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def make_settings(**overrides: object) -> Settings:
    base: dict[str, object] = {"secret_key": "unit-test-key"}
    base.update(overrides)
    return Settings(_env_file=None, **base)  # type: ignore[arg-type]


def public_resolver(_host: str) -> tuple[str, ...]:
    return (PUBLIC_IP,)


# ---------------------------------------------------------------------------
# robots 缓存
# ---------------------------------------------------------------------------


def test_robots_allows_when_no_rules_cached() -> None:
    cache = RobotsCache(user_agent="TrueSight-Test")
    decision = cache.decide(SITE, "/anything")
    assert decision.allowed is True


def test_robots_parses_disallow_rules() -> None:
    cache = RobotsCache(user_agent="TrueSight-Test")
    cache.store(SITE, ALLOW_ROBOTS)

    assert cache.decide(SITE, "/private/x").allowed is False
    assert cache.decide(SITE, "/public").allowed is True


def test_robots_allow_all_and_deny_all() -> None:
    cache = RobotsCache(user_agent="TrueSight-Test")
    cache.store_allow_all(SITE)
    assert cache.decide(SITE, "/any").allowed is True

    cache.invalidate()
    cache.store_deny_all(SITE)
    assert cache.decide(SITE, "/any").allowed is False


def test_robots_cache_expires() -> None:
    clock = FakeClock()
    cache = RobotsCache(user_agent="ua", ttl_seconds=10, clock=clock)
    cache.store(SITE, DENY_ROBOTS)
    assert cache.decide(SITE, "/x").allowed is False

    clock.advance(11)
    assert cache.has(SITE) is False
    assert cache.decide(SITE, "/x").allowed is True


def test_robots_user_agent_specific_rules() -> None:
    cache = RobotsCache(user_agent="TrueSight-Bot")
    cache.store(SITE, "User-agent: TrueSight-Bot\nDisallow: /secret\n")
    assert cache.decide(SITE, "/secret").allowed is False
    assert cache.decide(SITE, "/open").allowed is True


def test_robots_rejects_empty_user_agent() -> None:
    from app.core.errors import InputError

    with pytest.raises(InputError):
        RobotsCache(user_agent="")


# ---------------------------------------------------------------------------
# 抓取：正常路径
# ---------------------------------------------------------------------------


@respx.mock
async def test_fetch_returns_body_and_metadata() -> None:
    respx.get(ROBOTS_URL).mock(return_value=httpx.Response(200, text=ALLOW_ROBOTS))
    respx.get(f"{SITE}/page").mock(
        return_value=httpx.Response(
            200,
            text="<html><title>Hello</title></html>",
            headers={"content-type": "text/html; charset=utf-8"},
        )
    )

    settings = make_settings()
    async with httpx.AsyncClient() as client:
        fetcher = SafeFetcher(
            settings=settings,
            ssrf_guard=SsrfGuard.from_settings(settings, resolver=public_resolver),
            client=client,
        )
        result = await fetcher.fetch(f"{SITE}/page")

    assert result.ok is True
    assert result.status_code == 200
    assert "Hello" in result.text
    assert result.content_type == "text/html"
    assert result.hops == 0
    assert result.truncated is False
    assert result.robots_allowed is True
    assert result.summary()["content_length"] == len(result.text)


@respx.mock
async def test_fetch_tolerates_malformed_empty_charset() -> None:
    """``charset=""`` 是畸形响应头而非抓取失败 —— 不能因此判定页面不可访问。"""
    respx.get(ROBOTS_URL).mock(return_value=httpx.Response(200, text=ALLOW_ROBOTS))
    respx.get(f"{SITE}/empty-charset").mock(
        return_value=httpx.Response(
            200,
            text="<html><title>Still reachable</title></html>",
            headers={"content-type": 'text/html; charset=""'},
        )
    )

    settings = make_settings()
    async with httpx.AsyncClient() as client:
        fetcher = SafeFetcher(
            settings=settings,
            ssrf_guard=SsrfGuard.from_settings(settings, resolver=public_resolver),
            client=client,
        )
        result = await fetcher.fetch(f"{SITE}/empty-charset")

    assert result.ok is True
    assert "Still reachable" in result.text


@respx.mock
async def test_fetch_sniffs_meta_charset_when_header_missing() -> None:
    """响应头未声明字符集时读取 ``<meta charset>``，避免中文页面变成乱码。"""
    respx.get(ROBOTS_URL).mock(return_value=httpx.Response(200, text=ALLOW_ROBOTS))
    body = '<html><head><meta charset="gbk"></head><body>仿冒登录页面</body></html>'
    respx.get(f"{SITE}/cn").mock(
        return_value=httpx.Response(
            200,
            content=body.encode("gbk"),
            headers={"content-type": "text/html"},
        )
    )

    settings = make_settings()
    async with httpx.AsyncClient() as client:
        fetcher = SafeFetcher(
            settings=settings,
            ssrf_guard=SsrfGuard.from_settings(settings, resolver=public_resolver),
            client=client,
        )
        result = await fetcher.fetch(f"{SITE}/cn")

    assert result.ok is True
    assert "仿冒登录页面" in result.text


@respx.mock
async def test_fetch_sends_configured_user_agent() -> None:
    route = respx.get(ROBOTS_URL).mock(return_value=httpx.Response(200, text=ALLOW_ROBOTS))
    page = respx.get(f"{SITE}/ua").mock(return_value=httpx.Response(200, text="ok"))

    settings = make_settings(
        crawler={"user_agent": "TrueSight-BrandProtect/9.9", "respect_robots": True}
    )
    async with httpx.AsyncClient() as client:
        fetcher = SafeFetcher(
            settings=settings,
            ssrf_guard=SsrfGuard.from_settings(settings, resolver=public_resolver),
            client=client,
        )
        await fetcher.fetch(f"{SITE}/ua")

    assert route.called and page.called
    sent_ua = page.calls[0].request.headers.get("user-agent")
    assert sent_ua == "TrueSight-BrandProtect/9.9"


@respx.mock
async def test_fetch_truncates_oversized_body() -> None:
    respx.get(ROBOTS_URL).mock(return_value=httpx.Response(200, text=ALLOW_ROBOTS))
    respx.get(f"{SITE}/big").mock(return_value=httpx.Response(200, text="x" * 5000))

    settings = make_settings(crawler={"max_body_bytes": 1024, "respect_robots": True})
    async with httpx.AsyncClient() as client:
        fetcher = SafeFetcher(
            settings=settings,
            ssrf_guard=SsrfGuard.from_settings(settings, resolver=public_resolver),
            client=client,
        )
        result = await fetcher.fetch(f"{SITE}/big")

    assert result.truncated is True
    assert len(result.text) == 1024


@respx.mock
async def test_fetch_follows_redirects_within_limit() -> None:
    respx.get(ROBOTS_URL).mock(return_value=httpx.Response(200, text=ALLOW_ROBOTS))
    respx.get(f"{SITE}/a").mock(return_value=httpx.Response(302, headers={"location": f"{SITE}/b"}))
    respx.get(f"{SITE}/b").mock(return_value=httpx.Response(301, headers={"location": f"{SITE}/c"}))
    respx.get(f"{SITE}/c").mock(return_value=httpx.Response(200, text="landed"))

    settings = make_settings()
    async with httpx.AsyncClient() as client:
        fetcher = SafeFetcher(
            settings=settings,
            ssrf_guard=SsrfGuard.from_settings(settings, resolver=public_resolver),
            client=client,
        )
        result = await fetcher.fetch(f"{SITE}/a")

    assert result.text == "landed"
    assert result.hops == 2
    assert result.final_url.endswith("/c")


@respx.mock
async def test_fetch_relative_redirect_is_resolved() -> None:
    respx.get(ROBOTS_URL).mock(return_value=httpx.Response(200, text=ALLOW_ROBOTS))
    respx.get(f"{SITE}/dir/start").mock(
        return_value=httpx.Response(302, headers={"location": "../final"})
    )
    respx.get(f"{SITE}/final").mock(return_value=httpx.Response(200, text="done"))

    settings = make_settings()
    async with httpx.AsyncClient() as client:
        fetcher = SafeFetcher(
            settings=settings,
            ssrf_guard=SsrfGuard.from_settings(settings, resolver=public_resolver),
            client=client,
        )
        result = await fetcher.fetch(f"{SITE}/dir/start")

    assert result.text == "done"
    assert result.final_url.endswith("/final")


# ---------------------------------------------------------------------------
# 抓取：安全与合规拒绝
# ---------------------------------------------------------------------------


@respx.mock
async def test_fetch_rejects_redirect_to_private_address() -> None:
    """经典绕过：首跳合法，跳转目标指向内网。"""
    respx.get(ROBOTS_URL).mock(return_value=httpx.Response(200, text=ALLOW_ROBOTS))
    respx.get(f"{SITE}/jump").mock(
        return_value=httpx.Response(302, headers={"location": "http://192.168.1.10/admin"})
    )

    settings = make_settings()
    async with httpx.AsyncClient() as client:
        fetcher = SafeFetcher(
            settings=settings,
            ssrf_guard=SsrfGuard.from_settings(settings, resolver=public_resolver),
            client=client,
        )
        with pytest.raises(SsrfBlockedError):
            await fetcher.fetch(f"{SITE}/jump")


@respx.mock
async def test_fetch_enforces_hop_limit() -> None:
    respx.get(ROBOTS_URL).mock(return_value=httpx.Response(200, text=ALLOW_ROBOTS))
    for index in range(1, 8):
        respx.get(f"{SITE}/h{index}").mock(
            return_value=httpx.Response(302, headers={"location": f"{SITE}/h{index + 1}"})
        )

    settings = make_settings(
        goto={
            "max_redirect_hops": 3,
            "decision_timeout_ms": 1200,
            "ticket_ttl_seconds": 300,
            "human_verify_from_level": 3,
        }
    )
    async with httpx.AsyncClient() as client:
        fetcher = SafeFetcher(
            settings=settings,
            ssrf_guard=SsrfGuard.from_settings(settings, resolver=public_resolver),
            client=client,
        )
        with pytest.raises(UpstreamError) as excinfo:
            await fetcher.fetch(f"{SITE}/h1")

    assert "跳转层级超过上限" in excinfo.value.message


@respx.mock
async def test_fetch_rejects_when_robots_disallows() -> None:
    respx.get(ROBOTS_URL).mock(return_value=httpx.Response(200, text=DENY_ROBOTS))
    page = respx.get(f"{SITE}/private/x").mock(return_value=httpx.Response(200, text="secret"))

    settings = make_settings()
    async with httpx.AsyncClient() as client:
        fetcher = SafeFetcher(
            settings=settings,
            ssrf_guard=SsrfGuard.from_settings(settings, resolver=public_resolver),
            client=client,
        )
        with pytest.raises(CrawlDeniedError):
            await fetcher.fetch(f"{SITE}/private/x")

    assert page.called is False, "被 robots 禁止时不得发起页面请求"


@respx.mock
async def test_respect_robots_can_be_disabled() -> None:
    respx.get(ROBOTS_URL).mock(return_value=httpx.Response(200, text=DENY_ROBOTS))
    respx.get(f"{SITE}/private/x").mock(return_value=httpx.Response(200, text="data"))

    settings = make_settings(crawler={"respect_robots": False})
    async with httpx.AsyncClient() as client:
        fetcher = SafeFetcher(
            settings=settings,
            ssrf_guard=SsrfGuard.from_settings(settings, resolver=public_resolver),
            client=client,
        )
        result = await fetcher.fetch(f"{SITE}/private/x")

    assert result.text == "data"
    assert result.robots_allowed is True


@respx.mock
async def test_missing_robots_is_treated_as_allow() -> None:
    respx.get(ROBOTS_URL).mock(return_value=httpx.Response(404))
    respx.get(f"{SITE}/page").mock(return_value=httpx.Response(200, text="fine"))

    settings = make_settings()
    async with httpx.AsyncClient() as client:
        fetcher = SafeFetcher(
            settings=settings,
            ssrf_guard=SsrfGuard.from_settings(settings, resolver=public_resolver),
            client=client,
        )
        result = await fetcher.fetch(f"{SITE}/page")

    assert result.text == "fine"


@respx.mock
async def test_robots_server_error_blocks_crawling() -> None:
    respx.get(ROBOTS_URL).mock(return_value=httpx.Response(503))
    page = respx.get(f"{SITE}/page").mock(return_value=httpx.Response(200, text="hidden"))

    settings = make_settings()
    async with httpx.AsyncClient() as client:
        fetcher = SafeFetcher(
            settings=settings,
            ssrf_guard=SsrfGuard.from_settings(settings, resolver=public_resolver),
            client=client,
        )
        with pytest.raises(CrawlDeniedError):
            await fetcher.fetch(f"{SITE}/page")

    assert page.called is False


@respx.mock
async def test_private_target_is_blocked_before_any_request() -> None:
    route = respx.get("http://10.0.0.5/robots.txt").mock(return_value=httpx.Response(200, text=""))

    settings = make_settings()
    async with httpx.AsyncClient() as client:
        fetcher = SafeFetcher(
            settings=settings,
            ssrf_guard=SsrfGuard.from_settings(settings, resolver=public_resolver),
            client=client,
        )
        with pytest.raises(SsrfBlockedError):
            await fetcher.fetch("http://10.0.0.5/")

    assert route.called is False


# ---------------------------------------------------------------------------
# 抓取：上游错误归一化
# ---------------------------------------------------------------------------


@respx.mock
async def test_upstream_5xx_is_retryable_error() -> None:
    respx.get(ROBOTS_URL).mock(return_value=httpx.Response(200, text=ALLOW_ROBOTS))
    respx.get(f"{SITE}/boom").mock(return_value=httpx.Response(502))

    settings = make_settings()
    async with httpx.AsyncClient() as client:
        fetcher = SafeFetcher(
            settings=settings,
            ssrf_guard=SsrfGuard.from_settings(settings, resolver=public_resolver),
            client=client,
        )
        with pytest.raises(UpstreamError) as excinfo:
            await fetcher.fetch(f"{SITE}/boom")

    assert excinfo.value.is_retryable is True


@respx.mock
async def test_upstream_4xx_is_not_retryable() -> None:
    respx.get(ROBOTS_URL).mock(return_value=httpx.Response(200, text=ALLOW_ROBOTS))
    respx.get(f"{SITE}/gone").mock(return_value=httpx.Response(404))

    settings = make_settings()
    async with httpx.AsyncClient() as client:
        fetcher = SafeFetcher(
            settings=settings,
            ssrf_guard=SsrfGuard.from_settings(settings, resolver=public_resolver),
            client=client,
        )
        with pytest.raises(UpstreamRejectedError) as excinfo:
            await fetcher.fetch(f"{SITE}/gone")

    assert excinfo.value.is_retryable is False


@respx.mock
async def test_network_failure_is_normalised() -> None:
    respx.get(ROBOTS_URL).mock(side_effect=httpx.ConnectError("dns boom"))

    settings = make_settings()
    async with httpx.AsyncClient() as client:
        fetcher = SafeFetcher(
            settings=settings,
            ssrf_guard=SsrfGuard.from_settings(settings, resolver=public_resolver),
            client=client,
        )
        # robots 取不到 → 保守拒绝（而不是把底层异常抛给调用方）
        with pytest.raises(CrawlDeniedError):
            await fetcher.fetch(f"{SITE}/page")


@respx.mock
async def test_redirect_without_location_is_rejected() -> None:
    respx.get(ROBOTS_URL).mock(return_value=httpx.Response(200, text=ALLOW_ROBOTS))
    respx.get(f"{SITE}/broken").mock(return_value=httpx.Response(302))

    settings = make_settings()
    async with httpx.AsyncClient() as client:
        fetcher = SafeFetcher(
            settings=settings,
            ssrf_guard=SsrfGuard.from_settings(settings, resolver=public_resolver),
            client=client,
        )
        with pytest.raises(UpstreamError):
            await fetcher.fetch(f"{SITE}/broken")


# ---------------------------------------------------------------------------
# 生命周期
# ---------------------------------------------------------------------------


async def test_fetcher_closes_owned_client() -> None:
    settings = make_settings()
    fetcher = SafeFetcher(
        settings=settings,
        ssrf_guard=SsrfGuard.from_settings(settings, resolver=public_resolver),
    )
    await fetcher.aclose()


async def test_injected_client_is_not_closed() -> None:
    settings = make_settings()
    async with httpx.AsyncClient() as client:
        fetcher = SafeFetcher(
            settings=settings,
            ssrf_guard=SsrfGuard.from_settings(settings, resolver=public_resolver),
            client=client,
        )
        await fetcher.aclose()
        # 借用方关闭它不应导致异常
        await client.aclose()
