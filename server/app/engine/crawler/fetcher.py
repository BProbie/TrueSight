"""合规安全抓取器。

安全与合规要点（对应方案 §3④、§7④、§4②）
------------------------------------------
1. **逐跳 SSRF 校验**：每一跳（含 302 目标）都重新过一遍 SSRF 裁决，
   避免「首跳被校验、跳转目标却是内网」的经典绕过。
2. **跳转层数上限**：默认 3 跳，超过即判定为风险（方案 §4 明确要求）。
3. **体积上限**：流式读取并截断，防止超大响应打爆内存。
4. **robots 合规**：抓页面前先取 robots.txt；5xx/取不到时保守拒绝。
5. **可注入 HTTP 客户端**：测试用 ``respx`` 打桩，绝不访问真实网络。

残余风险（已在文档标注，属「进阶加固」）
----------------------------------------
本实现是「先解析校验、再让 httpx 自己连接」，理论上存在 TOCTOU 窗口
（校验时的 A 记录与连接时的 A 记录可能不同）。彻底消除需要自定义
transport 做 IP 固定。已通过 :meth:`SsrfGuard.assert_allowed` 的解析结果
回传能力为后续加固预留了接口。
"""

from __future__ import annotations

import re
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin

import httpx

from app.core.config import Settings
from app.core.errors import (
    CrawlDeniedError,
    TrueSightError,
    UpstreamError,
    UpstreamRejectedError,
)
from app.core.logging import get_logger, log_event
from app.engine.crawler.robots import RobotsCache, RobotsDecision
from app.utils.ssrf import SsrfGuard
from app.utils.urls import UrlInfo, normalize_url

logger = get_logger(__name__)

#: 视为重定向的状态码。
REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})

#: 常见字符集缺省值。
DEFAULT_ENCODING = "utf-8"


@dataclass(frozen=True, slots=True)
class FetchResult:
    """一次抓取的结果。"""

    requested_url: str
    final_url: str
    status_code: int
    content_type: str
    text: str
    headers: dict[str, str]
    hops: int
    elapsed_ms: float
    truncated: bool
    robots_allowed: bool = True

    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 300

    @property
    def language(self) -> str:
        """从 ``Content-Language`` 头读取语言标记（缺失时为空）。"""
        return self.headers.get("content-language", "").split(",")[0].strip().lower()

    def summary(self) -> dict[str, Any]:
        """脱敏摘要：不含正文，只保留判定所需的结构信息。"""
        return {
            "final_url": self.final_url,
            "status_code": self.status_code,
            "content_type": self.content_type,
            "content_length": len(self.text),
            "hops": self.hops,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "truncated": self.truncated,
            "robots_allowed": self.robots_allowed,
        }


class SafeFetcher:
    """带合规与 SSRF 防护的 HTTP 抓取器。"""

    def __init__(
        self,
        *,
        settings: Settings,
        ssrf_guard: SsrfGuard | None = None,
        client: httpx.AsyncClient | None = None,
        robots: RobotsCache | None = None,
    ) -> None:
        self._settings = settings
        self._ssrf = ssrf_guard or SsrfGuard.from_settings(settings)
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(
            timeout=httpx.Timeout(settings.crawler.timeout_seconds),
            follow_redirects=False,
        )
        self._robots = robots or RobotsCache(user_agent=settings.crawler.user_agent)

    @property
    def robots(self) -> RobotsCache:
        return self._robots

    async def aclose(self) -> None:
        """关闭内部自建的 HTTP 客户端。"""
        if self._owns_client:
            await self._client.aclose()

    # -- 对外 -------------------------------------------------------------

    async def fetch(self, url: str, *, respect_robots: bool | None = None) -> FetchResult:
        """抓取一个页面。

        :param respect_robots: 覆盖配置；``None`` 表示遵循 ``crawler.respect_robots``。
        :raises SsrfBlockedError: 任一跳的目标命中 SSRF 规则。
        :raises CrawlDeniedError: robots 禁止抓取。
        :raises UpstreamError: 网络失败、跳转超限或上游 5xx。
        :raises UpstreamRejectedError: 上游明确拒绝（4xx）。
        """
        respect = (
            self._settings.crawler.respect_robots if respect_robots is None else respect_robots
        )

        started = time.monotonic()
        current = normalize_url(url)
        self._ssrf.assert_allowed(current)

        if respect:
            await self._ensure_robots(current)

        requested = current.full_url
        max_hops = self._settings.goto.max_redirect_hops
        hops = 0

        while True:
            async with self._stream(current.full_url) as response:
                status = response.status_code
                headers = {key.lower(): value for key, value in response.headers.items()}

                if status in REDIRECT_CODES:
                    location = headers.get("location", "")
                    if not location:
                        raise UpstreamError(
                            f"上游返回 {status} 但缺少 Location",
                            detail={"status_code": status},
                        )
                    hops += 1
                    if hops > max_hops:
                        raise UpstreamError(
                            "跳转层级超过上限，判定为风险",
                            detail={"hops": hops, "max_hops": max_hops},
                        )
                    current = normalize_url(urljoin(current.full_url, location))
                    # 关键：跳转目标必须重新过 SSRF 裁决。
                    self._ssrf.assert_allowed(current)
                    log_event(logger, 20, "跟随跳转", hop=hops, target_host=current.host)
                    continue

                if status >= 500:
                    raise UpstreamError("上游服务异常", detail={"status_code": status})
                if status >= 400:
                    raise UpstreamRejectedError(
                        "上游拒绝了本次抓取", detail={"status_code": status}
                    )

                content_type = headers.get("content-type", "")
                text, truncated = await self._read_body(response, content_type)
                elapsed_ms = (time.monotonic() - started) * 1000
                result = FetchResult(
                    requested_url=requested,
                    final_url=str(response.url),
                    status_code=status,
                    content_type=content_type.split(";")[0].strip().lower(),
                    text=text,
                    headers=headers,
                    hops=hops,
                    elapsed_ms=elapsed_ms,
                    truncated=truncated,
                )
                log_event(
                    logger,
                    20,
                    "抓取完成",
                    final_url=result.final_url,
                    status_code=status,
                    hops=hops,
                    bytes=len(text),
                    truncated=truncated,
                )
                return result

    async def fetch_text(self, url: str, *, respect_robots: bool | None = None) -> str:
        """只取正文文本的便捷方法。"""
        return (await self.fetch(url, respect_robots=respect_robots)).text

    async def fetch_asset(self, url: str, *, max_bytes: int = 262_144) -> tuple[bytes, str]:
        """抓取 favicon/Logo 等图片字节，供品牌身份比对使用。

        与页面抓取共享逐跳 SSRF 校验、跳转上限与超时；不读取 robots：
        图标是页面已经引用的子资源，robots 约束的是“抓取页面内容”的爬虫，
        这里只取同页引用的图片，且仍受体积上限与超时约束。

        :return: ``(图片字节, content_type)``
        :raises SsrfBlockedError: 任一跳命中 SSRF 规则
        :raises UpstreamRejectedError: 上游 4xx，或返回的不是图片
        :raises UpstreamError: 网络失败 / 跳转超限 / 上游 5xx
        """
        limit = max(1, min(max_bytes, 2 * 1024 * 1024))
        current = normalize_url(url)
        self._ssrf.assert_allowed(current)
        hops = 0
        max_hops = self._settings.goto.max_redirect_hops

        while True:
            async with self._stream(current.full_url) as response:
                status = response.status_code
                headers = {key.lower(): value for key, value in response.headers.items()}
                if status in REDIRECT_CODES:
                    location = headers.get("location", "")
                    if not location:
                        raise UpstreamError(
                            f"上游返回 {status} 但缺少 Location",
                            detail={"status_code": status},
                        )
                    hops += 1
                    if hops > max_hops:
                        raise UpstreamError(
                            "跳转层级超过上限",
                            detail={"hops": hops, "max_hops": max_hops},
                        )
                    current = normalize_url(urljoin(current.full_url, location))
                    self._ssrf.assert_allowed(current)
                    continue
                if status >= 500:
                    raise UpstreamError("上游服务异常", detail={"status_code": status})
                if status >= 400:
                    raise UpstreamRejectedError(
                        "上游拒绝了本次抓取", detail={"status_code": status}
                    )

                content_type = headers.get("content-type", "").split(";")[0].strip().lower()
                if content_type and not (
                    content_type.startswith("image/") or content_type == "application/octet-stream"
                ):
                    raise UpstreamRejectedError(
                        "上游返回的不是图片资源",
                        detail={"content_type": content_type},
                    )

                chunks: list[bytes] = []
                total = 0
                async for chunk in response.aiter_bytes():
                    if total + len(chunk) > limit:
                        chunks.append(chunk[: limit - total])
                        total = limit
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                return b"".join(chunks), content_type or "application/octet-stream"

    # -- 内部 -------------------------------------------------------------

    @asynccontextmanager
    async def _stream(self, url: str) -> AsyncIterator[httpx.Response]:
        """发起一次请求，并把所有 ``httpx`` 异常归一化为项目错误类型。

        这条边界很关键：上层（引擎 / 任务调度）不应该认识 ``httpx``，
        否则任何新增的调用点都可能漏掉异常处理。
        """
        try:
            async with self._client.stream(
                "GET",
                url,
                headers=self._request_headers(),
                follow_redirects=False,
            ) as response:
                yield response
        except httpx.HTTPError as exc:
            raise UpstreamError(
                "抓取请求失败",
                detail={"error_type": type(exc).__name__},
                cause=exc,
            ) from exc

    def _request_headers(self) -> dict[str, str]:
        return {
            "User-Agent": self._settings.crawler.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
            "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
            # 明确声明支持的压缩算法：部分站点对缺少该头的请求直接返回 4xx/空体。
            "Accept-Encoding": "gzip, deflate",
        }

    async def _ensure_robots(self, info: UrlInfo) -> None:
        """确保当前 origin 的 robots 规则已就绪；被禁止则直接拒绝抓取。"""
        origin = self._origin_of(info)
        if not self._robots.has(origin):
            await self._load_robots(origin)

        decision: RobotsDecision = self._robots.decide(origin, info.path)
        if not decision.allowed:
            log_event(logger, 30, "robots 禁止抓取", origin=origin, path=info.path)
            raise CrawlDeniedError(decision.reason, detail={"origin": origin, "path": info.path})

    async def _load_robots(self, origin: str) -> None:
        """抓取并缓存 robots.txt；任何异常都转成保守策略，不向上抛出。"""
        robots_url = f"{origin}/robots.txt"
        try:
            robots_info = normalize_url(robots_url)
            self._ssrf.assert_allowed(robots_info)
            async with self._stream(robots_info.full_url) as response:
                if response.status_code >= 500:
                    self._robots.store_deny_all(origin, reason=f"HTTP {response.status_code}")
                    return
                if response.status_code >= 400:
                    self._robots.store_allow_all(origin, reason=f"HTTP {response.status_code}")
                    return
                content_type = response.headers.get("content-type", "")
                text, _truncated = await self._read_body(response, content_type)
            self._robots.store(origin, text)
        except TrueSightError as exc:
            # SSRF 被拦 / 网络失败：无法确认站点是否允许抓取 → 保守拒绝。
            self._robots.store_deny_all(origin, reason=exc.code.value)

    async def _read_body(self, response: httpx.Response, content_type: str) -> tuple[str, bool]:
        """流式读取并截断响应体。"""
        limit = self._settings.crawler.max_body_bytes
        chunks: list[bytes] = []
        total = 0
        truncated = False
        async for chunk in response.aiter_bytes():
            if total + len(chunk) > limit:
                chunks.append(chunk[: limit - total])
                total = limit
                truncated = True
                break
            chunks.append(chunk)
            total += len(chunk)
        return _decode(b"".join(chunks), content_type), truncated

    @staticmethod
    def _origin_of(info: UrlInfo) -> str:
        if info.is_default_port:
            return f"{info.scheme}://{info.host}"
        return f"{info.scheme}://{info.host}:{info.effective_port}"


def _decode(payload: bytes, content_type: str) -> str:
    """按响应头 / HTML meta 声明解码；非法或缺失字符集时回退 UTF-8。

    为什么不能对空 ``charset=`` 抛错：某些站点会返回
    ``Content-Type: text/html; charset=""``。这只是一个畸形的响应头，
    并不代表页面不可访问；把它当成抓取失败会把「可访问但编码不规范」的站点
    误报成「页面抓取失败」。
    """
    encoding = DEFAULT_ENCODING
    for part in content_type.split(";"):
        part = part.strip()
        if part.lower().startswith("charset="):
            declared = part.split("=", 1)[1].strip().strip('"').lower()
            if declared:
                encoding = declared
            break
    if "charset=" not in content_type.lower():
        # 响应头没声明时，尝试页面内 <meta charset="...">（常见于中文站点）。
        head = payload[:4096].decode("ascii", errors="ignore").lower()
        match = re.search(r"<meta[^>]+charset=[\"']?([a-z0-9._-]+)", head)
        if match:
            encoding = match.group(1)
    try:
        return payload.decode(encoding, errors="replace")
    except LookupError:
        return payload.decode(DEFAULT_ENCODING, errors="replace")
