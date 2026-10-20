"""robots.txt 合规检查。

方案 §7④ 要求「注意网页爬虫的合规性」。这里的做法是：
**先取 robots.txt，再决定是否允许抓取**，而不是抓完再补声明。

遵循 RFC 9309 的关键取舍
------------------------
* robots.txt 返回 4xx（不存在）→ 视为「无限制」，允许抓取；
* robots.txt 返回 5xx 或网络失败 → 视为「站点状态不明」，**保守拒绝**抓取；
* 解析结果按 origin 缓存，避免每个 URL 都重取一次 robots.txt。
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from urllib.robotparser import RobotFileParser

from app.core.errors import InputError
from app.core.logging import get_logger, log_event

logger = get_logger(__name__)

#: robots.txt 缓存默认有效期（秒）。
DEFAULT_TTL_SECONDS = 3600.0


@dataclass(frozen=True, slots=True)
class RobotsDecision:
    """一次 robots 判定。"""

    allowed: bool
    reason: str
    crawl_delay: float | None = None


class RobotsCache:
    """按 origin 缓存 robots 规则。"""

    def __init__(
        self,
        *,
        user_agent: str,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not user_agent:
            raise InputError("user_agent 不能为空")
        if ttl_seconds < 0:
            raise InputError("ttl_seconds 不能为负")
        self._user_agent = user_agent
        self._ttl = ttl_seconds
        self._clock = clock
        self._entries: dict[str, tuple[RobotFileParser, float]] = {}

    @property
    def user_agent(self) -> str:
        return self._user_agent

    # -- 写入 -------------------------------------------------------------

    def store(self, origin: str, raw_text: str) -> None:
        """解析并缓存一份 robots.txt。"""
        key = _origin_key(origin)
        parser = RobotFileParser()
        # 逐行喂入而不是 set_url()，避免解析器再去发起真实网络请求。
        parser.parse(raw_text.splitlines())
        self._entries[key] = (parser, self._clock())
        log_event(logger, 20, "robots.txt 已缓存", origin=key, bytes=len(raw_text))

    def store_allow_all(self, origin: str, *, reason: str = "robots 不存在") -> None:
        """robots.txt 不存在（4xx）→ 视为无限制。

        注意：``RobotFileParser.can_fetch`` 在 ``last_checked == 0``（即从未
        ``parse`` 过）时会返回 False。因此这里必须显式 ``parse([])``，
        否则「允许」策略会静默变成「拒绝」。
        """
        parser = RobotFileParser()
        parser.parse([])
        self._entries[_origin_key(origin)] = (parser, self._clock())
        log_event(logger, 20, "robots.txt 缺失，按无限制处理", origin=origin, reason=reason)

    def store_deny_all(self, origin: str, *, reason: str = "robots 不可用") -> None:
        """robots.txt 不可用（5xx / 网络失败）→ 保守拒绝。"""
        parser = RobotFileParser()
        parser.parse(["User-agent: *", "Disallow: /"])
        self._entries[_origin_key(origin)] = (parser, self._clock())
        log_event(logger, 30, "robots.txt 不可用，保守拒绝抓取", origin=origin, reason=reason)

    # -- 查询 -------------------------------------------------------------

    def has(self, origin: str) -> bool:
        """是否已有（未过期的）规则。"""
        key = _origin_key(origin)
        entry = self._entries.get(key)
        if entry is None:
            return False
        if self._ttl and self._clock() - entry[1] >= self._ttl:
            self._entries.pop(key, None)
            return False
        return True

    def decide(self, origin: str, path: str) -> RobotsDecision:
        """判定某个路径是否允许抓取。

        未缓存任何规则时返回「允许」——调用方应先 :meth:`store` 系列方法；
        这里选择宽松默认，避免因为缺少 robots 而阻断正常业务。
        """
        key = _origin_key(origin)
        entry = self._entries.get(key)
        if entry is None:
            return RobotsDecision(True, "尚无 robots 规则，暂按允许处理")

        parser, fetched_at = entry
        if self._ttl and self._clock() - fetched_at >= self._ttl:
            self._entries.pop(key, None)
            return RobotsDecision(True, "robots 规则已过期，按允许处理")

        target = f"{key}{path or '/'}"
        if parser.can_fetch(self._user_agent, target):
            return RobotsDecision(True, "robots 允许抓取", parser.crawl_delay(self._user_agent))
        return RobotsDecision(False, "robots 禁止抓取该路径", None)

    def invalidate(self, origin: str | None = None) -> None:
        """清除缓存（名单或站点策略变化后调用）。"""
        if origin is None:
            self._entries.clear()
        else:
            self._entries.pop(_origin_key(origin), None)

    def tracked_origins(self) -> Iterable[str]:
        return tuple(self._entries)


def _origin_key(origin: str) -> str:
    """归一化 origin：小写、去尾斜杠。"""
    return origin.strip().rstrip("/").lower()
