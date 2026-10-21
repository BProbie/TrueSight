"""SSRF 防护。

任何由外部输入驱动的出站请求（``goto`` 的 ``to``、``report`` 的 ``target``、
引擎抓取的目标）都必须先过这一关。

防护维度
--------
1. **协议白名单** —— 只允许 ``http`` / ``https``。
2. **端口白名单** —— 默认仅 80 / 443，避免打到内网管理端口。
3. **网段黑名单** —— 回环、链路本地、私网、保留、组播，以及云元数据地址。
4. **DNS 重绑定防护** —— 先解析、再校验、并把解析结果回传给调用方用于连接固定
   （``resolved_ips``），避免「校验用 A 记录、连接用 B 记录」的经典绕过。
5. **解析失败策略** —— 默认 fail-closed（拒绝），可按需放宽。

本模块不做任何隐式的网络调用：默认解析器可被注入替换，便于测试与离线运行。
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass
from typing import Any

from app.core.config import Settings
from app.core.errors import (
    InputError,
    SsrfBlockedError,
    TrueSightError,
    UpstreamError,
    to_truesight_error,
)
from app.core.logging import get_logger, log_event
from app.utils.domains import METADATA_HOSTNAMES
from app.utils.urls import DEFAULT_PORTS, UrlInfo, normalize_url

logger = get_logger(__name__)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

#: 解析器签名：主机名 → IP 列表。
Resolver = Callable[[str], Sequence[str]]

#: 无论任何策略都必须拦截的网段（回环、链路本地/元数据、未指定、组播、保留）。
ALWAYS_BLOCKED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::ffff:0:0/96"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("100::/64"),
    ipaddress.ip_network("2001:db8::/32"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)

#: 仅在 ``block_private_networks=True`` 时额外拦截（RFC1918、CGNAT、ULA、文档网段）。
PRIVATE_EXTRA_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.88.99.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("fc00::/7"),
)


def parse_ip(value: str) -> IPAddress | None:
    """解析 IP 字面量；失败返回 ``None``。

    IPv4-mapped IPv6（``::ffff:1.2.3.4``）会归一为对应的 IPv4 地址，
    防止用映射形式绕过 IPv4 网段黑名单。
    """
    candidate = value.strip().strip("[]")
    if not candidate:
        return None
    try:
        parsed: IPAddress = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        return parsed.ipv4_mapped
    return parsed


def is_blocked_ip(value: str, *, block_private_networks: bool = True) -> bool:
    """该 IP 是否属于受限网段。"""
    parsed = parse_ip(value)
    if parsed is None:
        return False

    if parsed.is_loopback or parsed.is_link_local or parsed.is_multicast or parsed.is_unspecified:
        return True
    if any(parsed in network for network in ALWAYS_BLOCKED_NETWORKS):
        return True

    if block_private_networks:
        if parsed.is_private or parsed.is_reserved:
            return True
        if any(parsed in network for network in PRIVATE_EXTRA_NETWORKS):
            return True
    return False


def _dns_lookup(host: str, timeout: float) -> tuple[str, ...]:
    """基于 dnspython 的默认解析器（惰性导入，避免无谓的启动开销）。"""
    import dns.exception
    import dns.resolver

    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout

    found: set[str] = set()
    for record_type in ("A", "AAAA"):
        try:
            answers = resolver.resolve(host, record_type, lifetime=timeout)
        except dns.exception.DNSException:
            continue
        except Exception:
            continue
        found.update(str(answer).rstrip(".") for answer in answers)

    if not found:
        raise UpstreamError("DNS 解析未返回任何地址", detail={"host": host})
    return tuple(sorted(found))


def resolve_host(
    host: str,
    *,
    timeout: float = 3.0,
    resolver: Resolver | None = None,
) -> tuple[str, ...]:
    """解析主机名到 IP 列表。可注入 ``resolver`` 以便测试与离线运行。"""
    if resolver is not None:
        return tuple(str(item) for item in resolver(host))
    return _dns_lookup(host, timeout)


@dataclass(frozen=True, slots=True)
class SsrfVerdict:
    """一次 SSRF 裁决结果。"""

    allowed: bool
    reason: str = ""
    resolved_ips: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "resolved_count": len(self.resolved_ips),
        }


class SsrfGuard:
    """把配置固化成可复用的裁决器。"""

    def __init__(
        self,
        *,
        allowed_schemes: Collection[str] = ("http", "https"),
        allowed_ports: Collection[int] = (80, 443),
        block_private_networks: bool = True,
        resolver: Resolver | None = None,
        resolve_timeout: float = 3.0,
        on_resolve_error: str = "block",
    ) -> None:
        schemes = {str(item).lower() for item in allowed_schemes if str(item).strip()}
        if not schemes:
            raise InputError("allowed_schemes 不能为空")
        ports = {int(item) for item in allowed_ports}
        if not ports:
            raise InputError("allowed_ports 不能为空")
        if on_resolve_error not in {"block", "allow"}:
            raise InputError("on_resolve_error 只能是 'block' 或 'allow'")

        self._schemes = frozenset(schemes)
        self._ports = frozenset(ports)
        self._block_private = block_private_networks
        self._resolver = resolver
        self._timeout = resolve_timeout
        self._on_resolve_error = on_resolve_error

    # -- 构造 -------------------------------------------------------------

    @classmethod
    def from_settings(cls, settings: Settings, **overrides: Any) -> SsrfGuard:
        """依据全局设置构造（可在测试中通过 ``overrides`` 覆盖）。"""
        params: dict[str, Any] = {
            "allowed_schemes": settings.ssrf.scheme_set,
            "allowed_ports": settings.ssrf.port_set,
            "block_private_networks": settings.ssrf.block_private_networks,
        }
        params.update(overrides)
        return cls(**params)

    # -- 查询 -------------------------------------------------------------

    @property
    def allowed_ports(self) -> frozenset[int]:
        return self._ports

    @property
    def block_private_networks(self) -> bool:
        return self._block_private

    # -- 裁决 -------------------------------------------------------------

    def check(self, info: UrlInfo, *, resolved_ips: Sequence[str] | None = None) -> SsrfVerdict:
        """对已规范化的 URL 做安全裁决。

        :param resolved_ips: 调用方已解析好的 IP；传入可跳过内部解析并固定连接目标。
        """
        if info.scheme not in self._schemes:
            return SsrfVerdict(False, "协议不在白名单内")
        if info.effective_port not in self._ports:
            return SsrfVerdict(False, "端口不在白名单内")
        if info.host in METADATA_HOSTNAMES:
            return SsrfVerdict(False, "命中云元数据主机名黑名单")

        if info.is_ip:
            if is_blocked_ip(info.host, block_private_networks=self._block_private):
                return SsrfVerdict(False, "目标 IP 属于受限网段", (info.host,))
            return SsrfVerdict(True, "", (info.host,))

        if resolved_ips is not None:
            # 调用方显式提供解析结果时，视为权威结论；空结果按 fail-closed 处理。
            ips = tuple(str(item) for item in resolved_ips)
            if not ips:
                return SsrfVerdict(False, "解析结果为空")
        else:
            ips = self._resolve_or_policy(info.host)
            if not ips:
                # 仅在 on_resolve_error="allow" 时才会走到这里。
                return SsrfVerdict(True, "解析失败但策略允许放行", ())

        for ip in ips:
            if is_blocked_ip(ip, block_private_networks=self._block_private):
                return SsrfVerdict(False, "域名解析结果命中受限网段", ips)
        return SsrfVerdict(True, "", ips)

    def assert_allowed(
        self, info: UrlInfo, *, resolved_ips: Sequence[str] | None = None
    ) -> SsrfVerdict:
        """同 :meth:`check`，但不通过时抛出 :class:`SsrfBlockedError`。

        异常里的 ``detail`` 仅在调试模式下对外暴露，避免把内网地址回显给攻击者。
        """
        verdict = self.check(info, resolved_ips=resolved_ips)
        if not verdict.allowed:
            log_event(logger, logging.WARNING, "SSRF 拦截", host=info.host, reason=verdict.reason)
            raise SsrfBlockedError(
                f"目标被 SSRF 防护拦截: {verdict.reason}",
                detail={"host": info.host, "reason": verdict.reason},
            )
        return verdict

    def check_url_string(self, raw: str) -> tuple[UrlInfo, SsrfVerdict]:
        """便捷方法：先规范化再裁决。"""
        info = normalize_url(raw, allowed_schemes=self._schemes)
        return info, self.check(info)

    # -- 内部 -------------------------------------------------------------

    def _resolve_or_policy(self, host: str) -> tuple[str, ...]:
        try:
            ips = resolve_host(host, timeout=self._timeout, resolver=self._resolver)
        except TrueSightError as exc:
            return self._handle_unresolved(host, exc)
        except Exception as exc:
            return self._handle_unresolved(host, to_truesight_error(exc))
        if not ips:
            return self._handle_unresolved(host, None)
        return ips

    def _handle_unresolved(self, host: str, cause: BaseException | None) -> tuple[str, ...]:
        log_event(
            logger,
            logging.WARNING,
            "目标域名解析失败",
            host=host,
            policy=self._on_resolve_error,
        )
        if self._on_resolve_error == "allow":
            return ()
        raise SsrfBlockedError(
            "目标域名无法解析，已按安全策略拒绝",
            # 与「命中受限网段」区分开：上层据此给出「无法解析」而不是
            # 「被安全策略拦截」的文案 —— 后者会把未注册域名误描述成危险地址。
            detail={"host": host, "reason": "dns_resolve_failed"},
            cause=cause,
        )


def default_ports() -> dict[str, int]:
    """暴露默认端口表，便于调用方复用。"""
    return dict(DEFAULT_PORTS)
