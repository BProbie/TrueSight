"""客户端地址解析：在反向代理后面仍能拿到可信的客户端 IP。

为什么单独做一层
----------------
限流、人机验证与审计都依赖「客户端身份」，但 HTTP 请求里的
``X-Forwarded-For`` / ``X-Real-IP`` 是**攻击者可控**的。直接采信会让
限流与票据绑定形同虚设（伪造一个头就换一个身份）。

这里的规则是「先信任直连对端，再信任代理头」：

* 直连对端不在 ``trusted_proxies`` 中 → **完全忽略**转发头，返回直连地址；
* 直连对端是受信代理 → 从右向左找第一个不在受信列表中的地址
  （越靠右越接近真实客户端，左侧可能是攻击者伪造的）；
* 所有候选都不可信/非法 → 退化为直连地址。

本模块只做纯计算，不依赖 FastAPI/Starlette，便于单测与复用。
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_trusted_proxies(raw: str) -> tuple[IPNetwork, ...]:
    """把逗号分隔的 IP / CIDR 配置解析为网络对象。

    :raises ValueError: 任一地址非法（让配置错误在启动期暴露，而不是运行期静默）。
    """
    networks: list[IPNetwork] = []
    for item in raw.split(","):
        candidate = item.strip()
        if not candidate:
            continue
        try:
            networks.append(ipaddress.ip_network(candidate, strict=False))
        except ValueError as exc:
            raise ValueError(f"非法受信代理地址: {candidate}") from exc
    return tuple(networks)


def _normalize_ip(raw: str) -> str | None:
    """把 XFF 里的单个值规范化为字符串 IP；非法值返回 ``None``。"""
    candidate = raw.strip().strip('"')
    # IPv6 在 XFF 里可能写成 ``[2001:db8::1]:1234``，这里只取地址部分。
    if candidate.startswith("["):
        end = candidate.find("]")
        if end > 0:
            candidate = candidate[1:end]
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    # IPv4-mapped IPv6（::ffff:1.2.3.4）统一还原为 IPv4，避免同一客户端两种写法。
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return str(address)


def is_trusted_proxy(host: str, networks: Iterable[IPNetwork]) -> bool:
    """``host`` 是否落在受信代理网段内。"""
    normalized = _normalize_ip(host)
    if normalized is None:
        return False
    address = ipaddress.ip_address(normalized)
    return any(address in network for network in networks)


def resolve_client_host(
    peer: str,
    forwarded_for: str,
    trusted_proxies: Iterable[IPNetwork],
) -> str:
    """解析真实客户端地址。

    :param peer: 传输层直连对端（``request.client.host``）。
    :param forwarded_for: ``X-Forwarded-For`` 或 ``X-Real-IP`` 的原始值。
    :param trusted_proxies: 受信代理网段；为空表示不信任任何转发头。
    """
    networks = tuple(trusted_proxies)
    if not networks or not is_trusted_proxy(peer, networks):
        return peer

    candidates = [part.strip() for part in forwarded_for.split(",") if part.strip()]
    if not candidates:
        return peer

    # 从右向左：最右侧是最近一跳代理写入的地址，左侧可能被客户端伪造。
    for candidate in reversed(candidates):
        normalized = _normalize_ip(candidate)
        if normalized is None:
            continue
        if is_trusted_proxy(normalized, networks):
            continue
        return normalized
    # 全部都是受信代理（例如本机代理链）时取最左值，保持行为可预期。
    normalized = _normalize_ip(candidates[0])
    return normalized or peer
