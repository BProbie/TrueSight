"""URL 规范化与结构校验。

这是防「SSRF / 开放重定向绕过」的第一道闸门：任何来自 ``goto`` / ``report``
的外部 URL 都必须先经过 :func:`normalize_url`，得到结构化、可比较、可校验的
:class:`UrlInfo`，再由 :mod:`app.utils.ssrf` 做安全裁决。

明确拒绝的输入形态
------------------
* 控制字符（``\\x00-\\x1f``、``\\x7f``）与反斜杠 ``\\\\`` —— 浏览器会把 ``\\\\`` 当作 ``/``，
  是经典的鉴权绕过手法。
* 原始空白字符 —— 避免同一条链接在不同解析器下产生不同语义。
* userinfo（``user:pass@host``）—— 不参与本项目业务，且易被用于伪装主机。
* 主机名中的百分号编码。
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

from app.core.errors import InputError
from app.utils.domains import (
    idna_encode,
    is_ip_address,
    is_punycode_host,
    is_valid_hostname,
    registrable_domain,
)

#: 各 scheme 的默认端口。
DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}

#: 默认允许的 scheme。
DEFAULT_ALLOWED_SCHEMES: tuple[str, ...] = ("http", "https")

#: 结构性非法字符：控制字符与反斜杠。
_FORBIDDEN_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\\]")

#: 原始空白字符。
_WHITESPACE_RE = re.compile(r"\s")

MAX_URL_LENGTH = 4096


@dataclass(frozen=True, slots=True)
class UrlInfo:
    """规范化后的 URL 结构。"""

    raw: str
    scheme: str
    host: str
    host_unicode: str
    port: int | None
    effective_port: int
    path: str
    query: str
    fragment: str
    registrable_domain: str
    is_ip: bool
    ip_version: int | None
    is_punycode: bool

    @property
    def origin(self) -> str:
        """``scheme://host:port``，始终显式带端口，便于比较。"""
        return f"{self.scheme}://{self.host}:{self.effective_port}"

    @property
    def is_default_port(self) -> bool:
        """是否使用了该 scheme 的默认端口。"""
        return self.effective_port == DEFAULT_PORTS.get(self.scheme)

    @property
    def full_url(self) -> str:
        """完整 URL（含查询串，不含片段）。

        片段永不参与服务端判定，因此统一剔除，避免「同页面不同 fragment」
        造成缓存与去重分裂。
        """
        port_part = "" if self.is_default_port else f":{self.effective_port}"
        base = f"{self.scheme}://{self.host}{port_part}{self.path}"
        return f"{base}?{self.query}" if self.query else base

    def canonical(self, *, include_query: bool = False) -> str:
        """规范化字符串形式。

        :param include_query: 是否把查询串纳入。黑名单比对通常取 ``False``
            （同一路径不同参数视为同一资产），页面去重通常取 ``True``。
        """
        port_part = "" if self.is_default_port else f":{self.effective_port}"
        value = f"{self.scheme}://{self.host}{port_part}{self.path}"
        if include_query and self.query:
            value = f"{value}?{self.query}"
        return value


def normalize_url(
    raw: str,
    *,
    allowed_schemes: Collection[str] = DEFAULT_ALLOWED_SCHEMES,
    default_scheme: str = "https",
) -> UrlInfo:
    """把任意字符串规范化为 :class:`UrlInfo`。

    :param allowed_schemes: 允许的协议白名单。
    :param default_scheme: 输入缺少协议时补齐的协议。
    :raises InputError: 输入为空、超长、含非法字符、协议不被允许或主机不合法。
    """
    if raw is None:
        raise InputError("URL 不能为空")
    candidate = raw.strip()
    if not candidate:
        raise InputError("URL 不能为空")
    if len(candidate) > MAX_URL_LENGTH:
        raise InputError("URL 过长", detail={"length": len(candidate)})
    if _FORBIDDEN_CHARS_RE.search(candidate):
        raise InputError("URL 含非法字符")
    if _WHITESPACE_RE.search(candidate):
        raise InputError("URL 含空白字符")

    allowed = {scheme.lower() for scheme in allowed_schemes}
    resolved_scheme = default_scheme.lower()

    if candidate.startswith("//"):
        candidate = f"{resolved_scheme}:{candidate}"
    elif "://" not in candidate:
        candidate = f"{resolved_scheme}://{candidate}"

    try:
        parts = urlsplit(candidate)
    except ValueError as exc:
        raise InputError("URL 无法解析", cause=exc) from exc

    scheme = (parts.scheme or "").lower()
    if scheme not in allowed:
        raise InputError("不支持的协议", detail={"scheme": scheme or "(empty)"})

    if parts.username or parts.password:
        raise InputError("URL 不允许携带用户信息")

    raw_host = parts.hostname
    if not raw_host:
        raise InputError("URL 缺少主机名")

    is_ip, ip_version = is_ip_address(raw_host)
    if is_ip:
        host_ascii = raw_host.strip("[]").lower()
        host_unicode = host_ascii
    else:
        host_unicode = raw_host.lower().rstrip(".")
        if not host_unicode:
            raise InputError("URL 缺少主机名")
        if "%" in host_unicode:
            raise InputError("主机名不应包含百分号编码")
        host_ascii = idna_encode(host_unicode)
        if not is_valid_hostname(host_ascii):
            raise InputError("主机名格式非法", detail={"host": host_ascii})

    try:
        port = parts.port
    except ValueError as exc:
        raise InputError("端口不合法", cause=exc) from exc

    effective_port = port if port is not None else DEFAULT_PORTS.get(scheme, 80)
    path = parts.path or "/"

    return UrlInfo(
        raw=raw,
        scheme=scheme,
        host=host_ascii,
        host_unicode=host_unicode,
        port=port,
        effective_port=effective_port,
        path=path,
        query=parts.query,
        fragment=parts.fragment,
        registrable_domain=registrable_domain(host_ascii),
        is_ip=is_ip,
        ip_version=ip_version,
        is_punycode=is_punycode_host(host_ascii),
    )


def same_registrable_domain(left: UrlInfo | str, right: UrlInfo | str) -> bool:
    """两个 URL/主机是否属于同一个可注册域（用于白名单内「同站直接放行」判定）。"""
    left_host = left.host if isinstance(left, UrlInfo) else left
    right_host = right.host if isinstance(right, UrlInfo) else right
    return registrable_domain(left_host) == registrable_domain(right_host)


def is_subdomain_of(child: UrlInfo | str, parent: UrlInfo | str) -> bool:
    """``child`` 是否为 ``parent`` 的同域或子域。"""
    child_host = child.host if isinstance(child, UrlInfo) else child.strip().lower().rstrip(".")
    parent_host = parent.host if isinstance(parent, UrlInfo) else parent.strip().lower().rstrip(".")
    if child_host == parent_host:
        return True
    return child_host.endswith(f".{parent_host}")


def host_in_set(host: str, candidates: Iterable[str]) -> bool:
    """主机是否命中给定集合（精确匹配或为其子域）。"""
    normalized = host.strip().lower().rstrip(".")
    for candidate in candidates:
        target = candidate.strip().lower().rstrip(".")
        if not target:
            continue
        if normalized == target or normalized.endswith(f".{target}"):
            return True
    return False
