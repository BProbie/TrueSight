"""TLS 证书与 ICP 备案核验（方案 §4②-III）。

设计原则：**「查不到」≠「不合规」**
----------------------------------
* 证书抓取失败 → 标记为「不可达」，不产出任何「伪造证书」结论；
* 备案查询服务不可用 → 标记为「未核查」，不产出「无备案」结论；
* 只有在**确实查过**且结果异常时，才计入风险分。

这条区分至关重要：把「工具失效」误报成「站点违规」会直接造成对正常
网站的诬告，是安全产品最容易踩的坑。

ICP 说明
--------
工信部备案查询没有稳定的公开 API，生产环境通常对接第三方查询服务。
因此这里把 :class:`IcpProvider` 做成可插拔接口，默认实现为
:class:`NullIcpProvider`（明确不可用 → 走降级），避免假装能查。
"""

from __future__ import annotations

import asyncio
import ssl
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol, runtime_checkable

import httpx

from app.core.errors import CapabilityUnavailableError, UpstreamError
from app.core.logging import get_logger, log_event
from app.utils.urls import is_subdomain_of

logger = get_logger(__name__)

#: 常见的免费/自动化 CA（弱信号：门槛低，攻击者常用，但不等于恶意）。
FREE_CA_MARKERS: tuple[str, ...] = (
    "let's encrypt",
    "letsencrypt",
    "zerossl",
    "buypass",
    "trustasia",
    "r3",
    "e5",
    "e6",
)

#: 证书剩余有效期低于该天数即提示。
MIN_DAYS_TO_EXPIRY = 14


# ---------------------------------------------------------------------------
# TLS
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class TlsInfo:
    """一次 TLS 握手得到的证书信息。"""

    host: str
    issuer: str = ""
    subject: str = ""
    organization: str = ""
    not_before: datetime | None = None
    not_after: datetime | None = None
    san_domains: tuple[str, ...] = ()
    is_self_signed: bool = False
    protocol: str = ""
    error: str = ""

    @property
    def reachable(self) -> bool:
        return not self.error

    def summary(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "issuer": self.issuer,
            "organization": self.organization,
            "san_count": len(self.san_domains),
            "self_signed": self.is_self_signed,
            "protocol": self.protocol,
            "reachable": self.reachable,
            "error": self.error,
        }


@dataclass(frozen=True, slots=True)
class TlsSignals:
    """TLS 层面的风险信号。"""

    checked: bool = False
    reachable: bool = False
    host_covered: bool = True
    self_signed: bool = False
    free_ca: bool = False
    organization_missing: bool = False
    expired: bool = False
    days_to_expiry: int | None = None
    score: int = 0
    reasons: tuple[str, ...] = ()

    def summary(self) -> dict[str, Any]:
        return {
            "checked": self.checked,
            "reachable": self.reachable,
            "host_covered": self.host_covered,
            "self_signed": self.self_signed,
            "free_ca": self.free_ca,
            "organization_missing": self.organization_missing,
            "expired": self.expired,
            "days_to_expiry": self.days_to_expiry,
            "score": self.score,
            "reasons": list(self.reasons),
        }


def _default_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.check_hostname = False
    # 我们要看证书本身，因此不因校验失败而中断握手。
    context.verify_mode = ssl.CERT_NONE
    return context


def inspect_tls_sync(host: str, port: int = 443, *, timeout: float = 8.0) -> TlsInfo:
    """同步完成一次 TLS 握手并解析证书（在线程中调用）。"""
    context = _default_context()
    try:
        with (
            socket_create_connection((host, port), timeout=timeout) as raw,
            context.wrap_socket(raw, server_hostname=host) as tls,
        ):
            der = tls.getpeercert(binary_form=True)
            return _parse_der(der, host, tls.version() or "")
    except Exception as exc:
        log_event(logger, 20, "TLS 握手失败", host=host, error_type=type(exc).__name__)
        return TlsInfo(host=host, error=f"{type(exc).__name__}: {exc}")


def socket_create_connection(address: tuple[str, int], *, timeout: float) -> Any:
    """薄封装，便于测试替换。"""
    import socket

    return socket.create_connection(address, timeout=timeout)


def _parse_der(der: bytes | None, host: str, protocol: str) -> TlsInfo:
    """解析 DER 证书。用 ``cryptography`` 而不是已废弃的 ``ssl._ssl``。"""
    if not der:
        return TlsInfo(host=host, protocol=protocol, error="empty certificate")

    from cryptography import x509

    certificate = x509.load_der_x509_certificate(der)
    issuer = certificate.issuer.rfc4514_string()
    subject = certificate.subject.rfc4514_string()
    organization = ""
    for attribute in certificate.subject.get_attributes_for_oid(x509.oid.NameOID.ORGANIZATION_NAME):
        organization = attribute.value
        break

    san_domains: list[str] = []
    try:
        extension = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        san_domains = [str(name) for name in extension.value.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        san_domains = []

    self_signed = certificate.issuer == certificate.subject

    return TlsInfo(
        host=host,
        issuer=issuer,
        subject=subject,
        organization=organization,
        not_before=certificate.not_valid_before_utc,
        not_after=certificate.not_valid_after_utc,
        san_domains=tuple(san_domains),
        is_self_signed=self_signed,
        protocol=protocol,
    )


@runtime_checkable
class TlsInspector(Protocol):
    """证书检查器接口（测试注入假实现，避免真实握手）。"""

    async def inspect(self, host: str, port: int = 443) -> TlsInfo: ...


class DefaultTlsInspector:
    """基于标准库 + ``cryptography`` 的真实实现。"""

    name = "default"

    def __init__(self, *, timeout: float = 8.0) -> None:
        self._timeout = timeout

    async def inspect(self, host: str, port: int = 443) -> TlsInfo:
        return await asyncio.to_thread(inspect_tls_sync, host, port, timeout=self._timeout)


def analyze_tls(
    info: TlsInfo | None,
    *,
    expected_domains: Sequence[str] = (),
    now: datetime | None = None,
) -> TlsSignals:
    """把证书信息翻译成风险信号。

    :param info: 证书信息；``None`` 表示「未检查」。
    :param expected_domains: 该站点应属的品牌域名，用于判定证书是否覆盖。
    """
    if info is None:
        return TlsSignals(checked=False, reachable=False)

    moment = now or datetime.now(UTC)
    reasons: list[str] = []
    score = 0

    if not info.reachable:
        # 明确只报告「不可达」，绝不推断为伪造证书。
        return TlsSignals(
            checked=True, reachable=False, reasons=("HTTPS 握手失败，未取得证书信息",)
        )

    days_to_expiry: int | None = None
    expired = False
    if info.not_after is not None:
        not_after = info.not_after
        if not_after.tzinfo is None:
            not_after = not_after.replace(tzinfo=UTC)
        days_to_expiry = (not_after - moment).days
        if days_to_expiry < 0:
            expired = True
            reasons.append("证书已过期")
            score += 30
        elif days_to_expiry <= MIN_DAYS_TO_EXPIRY:
            reasons.append(f"证书将在 {days_to_expiry} 天后过期")
            score += 8

    if info.is_self_signed:
        reasons.append("使用自签名证书（非受信 CA 签发）")
        score += 30

    host_covered = _covers_host(info, expected_domains)
    if not host_covered:
        reasons.append("证书域名与所属品牌域名不匹配")
        score += 25

    free_ca = any(marker in info.issuer.lower() for marker in FREE_CA_MARKERS)
    if free_ca:
        # 弱信号：免费 CA 门槛低，攻击者常用，但正常站点同样在用。
        reasons.append("证书由免费/自动化 CA 签发（弱信号，非判定依据）")
        score += 8

    organization_missing = not info.organization
    if organization_missing and not free_ca:
        reasons.append("证书主体缺少组织信息（OV/EV 证书缺失）")
        score += 8

    return TlsSignals(
        checked=True,
        reachable=True,
        host_covered=host_covered,
        self_signed=info.is_self_signed,
        free_ca=free_ca,
        organization_missing=organization_missing,
        expired=expired,
        days_to_expiry=days_to_expiry,
        score=min(100, score),
        reasons=tuple(reasons),
    )


def _covers_host(info: TlsInfo, expected_domains: Sequence[str]) -> bool:
    """证书是否覆盖目标主机（或与之同属品牌域）。

    ``expected_domains`` 为空时返回 ``True``：没有基准就不做判断。
    """
    if not expected_domains:
        return True

    names = [info.host, *info.san_domains]
    for expected in expected_domains:
        target = expected.strip().lower()
        if not target:
            continue
        for name in names:
            candidate = name.strip().lower().lstrip("*.")
            if not candidate:
                continue
            if candidate == target or is_subdomain_of(candidate, target):
                return True
    return False


# ---------------------------------------------------------------------------
# ICP 备案
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class IcpRecord:
    """一条备案记录。"""

    domain: str
    license_no: str = ""
    entity: str = ""
    verified_at: datetime | None = None

    def summary(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "license_no": self.license_no,
            "entity": self.entity,
            "verified_at": self.verified_at.isoformat() if self.verified_at else None,
        }


@dataclass(frozen=True, slots=True)
class IcpSignals:
    """ICP 层面的风险信号。"""

    checked: bool = False
    has_record: bool = False
    license_no: str = ""
    entity: str = ""
    score: int = 0
    reasons: tuple[str, ...] = ()

    def summary(self) -> dict[str, Any]:
        return {
            "checked": self.checked,
            "has_record": self.has_record,
            "license_no": self.license_no,
            "score": self.score,
            "reasons": list(self.reasons),
        }


@runtime_checkable
class IcpProvider(Protocol):
    """备案查询接口。"""

    name: str

    async def lookup(self, domain: str) -> IcpRecord | None: ...


class NullIcpProvider:
    """默认实现：明确声明「不具备该能力」，触发上层降级。"""

    name = "null"

    async def lookup(self, domain: str) -> IcpRecord | None:
        raise CapabilityUnavailableError(
            "未配置 ICP 备案查询服务", detail={"capability": "ssl_icp"}
        )


class HttpIcpProvider:
    """对接外部备案查询 API（端点与字段映射可配置）。

    设计成通用 HTTP 适配器，是为了不绑定某一家服务商 —— 换供应商只需改配置。
    """

    name = "http"

    def __init__(
        self,
        *,
        endpoint: str,
        api_key: str = "",
        client: httpx.AsyncClient | None = None,
        timeout: float = 8.0,
        domain_param: str = "domain",
    ) -> None:
        if not endpoint:
            raise ValueError("endpoint 不能为空")
        self._endpoint = endpoint
        self._api_key = api_key
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(timeout=httpx.Timeout(timeout))
        self._domain_param = domain_param

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def lookup(self, domain: str) -> IcpRecord | None:
        headers = {"Authorization": f"Bearer {self._api_key}"} if self._api_key else {}
        try:
            response = await self._client.get(
                self._endpoint, params={self._domain_param: domain}, headers=headers
            )
        except httpx.HTTPError as exc:
            raise UpstreamError("备案查询请求失败", cause=exc) from exc

        if response.status_code >= 400:
            raise UpstreamError("备案查询服务异常", detail={"status_code": response.status_code})

        try:
            payload = response.json()
        except ValueError as exc:
            raise UpstreamError("备案查询返回非 JSON", cause=exc) from exc

        return parse_icp_payload(domain, payload)


def parse_icp_payload(domain: str, payload: Any) -> IcpRecord | None:
    """把不同服务商的返回结构归一化为 :class:`IcpRecord`（尽力而为）。"""
    if not isinstance(payload, dict):
        return None

    # 常见形态：{"data": {...}} / {"code":0,"data":[...]} / 直接平铺
    candidates: list[dict[str, Any]] = []
    data = payload.get("data")
    if isinstance(data, dict):
        candidates.append(data)
    elif isinstance(data, list):
        candidates.extend(item for item in data if isinstance(item, dict))
    candidates.append(payload)

    for item in candidates:
        license_no = _first_str(item, ("license_no", "icp", "icp_no", "beian", "record_no"))
        entity = _first_str(item, ("entity", "unit", "company", "owner", "organizer"))
        if license_no or entity:
            return IcpRecord(domain=domain, license_no=license_no, entity=entity)
    return None


def _first_str(payload: dict[str, Any], keys: Sequence[str]) -> str:
    for key in keys:
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
        if isinstance(value, int | float):
            return str(value)
    return ""


def analyze_icp(record: IcpRecord | None, *, checked: bool) -> IcpSignals:
    """把备案查询结果翻译成风险信号。

    注意：``checked=False`` 时**不产出任何风险分**，避免把「查不到」
    当成「没备案」。
    """
    if not checked:
        return IcpSignals(checked=False, reasons=("未执行 ICP 备案核查",))

    if record is None:
        return IcpSignals(
            checked=True,
            has_record=False,
            score=20,
            reasons=("未查询到 ICP 备案记录（境内站点缺少备案属异常）",),
        )

    return IcpSignals(
        checked=True,
        has_record=True,
        license_no=record.license_no,
        entity=record.entity,
        score=0,
        reasons=("已查询到 ICP 备案记录",),
    )


__all__ = [
    "FREE_CA_MARKERS",
    "MIN_DAYS_TO_EXPIRY",
    "DefaultTlsInspector",
    "HttpIcpProvider",
    "IcpProvider",
    "IcpRecord",
    "IcpSignals",
    "NullIcpProvider",
    "TlsInfo",
    "TlsInspector",
    "TlsSignals",
    "analyze_icp",
    "analyze_tls",
    "inspect_tls_sync",
    "parse_icp_payload",
]
