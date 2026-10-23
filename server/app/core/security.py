"""安全原语：HMAC 签名票据、限流、人机验证、本地密钥加密。

对应方案的这几条硬性要求：

* ``/api/v1/goto`` 与 ``/api/v1/report`` 需要「Referer 加密校验（HMAC）」——
  落实为 :class:`TicketSigner` / :class:`HmacSigner`。
* 「DDOS 恶意并发 / 正常业务高并发」——落实为 :class:`TokenBucketRateLimiter`。
* 「人工点击验证」——落实为 :class:`HumanVerifier`（短时效、单主体票据）。
* 「密钥要加密处理且只能存储在本地不能上网」——落实为 :class:`SecretBox`
  （Fernet 对称加密，主密钥来自本地配置，永不出网）。

设计约束
--------
* 全部使用 ``hmac.compare_digest`` 做常量时间比较，杜绝时序侧信道。
* 全部支持注入时钟，保证测试确定性、无 ``sleep``。
* 不持有任何全局可变状态；:class:`SecurityServices` 由上层按需构造与注入。
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import secrets as _secrets
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from app.core.config import Settings
from app.core.errors import (
    HumanVerifyRequiredError,
    InputError,
    RateLimitedError,
    SecretUnavailableError,
    TicketInvalidError,
)
from app.core.logging import get_logger
from app.utils.net import IPNetwork, resolve_client_host

logger = get_logger(__name__)

#: 票据载荷字段的分隔符（单元分隔符），避免与 URL 内容冲突。
PART_SEPARATOR = "\x1f"

#: 默认票据有效期（秒）。
DEFAULT_TICKET_TTL = 300


# ---------------------------------------------------------------------------
# 编解码
# ---------------------------------------------------------------------------


def b64url_encode(data: bytes) -> str:
    """无填充的 URL-safe Base64 编码。"""
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64url_decode(value: str) -> bytes:
    """URL-safe Base64 解码，容忍缺失的填充。

    :raises InputError: 含非法字符或长度不合法。
    """
    if not value:
        raise InputError("Base64 内容为空")
    padded = value + "=" * (-len(value) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise InputError("Base64 内容非法", cause=exc) from exc


def join_parts(*parts: str) -> str:
    """用不可见分隔符拼接签名材料，避免 ``("a","bc")`` 与 ``("ab","c")`` 撞车。"""
    return PART_SEPARATOR.join(parts)


# ---------------------------------------------------------------------------
# HMAC 签名
# ---------------------------------------------------------------------------


class HmacSigner:
    """最底层的 HMAC 签名器（用于 Referer 校验等「一次性」场景）。"""

    def __init__(self, secret: str | bytes, *, algorithm: str = "sha256") -> None:
        key = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
        if not key:
            raise InputError("签名密钥不能为空")
        if algorithm not in {"sha256", "sha512"}:
            raise InputError("不支持的签名算法", detail={"algorithm": algorithm})
        self._key = key
        self._algorithm = algorithm

    def digest(self, payload: bytes) -> str:
        """对字节串求 HMAC，返回十六进制摘要。"""
        return hmac.new(self._key, payload, self._algorithm).hexdigest()

    def sign(self, payload: str) -> str:
        """对文本签名。"""
        return self.digest(payload.encode("utf-8"))

    def verify(self, payload: str, signature: str) -> bool:
        """常量时间校验签名；签名缺失一律视为不通过。"""
        if not signature:
            return False
        expected = self.sign(payload)
        return hmac.compare_digest(expected, signature)

    def sign_parts(self, *parts: str) -> str:
        """按 :func:`join_parts` 的规则拼接后签名。"""
        return self.sign(join_parts(*parts))

    def verify_parts(self, signature: str, *parts: str) -> bool:
        """校验由 :meth:`sign_parts` 生成的签名。"""
        return self.verify(join_parts(*parts), signature)


# ---------------------------------------------------------------------------
# 签名票据
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Ticket:
    """已验签的票据。"""

    kind: str
    issued_at: int
    expires_at: int
    nonce: str
    data: dict[str, Any] = field(default_factory=dict)

    @property
    def ttl_remaining(self) -> int:
        return max(0, self.expires_at - int(time.time()))


class TicketSigner:
    """自包含的签名票据：``base64url(json) . hmac``。

    用于 ``goto`` 的一次性通行凭证、举报页的防重放令牌、人机验证挑战等。
    票据无状态，因此可在多实例间共享，只要主密钥一致。
    """

    def __init__(
        self,
        secret: str | bytes,
        *,
        default_ttl: int = DEFAULT_TICKET_TTL,
        clock: Callable[[], float] = time.time,
        signer: HmacSigner | None = None,
    ) -> None:
        if default_ttl < 1:
            raise InputError("default_ttl 必须 >= 1")
        self._signer = signer or HmacSigner(secret)
        self._default_ttl = default_ttl
        self._clock = clock

    @property
    def default_ttl(self) -> int:
        return self._default_ttl

    def issue(
        self,
        kind: str,
        data: Mapping[str, Any] | None = None,
        *,
        ttl: int | None = None,
        nonce: str | None = None,
    ) -> str:
        """签发票据。

        :param kind: 票据类型，校验时会比对，防止跨场景复用。
        :param data: 业务载荷（不得包含密钥等敏感内容）。
        :param ttl: 有效秒数，缺省用 ``default_ttl``。
        """
        if not kind:
            raise InputError("票据类型不能为空")
        effective_ttl = self._default_ttl if ttl is None else ttl
        if effective_ttl < 1:
            raise InputError("ttl 必须 >= 1")

        now = int(self._clock())
        envelope = {
            "k": kind,
            "iat": now,
            "exp": now + effective_ttl,
            "n": nonce or _secrets.token_urlsafe(16),
            "d": dict(data or {}),
        }
        payload = b64url_encode(
            json.dumps(envelope, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        return f"{payload}.{self._signer.sign(payload)}"

    def verify(
        self,
        token: str,
        *,
        expected_kind: str | None = None,
        now: float | None = None,
    ) -> Ticket:
        """校验票据。

        :raises TicketInvalidError: 格式错误、签名不符、类型不符或已过期。
        """
        parts = (token or "").split(".")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise TicketInvalidError("票据格式不正确")

        payload, signature = parts
        if not self._signer.verify(payload, signature):
            raise TicketInvalidError("票据签名校验失败")

        try:
            envelope = json.loads(b64url_decode(payload))
        except (InputError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise TicketInvalidError("票据载荷无法解析", cause=exc) from exc
        if not isinstance(envelope, dict):
            raise TicketInvalidError("票据载荷结构异常")

        try:
            kind = str(envelope["k"])
            issued_at = int(envelope["iat"])
            expires_at = int(envelope["exp"])
            nonce = str(envelope["n"])
        except (KeyError, TypeError, ValueError) as exc:
            raise TicketInvalidError("票据缺少必要字段", cause=exc) from exc

        if expected_kind is not None and kind != expected_kind:
            raise TicketInvalidError("票据类型不匹配", detail={"expected": expected_kind})

        current = int(self._clock() if now is None else now)
        if current > expires_at:
            raise TicketInvalidError("票据已过期")
        if current < issued_at:
            raise TicketInvalidError("票据时间不合法")

        raw_data = envelope.get("d")
        data = dict(raw_data) if isinstance(raw_data, dict) else {}
        return Ticket(kind=kind, issued_at=issued_at, expires_at=expires_at, nonce=nonce, data=data)


# ---------------------------------------------------------------------------
# 限流
# ---------------------------------------------------------------------------


@dataclass
class _Bucket:
    tokens: float
    updated_at: float


class TokenBucketRateLimiter:
    """进程内令牌桶限流器。

    这是「正常业务高并发」与「恶意并发」的下限保护：即使 Redis 不可用
    （即降级路径），本限流器依然生效。
    """

    def __init__(
        self,
        *,
        rate_per_minute: int,
        burst: int | None = None,
        clock: Callable[[], float] = time.monotonic,
        max_keys: int = 50_000,
    ) -> None:
        if rate_per_minute < 1:
            raise InputError("rate_per_minute 必须 >= 1")
        if max_keys < 1:
            raise InputError("max_keys 必须 >= 1")
        self._rate_per_second = rate_per_minute / 60.0
        self._capacity = float(max(burst if burst is not None else rate_per_minute, 1))
        self._clock = clock
        self._max_keys = max_keys
        self._buckets: dict[str, _Bucket] = {}
        self._lock = threading.Lock()

    @property
    def capacity(self) -> float:
        return self._capacity

    def _acquire(self, key: str) -> _Bucket:
        now = self._clock()
        bucket = self._buckets.get(key)
        if bucket is None:
            bucket = _Bucket(tokens=self._capacity, updated_at=now)
            self._buckets[key] = bucket
        else:
            elapsed = max(0.0, now - bucket.updated_at)
            bucket.tokens = min(self._capacity, bucket.tokens + elapsed * self._rate_per_second)
            bucket.updated_at = now
        return bucket

    def allow(self, key: str, *, cost: float = 1.0) -> bool:
        """尝试消耗一个令牌；返回是否放行。"""
        if cost < 0:
            raise InputError("cost 不能为负")
        with self._lock:
            bucket = self._acquire(key)
            if bucket.tokens >= cost:
                bucket.tokens -= cost
                allowed = True
            else:
                allowed = False
            if len(self._buckets) > self._max_keys:
                self._evict_locked()
            return allowed

    def retry_after(self, key: str, *, cost: float = 1.0) -> float:
        """还需等待多少秒才有足够令牌。"""
        with self._lock:
            bucket = self._acquire(key)
            deficit = max(0.0, cost - bucket.tokens)
            return deficit / self._rate_per_second

    def check(self, key: str, *, cost: float = 1.0) -> None:
        """同 :meth:`allow`，但不通过时抛 :class:`RateLimitedError`。"""
        if not self.allow(key, cost=cost):
            raise RateLimitedError(
                "请求过于频繁",
                detail={"retry_after_seconds": round(self.retry_after(key, cost=cost), 3)},
            )

    def reset(self, key: str | None = None) -> None:
        """重置限流状态（测试与后台管理使用）。"""
        with self._lock:
            if key is None:
                self._buckets.clear()
            else:
                self._buckets.pop(key, None)

    def tracked_keys(self) -> int:
        with self._lock:
            return len(self._buckets)

    def _evict_locked(self) -> None:
        """容量超限时淘汰最久未活动的桶（调用方需已持锁）。"""
        stale = sorted(self._buckets.items(), key=lambda item: item[1].updated_at)
        for key, _bucket in stale[: max(1, len(stale) // 10)]:
            self._buckets.pop(key, None)


# ---------------------------------------------------------------------------
# 人机验证
# ---------------------------------------------------------------------------


class HumanVerifier:
    """基于短时效票据的「人工点击验证」。

    流程：接口返回挑战票据 → 前端在用户完成点击后把票据回传 → 校验通过后放行。
    这属于「分级降级」中的低成本兜底手段（无需接入第三方验证码服务）。
    """

    KIND = "human"

    def __init__(
        self,
        signer: TicketSigner,
        *,
        ttl: int = 300,
        ttl_provider: Callable[[], int] | None = None,
    ) -> None:
        if ttl < 1:
            raise InputError("ttl 必须 >= 1")
        self._signer = signer
        self._ttl = ttl
        # 票据有效期可在管理后台调整：每次签发时读取当前值，无需重启进程。
        self._ttl_provider = ttl_provider

    def issue(self, subject: str, *, extra: Mapping[str, Any] | None = None) -> str:
        """为某个主体（通常是 IP 或会话标识）签发挑战票据。"""
        if not subject:
            raise InputError("subject 不能为空")
        data = {"sub": subject, **dict(extra or {})}
        return self._signer.issue(self.KIND, data, ttl=self._current_ttl())

    def _current_ttl(self) -> int:
        """当前生效的票据有效期（毫秒级设置变更无需重启）。"""
        if self._ttl_provider is None:
            return self._ttl
        return max(1, int(self._ttl_provider()))

    def verify(self, token: str, subject: str) -> bool:
        """校验挑战票据；任何异常一律判定为不通过。"""
        try:
            ticket = self._signer.verify(token, expected_kind=self.KIND)
        except TicketInvalidError:
            return False
        return hmac.compare_digest(str(ticket.data.get("sub", "")), subject)

    def require(self, token: str | None, subject: str) -> Ticket:
        """同 :meth:`verify`，但未通过时抛 :class:`HumanVerifyRequiredError`。"""
        if not token or not self.verify(token, subject):
            raise HumanVerifyRequiredError("需要完成人工验证后继续")
        return self._signer.verify(token, expected_kind=self.KIND)


# ---------------------------------------------------------------------------
# 本地密钥加密
# ---------------------------------------------------------------------------


class SecretBox:
    """基于 Fernet 的对称加密，用于落库保存第三方 API 密钥。

    主密钥由 ``TRUESIGHT_SECRET_KEY`` 派生（SHA-256 → 32 字节 → Fernet Key），
    密文只写本地数据库，任何情况下都不出网。
    """

    def __init__(self, secret: str | bytes) -> None:
        key_material = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
        if not key_material:
            raise SecretUnavailableError("主密钥为空，无法初始化加密盒")
        derived = base64.urlsafe_b64encode(hashlib.sha256(key_material).digest())
        self._fernet = Fernet(derived)

    def encrypt(self, plaintext: str) -> str:
        """加密明文，返回可安全入库的字符串。"""
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")

    def decrypt(self, token: str) -> str:
        """解密密文。

        :raises SecretUnavailableError: 密文被篡改、格式非法或主密钥变更。
        """
        if not token:
            raise SecretUnavailableError("密文为空")
        try:
            return self._fernet.decrypt(token.encode("ascii")).decode("utf-8")
        except (InvalidToken, UnicodeEncodeError, UnicodeDecodeError, ValueError) as exc:
            raise SecretUnavailableError("密文无法解密", cause=exc) from exc


def mask_secret(value: str | None, *, prefix: int = 3, suffix: int = 4) -> str:
    """把密钥遮蔽为可安全展示的形式，例如 ``sk-***ttisr``。"""
    if not value:
        return ""
    if len(value) <= prefix + suffix:
        return "***"
    return f"{value[:prefix]}***{value[-suffix:]}"


# ---------------------------------------------------------------------------
# 汇总与装配
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SecurityServices:
    """安全相关组件的聚合，供 API 层以依赖注入方式消费。"""

    signer: HmacSigner
    tickets: TicketSigner
    human: HumanVerifier
    rate_limiter: TokenBucketRateLimiter
    secret_box: SecretBox
    #: 受信反向代理网段；为空表示不采信 X-Forwarded-For / X-Real-IP。
    trusted_proxies: tuple[IPNetwork, ...] = ()

    @classmethod
    def from_settings(
        cls,
        settings: Settings,
        *,
        clock: Callable[[], float] = time.time,
        monotonic_clock: Callable[[], float] = time.monotonic,
    ) -> SecurityServices:
        """按全局设置装配一套安全组件。"""
        secret = settings.secret_key.get_secret_value()
        signer = HmacSigner(secret)
        tickets = TicketSigner(
            secret,
            default_ttl=settings.goto.ticket_ttl_seconds,
            clock=clock,
            signer=signer,
        )
        return cls(
            signer=signer,
            tickets=tickets,
            human=HumanVerifier(
                tickets,
                ttl=settings.report.human_verify_ttl_seconds,
                ttl_provider=lambda: settings.report.human_verify_ttl_seconds,
            ),
            rate_limiter=TokenBucketRateLimiter(
                rate_per_minute=settings.abuse.rate_per_minute,
                burst=settings.abuse.burst,
                clock=monotonic_clock,
            ),
            secret_box=SecretBox(secret),
            trusted_proxies=settings.abuse.trusted_proxy_networks,
        )

    def client_host(self, peer: str, forwarded_for: str = "") -> str:
        """解析可信客户端地址（未配置受信代理时忽略转发头）。"""
        return resolve_client_host(peer, forwarded_for, self.trusted_proxies)

    def client_key(self, *parts: str) -> str:
        """构造限流键：用指纹而非原始 IP，减少「键本身成为隐私」的问题。"""
        digest = hashlib.sha256(join_parts(*parts).encode("utf-8")).hexdigest()
        return digest[:32]


def hash_identifier(value: str, *, salt: str) -> str:
    """对标识（IP / 邮箱）做带盐哈希，便于入库去重而不落原文（隐私保护）。"""
    if not value:
        raise InputError("待哈希标识不能为空")
    return hashlib.sha256(f"{salt}{PART_SEPARATOR}{value}".encode()).hexdigest()


def constant_time_contains(haystack: Sequence[str], needle: str) -> bool:
    """在字符串序列中做常量时间查找，避免通过耗时差异枚举白名单。"""
    found = False
    for item in haystack:
        found |= hmac.compare_digest(item, needle)
    return found
