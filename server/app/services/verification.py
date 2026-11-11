"""找回密码的验证码框架（邮件 / 短信）。

当前阶段只做**可替换的骨架**：默认 ``stub`` 模式，只要目标格式合法，任意
验证码都视为通过，方便在没有邮件/短信供应商时联调界面。正式上线前必须：

1. 配置 ``TRUESIGHT_AUTH__VERIFICATION_MODE=strict``；
2. 向 :class:`VerificationService` 注入真实发送渠道（``sender`` 回调）；
3. 保持「无论账号是否存在都返回同样的提示」这一反枚举语义。

为什么把验证码逻辑单独拆出来
--------------------------
邮件/短信只是发送渠道，未来还可能接企业微信、钉钉、TOTP。把「生成、存储、
过期、校验、频率限制」集中在本模块，渠道只负责把验证码送出去，避免每个渠道
各写一套校验逻辑。
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from app.core.config import Settings
from app.core.errors import InputError, RateLimitedError
from app.core.logging import get_logger, log_event

logger = get_logger(__name__)

#: 同一目标两次发送之间的最小间隔（秒）。
RESEND_COOLDOWN_SECONDS = 60

#: 验证码最多尝试次数（strict 模式）。
MAX_VERIFY_ATTEMPTS = 5

_EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_PHONE_PATTERN = re.compile(r"^1[3-9]\d{9}$")


class VerificationChannel(StrEnum):
    """验证码发送渠道。"""

    EMAIL = "email"
    PHONE = "phone"


def parse_channel(value: str) -> VerificationChannel:
    """把输入解析为渠道枚举；未知渠道明确报错。"""
    try:
        return VerificationChannel((value or "").strip().lower())
    except ValueError as exc:
        raise InputError("验证方式只能是 email 或 phone") from exc


def normalize_target(channel: VerificationChannel, target: str) -> str:
    """规范化目标并做基本格式校验。"""
    raw = (target or "").strip()
    if channel is VerificationChannel.EMAIL:
        normalized = raw.lower()
        if len(normalized) > 320 or not _EMAIL_PATTERN.match(normalized):
            raise InputError("邮箱格式不正确")
        return normalized

    digits = re.sub(r"[^\d]", "", raw)
    if digits.startswith("86") and len(digits) == 13:
        digits = digits[2:]
    if not _PHONE_PATTERN.match(digits):
        raise InputError("手机号格式不正确（请输入 11 位中国大陆手机号）")
    return digits


def mask_target(channel: VerificationChannel, target: str) -> str:
    """脱敏展示目标，避免在响应与日志里回显完整联系方式。"""
    if channel is VerificationChannel.EMAIL:
        local, _, domain = target.partition("@")
        visible = local[:2] if len(local) > 2 else local[:1]
        return f"{visible}***@{domain}"
    return f"{target[:3]}****{target[-4:]}"


def _hash_code(channel: VerificationChannel, target: str, code: str) -> str:
    material = f"{channel.value}\x1f{target}\x1f{code}".encode()
    return hashlib.sha256(material).hexdigest()


@dataclass(slots=True)
class _CodeRecord:
    code_hash: str
    expires_at: float
    attempts: int = 0


class VerificationService:
    """验证码的生成、存储与校验（进程内存储，重启即失效）。"""

    def __init__(
        self,
        *,
        settings: Settings,
        clock: Callable[[], float] = time.monotonic,
        sender: Callable[[VerificationChannel, str, str], None] | None = None,
        test_mode_enabled: Callable[[], bool] | None = None,
    ) -> None:
        self._settings = settings
        self._clock = clock
        self._sender = sender
        # 测试模式关闭时，即使部署配置仍是 stub，也必须真正校验验证码。
        # 用回调而不是布尔值，保证 A 端切换后立即生效。
        self._test_mode_enabled = test_mode_enabled or (lambda: True)
        self._records: dict[tuple[str, str], _CodeRecord] = {}
        self._last_sent: dict[tuple[str, str], float] = {}
        self._lock = threading.Lock()

    @property
    def stub(self) -> bool:
        """当前是否处于「任意验证码通过」的演示模式。"""
        return self._settings.auth.verification_mode == "stub" and self._test_mode_enabled()

    @property
    def mode(self) -> str:
        """实际生效的验证码模式（测试模式关闭时 stub 会被强制提升为 strict）。"""
        return "stub" if self.stub else "strict"

    def request_code(self, channel: str, target: str) -> dict[str, Any]:
        """生成/发送验证码。

        返回结构对「账号是否存在」保持中立：调用方不应该把这里的响应
        与账号查询结果关联起来。
        """
        parsed = parse_channel(channel)
        normalized = normalize_target(parsed, target)
        key = (parsed.value, normalized)
        now = self._clock()

        with self._lock:
            last = self._last_sent.get(key)
            if last is not None and now - last < RESEND_COOLDOWN_SECONDS:
                retry = round(RESEND_COOLDOWN_SECONDS - (now - last), 1)
                raise RateLimitedError(
                    "验证码发送过于频繁",
                    detail={"retry_after_seconds": max(1.0, retry)},
                )
            self._last_sent[key] = now

            code = "".join(
                secrets.choice("0123456789")
                for _ in range(self._settings.auth.verification_code_length)
            )
            self._records[key] = _CodeRecord(
                code_hash=_hash_code(parsed, normalized, code),
                expires_at=now + self._settings.auth.verification_code_ttl_seconds,
            )
            self._purge_locked(now)

        delivered = False
        if self.stub:
            # 演示模式不外发，也不把验证码回显给调用方；界面会明确提示任意验证码可用。
            log_event(
                logger,
                20,
                "验证码已生成（演示模式，不实际发送）",
                channel=parsed.value,
                target=mask_target(parsed, normalized),
            )
        elif self._sender is not None:
            try:
                self._sender(parsed, normalized, code)
                delivered = True
            except Exception as exc:
                log_event(
                    logger,
                    40,
                    "验证码发送失败",
                    channel=parsed.value,
                    error_type=type(exc).__name__,
                )
        else:
            log_event(
                logger,
                30,
                "未配置验证码发送渠道，strict 模式将无法完成找回",
                channel=parsed.value,
            )

        return {
            "ok": True,
            "channel": parsed.value,
            "target_masked": mask_target(parsed, normalized),
            "expires_in": self._settings.auth.verification_code_ttl_seconds,
            "mode": self.mode,
            "delivered": delivered,
        }

    def verify_code(self, channel: str, target: str, code: str) -> bool:
        """校验验证码。

        * ``stub``：目标格式合法即通过，忽略验证码内容（仅用于演示/联调）；
        * ``strict``：比对哈希、过期时间与尝试次数。
        """
        parsed = parse_channel(channel)
        try:
            normalized = normalize_target(parsed, target)
        except InputError:
            return False

        if self.stub:
            return True

        key = (parsed.value, normalized)
        now = self._clock()
        with self._lock:
            record = self._records.get(key)
            if record is None or record.expires_at <= now:
                self._records.pop(key, None)
                return False
            record.attempts += 1
            if record.attempts > MAX_VERIFY_ATTEMPTS:
                self._records.pop(key, None)
                return False
            if not hmac.compare_digest(
                record.code_hash, _hash_code(parsed, normalized, (code or "").strip())
            ):
                return False
            # 一次性：校验通过立即删除，防重放。
            self._records.pop(key, None)
            return True

    def reset(self) -> None:
        """清空进程内状态（测试与运维排查用）。"""
        with self._lock:
            self._records.clear()
            self._last_sent.clear()

    def _purge_locked(self, now: float) -> None:
        expired = [key for key, record in self._records.items() if record.expires_at <= now]
        for key in expired:
            self._records.pop(key, None)
        stale = [key for key, sent_at in self._last_sent.items() if now - sent_at > 3600]
        for key in stale:
            self._last_sent.pop(key, None)


__all__ = [
    "MAX_VERIFY_ATTEMPTS",
    "RESEND_COOLDOWN_SECONDS",
    "VerificationChannel",
    "VerificationService",
    "mask_target",
    "normalize_target",
    "parse_channel",
]
