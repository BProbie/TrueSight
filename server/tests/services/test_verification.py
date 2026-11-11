"""验证码框架测试（stub 演示模式 + strict 真实校验）。"""

from __future__ import annotations

import pytest
from app.core.config import Settings
from app.core.errors import InputError, RateLimitedError
from app.services.verification import (
    VerificationChannel,
    VerificationService,
    mask_target,
    normalize_target,
)


class SteppedClock:
    def __init__(self) -> None:
        self.value = 1000.0

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


def test_stub_mode_accepts_any_code(settings: Settings) -> None:
    service = VerificationService(settings=settings)

    sent = service.request_code("email", "Owner@Example.com")

    assert sent["mode"] == "stub"
    assert sent["channel"] == "email"
    assert sent["target_masked"] == "ow***@example.com"
    assert service.verify_code("email", "owner@example.com", "任意内容") is True
    assert service.verify_code("email", "owner@example.com", "") is True


def test_target_validation_and_masking() -> None:
    assert normalize_target(VerificationChannel.EMAIL, " A@B.COM ") == "a@b.com"
    assert normalize_target(VerificationChannel.PHONE, "+86 138-0013-8000") == "13800138000"
    assert mask_target(VerificationChannel.PHONE, "13800138000") == "138****8000"
    with pytest.raises(InputError):
        normalize_target(VerificationChannel.EMAIL, "not-an-email")
    with pytest.raises(InputError):
        normalize_target(VerificationChannel.PHONE, "12345")


def test_resend_is_rate_limited(settings: Settings) -> None:
    clock = SteppedClock()
    service = VerificationService(settings=settings, clock=clock)

    service.request_code("email", "owner@example.com")
    with pytest.raises(RateLimitedError):
        service.request_code("email", "owner@example.com")

    clock.advance(61)
    assert service.request_code("email", "owner@example.com")["ok"] is True


def test_strict_mode_verifies_and_consumes_code(settings: Settings) -> None:
    settings.auth.verification_mode = "strict"
    clock = SteppedClock()
    sent: list[str] = []

    def sender(_channel: VerificationChannel, _target: str, code: str) -> None:
        sent.append(code)

    service = VerificationService(settings=settings, clock=clock, sender=sender)

    result = service.request_code("phone", "13800138000")
    assert result["delivered"] is True
    assert result["mode"] == "strict"
    assert len(sent[-1]) == settings.auth.verification_code_length

    assert service.verify_code("phone", "13800138000", "000000") is False
    assert service.verify_code("phone", "13800138000", sent[-1]) is True
    # 一次性：同一验证码不能复用。
    assert service.verify_code("phone", "13800138000", sent[-1]) is False


def test_strict_mode_expiry(settings: Settings) -> None:
    settings.auth.verification_mode = "strict"
    clock = SteppedClock()
    sent: list[str] = []

    def sender(_channel: VerificationChannel, _target: str, code: str) -> None:
        sent.append(code)

    service = VerificationService(settings=settings, clock=clock, sender=sender)
    service.request_code("email", "owner@example.com")

    clock.advance(settings.auth.verification_code_ttl_seconds + 1)

    assert service.verify_code("email", "owner@example.com", sent[-1]) is False


def test_strict_mode_without_sender_reports_not_delivered(settings: Settings) -> None:
    settings.auth.verification_mode = "strict"
    service = VerificationService(settings=settings)

    result = service.request_code("email", "owner@example.com")

    assert result["delivered"] is False
    assert service.verify_code("email", "owner@example.com", "123456") is False


def test_formal_service_forces_strict_even_if_configured_stub(settings: Settings) -> None:
    """测试模式关闭后，stub 不再放行任意验证码，避免正式服务被空码绕过。"""
    settings.auth.verification_mode = "stub"
    service = VerificationService(settings=settings, test_mode_enabled=lambda: False)

    result = service.request_code("email", "owner@example.com")

    assert service.mode == "strict"
    assert result["mode"] == "strict"
    assert result["delivered"] is False
    assert service.verify_code("email", "owner@example.com", "任意内容") is False
