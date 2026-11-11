"""``app.core.errors`` 的单元测试。

重点验证：错误码与 HTTP 语义稳定、内部细节默认不外泄、包装函数不吞掉原因。
"""

from __future__ import annotations

import pytest
from app.core.errors import (
    PUBLIC_ERRORS,
    CapabilityUnavailableError,
    ConfigurationError,
    ConflictError,
    CrawlDeniedError,
    ErrorCode,
    FeatureDisabledError,
    HumanVerifyRequiredError,
    InputError,
    MissingParameterError,
    NotFoundError,
    RateLimitedError,
    SecurityError,
    SsrfBlockedError,
    StorageError,
    TicketInvalidError,
    TrueSightError,
    UpstreamError,
    UpstreamRejectedError,
    to_truesight_error,
)


def test_default_message_falls_back_to_public_message() -> None:
    err = TrueSightError()
    assert err.message == TrueSightError.public_message
    assert str(err) == f"[{ErrorCode.INTERNAL_ERROR.value}] {TrueSightError.public_message}"


def test_explicit_message_wins() -> None:
    err = InputError("to 参数不是合法 URL")
    assert err.message == "to 参数不是合法 URL"
    assert err.code is ErrorCode.INVALID_INPUT


def test_detail_is_copied_and_not_shared() -> None:
    source = {"field": "to"}
    err = InputError("bad", detail=source)
    source["field"] = "mutated"
    assert err.detail == {"field": "to"}


@pytest.mark.parametrize(
    ("error_cls", "expected_code", "expected_status", "expected_retryable"),
    [
        (TrueSightError, ErrorCode.INTERNAL_ERROR, 500, False),
        (ConfigurationError, ErrorCode.CONFIG_INVALID, 500, False),
        (InputError, ErrorCode.INVALID_INPUT, 400, False),
        (MissingParameterError, ErrorCode.MISSING_PARAMETER, 400, False),
        (NotFoundError, ErrorCode.NOT_FOUND, 404, False),
        (ConflictError, ErrorCode.CONFLICT, 409, False),
        (FeatureDisabledError, ErrorCode.FEATURE_DISABLED, 403, False),
        (SsrfBlockedError, ErrorCode.BLOCKED_SSRF, 403, False),
        (RateLimitedError, ErrorCode.RATE_LIMITED, 429, True),
        (TicketInvalidError, ErrorCode.TICKET_INVALID, 401, False),
        (HumanVerifyRequiredError, ErrorCode.HUMAN_VERIFY_REQUIRED, 403, False),
        (UpstreamError, ErrorCode.UPSTREAM_UNAVAILABLE, 502, True),
        (UpstreamRejectedError, ErrorCode.UPSTREAM_REJECTED, 502, False),
        (CrawlDeniedError, ErrorCode.CRAWL_DENIED, 502, False),
        (CapabilityUnavailableError, ErrorCode.CAPABILITY_UNAVAILABLE, 503, False),
        (StorageError, ErrorCode.STORAGE_ERROR, 500, True),
    ],
)
def test_error_contract_is_stable(
    error_cls: type[TrueSightError],
    expected_code: ErrorCode,
    expected_status: int,
    expected_retryable: bool,
) -> None:
    err = error_cls("boom")
    assert err.code is expected_code
    assert err.http_status == expected_status
    assert err.is_retryable is expected_retryable


def test_security_subclasses_share_base_semantics() -> None:
    for cls in (SsrfBlockedError, RateLimitedError, TicketInvalidError, HumanVerifyRequiredError):
        assert issubclass(cls, SecurityError)


# ---------------------------------------------------------------------------
# 序列化与信息泄露
# ---------------------------------------------------------------------------


def test_to_dict_hides_internal_message_by_default() -> None:
    err = SsrfBlockedError(
        "internal: 10.0.0.5 命中内网段规则",
        detail={"resolved_ip": "10.0.0.5"},
    )
    payload = err.to_dict()
    assert payload == {"code": "blocked_ssrf", "message": err.public_message}
    assert "10.0.0.5" not in str(payload)


def test_input_and_conflict_errors_expose_specific_message() -> None:
    """注册/绑定的具体原因要能到前端，而不是只剩「请求参数不合法」。"""
    assert InputError("密码长度不足").to_dict()["message"] == "密码长度不足"
    assert ConflictError("邮箱已被绑定").to_dict()["message"] == "邮箱已被绑定"


def test_feature_disabled_error_exposes_actionable_message() -> None:
    """正式服务拒绝开通时，要告诉用户下一步找谁，而不是「该功能当前未启用」。"""
    message = "正式服务未接入在线支付，请联系平台运营开通或续期订阅"
    assert FeatureDisabledError(message).to_dict()["message"] == message


def test_to_dict_exposes_internal_only_when_asked() -> None:
    err = SsrfBlockedError("internal detail", detail={"resolved_ip": "10.0.0.5"})
    payload = err.to_dict(expose_internal=True)
    assert payload["code"] == "blocked_ssrf"
    assert payload["message"] == "internal detail"
    assert payload["detail"] == {"resolved_ip": "10.0.0.5"}


def test_to_dict_omits_empty_detail_even_when_exposed() -> None:
    payload = RateLimitedError("too fast").to_dict(expose_internal=True)
    assert "detail" not in payload


# ---------------------------------------------------------------------------
# 原因链与包装
# ---------------------------------------------------------------------------


def test_cause_is_attached() -> None:
    root = ValueError("socket closed")
    err = UpstreamError("dns timeout", cause=root)
    assert err.__cause__ is root


def test_to_truesight_error_passes_through_known_errors() -> None:
    original = NotFoundError("asset missing")
    assert to_truesight_error(original) is original


def test_to_truesight_error_wraps_unknown_errors() -> None:
    root = RuntimeError("kaboom")
    wrapped = to_truesight_error(root)
    assert isinstance(wrapped, TrueSightError)
    assert wrapped.code is ErrorCode.INTERNAL_ERROR
    assert wrapped.__cause__ is root
    assert "kaboom" in wrapped.message


def test_public_errors_tuple_is_internally_consistent() -> None:
    assert InputError in PUBLIC_ERRORS
    assert SecurityError in PUBLIC_ERRORS
    for cls in PUBLIC_ERRORS:
        assert issubclass(cls, TrueSightError)
