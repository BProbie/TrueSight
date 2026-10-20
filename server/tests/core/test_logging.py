"""``app.core.logging`` 的单元测试。

重点：脱敏不可绕过、上下文可传播可还原、三类日志按级别正确分流。
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest
from app.core.config import Settings, reset_settings_cache
from app.core.logging import (
    LOGGER_NAMESPACE,
    REDACTED,
    ConsoleFormatter,
    JsonFormatter,
    MaxLevelFilter,
    RedactionFilter,
    bind_context,
    clear_context,
    configure_logging,
    current_context,
    get_logger,
    log_context,
    log_event,
    redact_mapping,
    redact_text,
)


@pytest.fixture(autouse=True)
def _clean_context() -> None:
    clear_context()
    yield
    clear_context()
    reset_settings_cache()


@pytest.fixture()
def configured(tmp_path: Path) -> object:
    """把日志装配到临时目录，测试结束后彻底清理，避免污染其他测试。"""
    settings = Settings(_env_file=None, debug=True)
    logger = configure_logging(settings, log_dir=tmp_path, force=True)
    try:
        yield (logger, tmp_path)
    finally:
        for handler in list(logger.handlers):
            logger.removeHandler(handler)
            handler.close()
        logger._truesight_configured = False  # type: ignore[attr-defined]


def _read(log_dir: Path, name: str) -> str:
    path = log_dir / name
    return path.read_text(encoding="utf-8") if path.exists() else ""


def _flush(logger: logging.Logger) -> None:
    for handler in logger.handlers:
        handler.flush()


# ---------------------------------------------------------------------------
# 脱敏
# ---------------------------------------------------------------------------


def test_redact_text_masks_api_keys_and_bearer_tokens() -> None:
    text = "调用失败 key=sk-jyhzcdinkvvvdlsuciaqsvmvsqjkajhxardktfrcpxcttisr"
    cleaned = redact_text(text)
    assert "sk-jyhzcdinkvvvdlsuciaqsvmvsqjkajhxardktfrcpxcttisr" not in cleaned
    assert REDACTED in cleaned

    bearer = redact_text("Authorization: Bearer abcdefgh12345678")
    assert "abcdefgh12345678" not in bearer


def test_redact_text_leaves_ordinary_text_untouched() -> None:
    assert redact_text("normal message 你好") == "normal message 你好"


@pytest.mark.parametrize(
    "key", ["api_key", "API-KEY", "apikey", "secret", "Token", "password", "Authorization"]
)
def test_redact_mapping_masks_by_key_name(key: str) -> None:
    assert redact_mapping({key: "whatever"})[key] == REDACTED


def test_redact_mapping_keeps_non_sensitive_fields() -> None:
    assert redact_mapping({"domain": "example.com", "count": 3}) == {
        "domain": "example.com",
        "count": 3,
    }


def test_redaction_filter_cleans_msg_args_and_extra() -> None:
    record = logging.LogRecord(
        name="truesight.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="token=%s",
        args=("sk-abcdefgh12345678",),
        exc_info=None,
    )
    record.api_key = "plain-secret-value"

    assert RedactionFilter().filter(record) is True

    assert "sk-abcdefgh12345678" not in record.msg
    assert "sk-abcdefgh12345678" not in str(record.args)
    assert record.api_key == REDACTED


def test_redaction_filter_handles_mapping_args() -> None:
    record = logging.LogRecord(
        name="truesight.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="%(api_key)s",
        args=({"api_key": "sk-abcdefgh12345678"},),
        exc_info=None,
    )
    RedactionFilter().filter(record)
    assert record.getMessage() == REDACTED


# ---------------------------------------------------------------------------
# 格式化器
# ---------------------------------------------------------------------------


def _make_record(message: str, level: int = logging.INFO, **extra: object) -> logging.LogRecord:
    record = logging.LogRecord(
        name="truesight.app.demo",
        level=level,
        pathname=__file__,
        lineno=1,
        msg=message,
        args=None,
        exc_info=None,
    )
    for key, value in extra.items():
        setattr(record, key, value)
    return record


def test_console_formatter_includes_level_logger_context_and_message() -> None:
    bind_context(request_id="rid-1", mode="public")
    output = ConsoleFormatter().format(_make_record("收到请求"))
    assert "INFO" in output
    assert "truesight.app.demo" in output
    assert "request_id=rid-1" in output
    assert "mode=public" in output
    assert "收到请求" in output


def test_console_formatter_never_leaks_secret() -> None:
    output = ConsoleFormatter().format(
        _make_record("key is sk-abcdefgh12345678", api_key="sk-abcdefgh12345678")
    )
    assert "sk-abcdefgh12345678" not in output
    assert REDACTED in output


def test_json_formatter_emits_valid_json_with_context_and_extras() -> None:
    bind_context(trace_id="t-9")
    payload = json.loads(JsonFormatter().format(_make_record("crawled", url="https://a.test")))

    assert payload["level"] == "INFO"
    assert payload["logger"] == "truesight.app.demo"
    assert payload["message"] == "crawled"
    assert payload["trace_id"] == "t-9"
    assert payload["url"] == "https://a.test"
    assert "ts" in payload


def test_json_formatter_redacts_context_secrets() -> None:
    bind_context(api_key="sk-abcdefgh12345678")
    payload = json.loads(JsonFormatter().format(_make_record("noop")))
    assert payload["api_key"] == REDACTED
    assert "sk-abcdefgh12345678" not in json.dumps(payload)


def test_json_formatter_includes_exception_text() -> None:
    try:
        raise ValueError("boom-with-secret sk-abcdefgh12345678")
    except ValueError:
        import sys

        record = logging.LogRecord(
            name="truesight.app.demo",
            level=logging.ERROR,
            pathname=__file__,
            lineno=1,
            msg="failed",
            args=None,
            exc_info=sys.exc_info(),
        )
    payload = json.loads(JsonFormatter().format(record))
    assert "ValueError" in payload["exception"]
    assert "sk-abcdefgh12345678" not in payload["exception"]


def test_max_level_filter_only_allows_up_to_threshold() -> None:
    level_filter = MaxLevelFilter(logging.WARNING)
    assert level_filter.filter(_make_record("w", logging.WARNING)) is True
    assert level_filter.filter(_make_record("e", logging.ERROR)) is False
    assert level_filter.filter(_make_record("i", logging.INFO)) is True


# ---------------------------------------------------------------------------
# 上下文
# ---------------------------------------------------------------------------


def test_log_context_restores_previous_state() -> None:
    bind_context(request_id="outer")
    with log_context(request_id="inner", trace_id="t1"):
        assert current_context() == {"request_id": "inner", "trace_id": "t1"}
    assert current_context() == {"request_id": "outer"}


def test_log_context_restores_on_exception() -> None:
    bind_context(step="a")
    with pytest.raises(RuntimeError), log_context(step="b"):
        raise RuntimeError("boom")
    assert current_context() == {"step": "a"}


def test_clear_context_empties_state() -> None:
    bind_context(request_id="x")
    clear_context()
    assert current_context() == {}


# ---------------------------------------------------------------------------
# 装配与落盘
# ---------------------------------------------------------------------------


def test_get_logger_uses_application_namespace() -> None:
    assert get_logger("app.api.goto").name == "truesight.app.api.goto"
    assert get_logger(LOGGER_NAMESPACE).name == LOGGER_NAMESPACE
    assert get_logger("truesight.custom").name == "truesight.custom"


def test_log_event_accepts_structured_fields(configured: tuple[logging.Logger, Path]) -> None:
    logger, log_dir = configured
    log_event(logger, logging.WARNING, "SSRF 拦截", host="127.0.0.1", reason="内网")
    _flush(logger)

    lines = [line for line in _read(log_dir, "run.log").splitlines() if line.strip()]
    payload = json.loads(lines[-1])
    assert payload["message"] == "SSRF 拦截"
    assert payload["host"] == "127.0.0.1"
    assert payload["reason"] == "内网"


def test_configure_logging_creates_three_log_files(configured: tuple[logging.Logger, Path]) -> None:
    logger, log_dir = configured
    logger.info("hello")
    _flush(logger)
    assert (log_dir / "run.log").exists()
    assert (log_dir / "warning.log").exists()
    assert (log_dir / "error.log").exists()


def test_configure_logging_is_idempotent_without_force(
    configured: tuple[logging.Logger, Path],
) -> None:
    logger, log_dir = configured
    before = len(logger.handlers)
    again = configure_logging(Settings(_env_file=None), log_dir=log_dir)
    assert again is logger
    assert len(logger.handlers) == before


def test_configure_logging_force_replaces_handlers(
    configured: tuple[logging.Logger, Path],
) -> None:
    logger, log_dir = configured
    first = list(logger.handlers)
    configure_logging(Settings(_env_file=None), log_dir=log_dir, force=True)
    assert all(h not in first for h in logger.handlers)


def test_levels_are_split_across_files(configured: tuple[logging.Logger, Path]) -> None:
    logger, log_dir = configured
    logger.debug("debug-line")
    logger.info("info-line")
    logger.warning("warning-line")
    logger.error("error-line")
    _flush(logger)

    run_log = _read(log_dir, "run.log")
    warning_log = _read(log_dir, "warning.log")
    error_log = _read(log_dir, "error.log")

    assert "debug-line" in run_log
    assert "info-line" in run_log
    assert "warning-line" in run_log
    assert "error-line" in run_log

    assert "warning-line" in warning_log
    assert "error-line" not in warning_log
    assert "info-line" not in warning_log

    assert "error-line" in error_log
    assert "warning-line" not in error_log


def test_file_logs_are_json_lines_and_redacted(
    configured: tuple[logging.Logger, Path],
) -> None:
    logger, log_dir = configured
    logger.warning("leak attempt sk-abcdefgh12345678")
    _flush(logger)

    lines = [line for line in _read(log_dir, "run.log").splitlines() if line.strip()]
    assert lines, "run.log 应有内容"
    payload = json.loads(lines[-1])
    assert payload["level"] == "WARNING"
    assert "sk-abcdefgh12345678" not in lines[-1]
    assert REDACTED in lines[-1]
