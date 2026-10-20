"""结构化日志：上下文传播、分级落盘、敏感信息脱敏。

设计要点
--------
* **命名空间收敛**：所有应用日志挂在 ``truesight.*`` 下，不污染 root logger，
  便于在测试与嵌入场景中精确控制。
* **零密钥泄露**：既按 key 名脱敏（``api_key`` / ``token`` …），也按取值特征
  脱敏（``sk-xxxx`` / ``Bearer xxx``），最终输出再兜底扫一遍。
* **上下文随请求传播**：通过 :mod:`contextvars` 注入 ``request_id`` / ``trace_id``
  / ``mode`` 等字段，无需层层透传参数。
* **三分日志**：运行（全量）、警告（仅 WARNING）、错误（ERROR 及以上），
  对应方案里的「运行日志 / 警告日志 / 错误日志」。
"""

from __future__ import annotations

import json
import logging
import logging.handlers
import re
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.core.config import Settings, get_settings

#: 应用日志命名空间根。
LOGGER_NAMESPACE = "truesight"

#: 脱敏后的占位文本。
REDACTED = "***redacted***"

#: 按字段名判定敏感（大小写不敏感）。
_SENSITIVE_KEY_RE = re.compile(
    r"(api[_-]?key|apikey|secret|token|password|passwd|authorization|"
    r"credential|cookie|session|private[_-]?key)",
    re.IGNORECASE,
)

#: 按取值特征判定敏感（兜底，防止密钥出现在自由文本里）。
_SECRET_VALUE_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{8,}"),
)

#: LogRecord 的内建字段，扫描额外字段时跳过。
_RESERVED_RECORD_ATTRS: frozenset[str] = frozenset(
    {
        "name",
        "msg",
        "args",
        "levelname",
        "levelno",
        "pathname",
        "filename",
        "module",
        "exc_info",
        "exc_text",
        "stack_info",
        "lineno",
        "funcName",
        "created",
        "msecs",
        "relativeCreated",
        "thread",
        "threadName",
        "processName",
        "process",
        "taskName",
        "message",
        "asctime",
    }
)


# ---------------------------------------------------------------------------
# 脱敏
# ---------------------------------------------------------------------------


def redact_text(value: str) -> str:
    """按取值特征清洗字符串中的密钥。"""
    for pattern in _SECRET_VALUE_RES:
        value = pattern.sub(REDACTED, value)
    return value


def redact_mapping(data: Mapping[str, Any]) -> dict[str, Any]:
    """按字段名清洗映射；非字符串值保持原样（交由最终的文本兜底）。"""
    cleaned: dict[str, Any] = {}
    for key, value in data.items():
        name = str(key)
        if _SENSITIVE_KEY_RE.search(name):
            cleaned[name] = REDACTED
        elif isinstance(value, str):
            cleaned[name] = redact_text(value)
        else:
            cleaned[name] = value
    return cleaned


class RedactionFilter(logging.Filter):
    """对 LogRecord 就地脱敏，使任何 Formatter 都拿不到明文密钥。"""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_text(record.msg)

        if record.args:
            if isinstance(record.args, Mapping):
                record.args = redact_mapping(record.args)  # type: ignore[assignment]
            elif isinstance(record.args, tuple):
                record.args = tuple(  # type: ignore[assignment]
                    redact_text(a) if isinstance(a, str) else a for a in record.args
                )

        for key, value in list(record.__dict__.items()):
            if key in _RESERVED_RECORD_ATTRS:
                continue
            if _SENSITIVE_KEY_RE.search(key):
                record.__dict__[key] = REDACTED
            elif isinstance(value, str):
                record.__dict__[key] = redact_text(value)

        return True


# ---------------------------------------------------------------------------
# 日志上下文
# ---------------------------------------------------------------------------

_context: ContextVar[dict[str, Any] | None] = ContextVar("truesight_log_context", default=None)


def current_context() -> dict[str, Any]:
    """返回当前上下文的副本。"""
    return dict(_context.get() or {})


def bind_context(**fields: Any) -> dict[str, Any]:
    """把字段绑定到当前上下文（持续到显式清除或上下文结束）。"""
    merged = current_context()
    merged.update(fields)
    _context.set(merged)
    return merged


def clear_context() -> None:
    """清空日志上下文。"""
    _context.set(None)


@contextmanager
def log_context(**fields: Any) -> Iterator[dict[str, Any]]:
    """在局部作用域内绑定日志上下文字段，退出时自动还原。"""
    token = _context.set({**current_context(), **fields})
    try:
        yield current_context()
    finally:
        _context.reset(token)


# ---------------------------------------------------------------------------
# 过滤器
# ---------------------------------------------------------------------------


class MaxLevelFilter(logging.Filter):
    """只放行不高于 ``max_level`` 的记录（用于 warning.log）。"""

    def __init__(self, max_level: int) -> None:
        super().__init__()
        self.max_level = max_level

    def filter(self, record: logging.LogRecord) -> bool:
        return record.levelno <= self.max_level


# ---------------------------------------------------------------------------
# 格式化器
# ---------------------------------------------------------------------------


class ConsoleFormatter(logging.Formatter):
    """面向控制台的可读格式：``时间 | 级别 | logger | k=v :: 消息``。"""

    def format(self, record: logging.LogRecord) -> str:
        timestamp = datetime.fromtimestamp(record.created).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        context = " ".join(f"{k}={v}" for k, v in sorted(current_context().items()))
        header = f"{timestamp} | {record.levelname:<8} | {record.name}"
        if context:
            header = f"{header} | {context}"
        body = record.getMessage()
        text = f"{header} :: {body}"
        if record.exc_info:
            text = f"{text}\n{self.formatException(record.exc_info)}"
        return redact_text(text)


class JsonFormatter(logging.Formatter):
    """面向文件的 JSON Lines 格式，便于日志聚合。"""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        payload.update(redact_mapping(current_context()))

        extras = {
            key: value
            for key, value in record.__dict__.items()
            if key not in _RESERVED_RECORD_ATTRS
        }
        if extras:
            payload.update(redact_mapping(extras))

        if record.exc_info:
            payload["exception"] = redact_text(self.formatException(record.exc_info))

        return redact_text(json.dumps(payload, ensure_ascii=False, default=str))


# ---------------------------------------------------------------------------
# 装配
# ---------------------------------------------------------------------------

_LOG_FILE_SPECS: tuple[tuple[str, str, int | None], ...] = (
    # (文件名, 类型, 级别上限) —— 上限为 None 表示不过滤
    ("run.log", "all", None),
    ("warning.log", "warning", logging.WARNING),
    ("error.log", "error", None),
)


def _build_file_handler(path: Path, kind: str, max_level: int | None) -> logging.Handler:
    handler = logging.handlers.RotatingFileHandler(
        filename=str(path),
        maxBytes=5 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    if kind == "warning" and max_level is not None:
        handler.setLevel(logging.WARNING)
        handler.addFilter(MaxLevelFilter(max_level))
    elif kind == "error":
        handler.setLevel(logging.ERROR)
    else:
        handler.setLevel(logging.DEBUG)
    handler.setFormatter(JsonFormatter())
    handler.addFilter(RedactionFilter())
    return handler


def configure_logging(
    settings: Settings | None = None,
    *,
    log_dir: Path | None = None,
    force: bool = False,
) -> logging.Logger:
    """装配 ``truesight`` 命名空间的日志处理器。

    :param settings: 全局设置；缺省取 :func:`~app.core.config.get_settings`。
    :param log_dir: 日志落盘目录；缺省为 ``<data_dir>/logs``。
    :param force: 为 ``True`` 时先清空已有处理器（重复调用安全）。
    """
    settings = settings or get_settings()
    target_dir = Path(log_dir) if log_dir is not None else settings.data_path("logs")

    logger = logging.getLogger(LOGGER_NAMESPACE)
    if getattr(logger, "_truesight_configured", False) and not force:
        return logger

    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()

    logger.setLevel(logging.DEBUG)
    logger.propagate = False

    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.DEBUG if settings.debug else logging.INFO)
    console_handler.setFormatter(ConsoleFormatter())
    console_handler.addFilter(RedactionFilter())
    logger.addHandler(console_handler)

    target_dir.mkdir(parents=True, exist_ok=True)
    for filename, kind, max_level in _LOG_FILE_SPECS:
        logger.addHandler(_build_file_handler(target_dir / filename, kind, max_level))

    logger._truesight_configured = True  # type: ignore[attr-defined]
    return logger


def get_logger(name: str) -> logging.Logger:
    """获取应用命名空间下的 logger。

    ``get_logger(__name__)`` 会得到 ``truesight.app.core.config`` 之类的名字。
    """
    if name == LOGGER_NAMESPACE or name.startswith(f"{LOGGER_NAMESPACE}."):
        return logging.getLogger(name)
    return logging.getLogger(f"{LOGGER_NAMESPACE}.{name}")


# 库最佳实践：未被 configure_logging 装配时，避免因缺少处理器而在 stderr 刷屏。
logging.getLogger(LOGGER_NAMESPACE).addHandler(logging.NullHandler())


def log_event(logger: logging.Logger, level: int, message: str, /, **fields: Any) -> None:
    """结构化日志的便捷入口。

    标准库 ``Logger.warning("msg", host="x")`` 会把未知关键字直接抛 ``TypeError``；
    这里统一把它们塞进 ``extra``，避免踩坑，并让字段自动走格式化器的脱敏流程。
    """
    logger.log(level, message, extra=fields or None)
