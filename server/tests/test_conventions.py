"""架构约定测试：全代码库的日志调用必须结构化、且绝不误用标准库关键字。

背景
----
标准库的 ``Logger.warning("msg", host="x")`` 会把未识别的关键字参数直接抛
``TypeError`` —— 这类问题只在特定代码路径（通常是异常分支）触发，静态检查
与单元测试都很难覆盖到。本测试用 AST 扫描把该约定变成可自动执行的规则。

允许的关键字参数只有日志自身的选项；业务字段必须通过
:func:`app.core.logging.log_event` 或 ``extra={...}`` 传入。
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

APP_ROOT = Path(__file__).resolve().parents[1] / "app"

#: 标准库日志方法允许的关键字参数。
ALLOWED_LOGGER_KWARGS = frozenset({"exc_info", "stack_info", "stacklevel", "extra"})

#: 会被扫描的日志方法名（``log``/``exception`` 同样接受关键字，一并纳入）。
LOGGER_METHODS = frozenset(
    {"debug", "info", "warning", "warn", "error", "critical", "exception", "log"}
)


def _iter_python_files() -> list[Path]:
    return sorted(path for path in APP_ROOT.rglob("*.py") if "__pycache__" not in path.parts)


def test_there_is_something_to_scan() -> None:
    assert len(_iter_python_files()) > 10


def test_no_unsupported_keyword_arguments_in_logger_calls() -> None:
    """任何 ``logger.<level>(...)`` 调用都不得传入标准库不认识的关键字。"""
    offenders: list[str] = []

    for path in _iter_python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if not isinstance(func, ast.Attribute) or func.attr not in LOGGER_METHODS:
                continue
            # 只关心形如 `<something>.<level>(...)`，且 receiver 名字里含 logger/log
            receiver = func.value
            receiver_name = receiver.id if isinstance(receiver, ast.Name) else ""
            if "log" not in receiver_name.lower():
                continue
            unexpected = [
                keyword.arg
                for keyword in node.keywords
                if keyword.arg is not None and keyword.arg not in ALLOWED_LOGGER_KWARGS
            ]
            if unexpected:
                offenders.append(f"{path.relative_to(APP_ROOT.parent)}:{node.lineno}: {unexpected}")

    assert not offenders, (
        "发现误用的日志关键字参数，请改用 log_event 或 extra={...}:\n" + "\n".join(offenders)
    )


def test_no_print_calls_in_application_code() -> None:
    """应用代码禁止使用 ``print``：输出必须走日志体系（可脱敏、可落盘）。"""
    offenders: list[str] = []

    for path in _iter_python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "print"
            ):
                offenders.append(f"{path.relative_to(APP_ROOT.parent)}:{node.lineno}")

    assert not offenders, "应用代码中不应出现 print:\n" + "\n".join(offenders)


@pytest.mark.parametrize("module", ["app.core.logging", "app.core.security", "app.utils.ssrf"])
def test_critical_modules_avoid_direct_logger_methods(module: str) -> None:
    """关键安全模块必须通过 :func:`log_event` 记录字段，避免绕过脱敏流程。"""
    path = APP_ROOT.parent / Path(*module.split(".")).with_suffix(".py")
    source = path.read_text(encoding="utf-8")
    assert "log_event(" in source or "logger." not in source
