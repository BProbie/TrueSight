"""API 层测试夹具。

所有用例：
* 使用内存 SQLite 与临时数据目录；
* 注入假 DNS 解析器（绝不访问真实网络）；
* 注入脚本化评估器，精确控制判定路径；
* 测试结束后清理日志处理器，避免污染其他测试模块。
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from app.context import AppContext, build_context
from app.core.config import Settings
from app.core.logging import LOGGER_NAMESPACE
from app.core.site_config import SiteConfig
from app.db.enums import ListEntryKind, ListType
from app.db.models import ListEntry, ProtectedAsset
from app.engine.contracts import SiteAssessment, Verdict
from app.main import create_app
from app.utils.ssrf import SsrfGuard
from fastapi.testclient import TestClient

#: 测试统一使用该公网 IP 作为解析结果。
FAKE_PUBLIC_IP = "93.184.216.34"


def fake_resolver(_host: str) -> tuple[str, ...]:
    return (FAKE_PUBLIC_IP,)


class ScriptedAssessor:
    """可脚本化的假评估器。"""

    name = "scripted"

    def __init__(self, verdict: Verdict = Verdict.SAFE, *, score: int = 0) -> None:
        self.verdict = verdict
        self.score = score
        self.calls: list[tuple[str, int]] = []

    async def assess(
        self, url: Any, *, protection_level: int, allow_llm: bool = False
    ) -> SiteAssessment:
        host = getattr(url, "host", "")
        self.calls.append((host, protection_level))
        from app.db.enums import Intent, RiskLevel

        return SiteAssessment(
            domain=host,
            verdict=self.verdict,
            score=self.score,
            risk_level=RiskLevel.HIGH if self.verdict is Verdict.DANGEROUS else RiskLevel.UNKNOWN,
            intent=Intent.PHISHING if self.verdict is Verdict.DANGEROUS else Intent.UNKNOWN,
            reasons=("脚本化结论",),
        )


@pytest.fixture(autouse=True)
def _cleanup_log_handlers() -> Iterator[None]:
    """create_app 会调用 configure_logging；这里在用例结束后回收处理器。"""
    yield
    logger = logging.getLogger(LOGGER_NAMESPACE)
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
    logger._truesight_configured = False  # type: ignore[attr-defined]


@pytest.fixture()
def build_client(
    settings: Settings,
) -> Iterator[Callable[..., TestClient]]:
    """返回一个创建测试客户端的工厂。

    用法::

        with build_client(assessor=ScriptedAssessor(Verdict.DANGEROUS, score=90)) as client:
            ...
    """
    opened: list[AppContext] = []

    def _factory(
        *,
        assessor: ScriptedAssessor | None = None,
        settings_override: Settings | None = None,
        seed: bool = False,
        site_config: SiteConfig | None = None,
    ) -> TestClient:
        active_settings = settings_override or settings
        context = build_context(
            active_settings,
            assessor=assessor,
            ssrf_guard=SsrfGuard.from_settings(active_settings, resolver=fake_resolver),
        )
        context.database.create_all()
        if seed:
            _seed_lists(context)
        opened.append(context)
        return TestClient(create_app(active_settings, context=context, site_config=site_config))

    yield _factory

    for context in opened:
        context.close()


def _seed_lists(context: AppContext) -> None:
    """写入一份固定的名单：受保护资产 + 白名单 + 黑名单。"""
    with context.database.session_scope() as session:
        session.add(
            ProtectedAsset(value="example.com", registrable_domain="example.com", label="主站")
        )
        session.add(
            ListEntry(list_type=ListType.WHITELIST, kind=ListEntryKind.DOMAIN, value="trusted.test")
        )
        session.add(
            ListEntry(list_type=ListType.BLACKLIST, kind=ListEntryKind.DOMAIN, value="evil.test")
        )


@pytest.fixture()
def seeded_client(build_client: Callable[..., TestClient]) -> Iterator[TestClient]:
    """带名单数据的默认客户端（使用放行结论的评估器）。"""
    with build_client(seed=True) as client:
        yield client
