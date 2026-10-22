"""``app.services.disposition`` 的单元测试。

核心契约
--------
1. **三步可分别降级**：缺哪一环就少做哪一步，判定结论与其余环节不受影响。
2. **可重入**：反复处置同一条命中不会产生垃圾数据（证据按内容去重、留痕更新）。
3. **默认不对外发送**：``submit_abuse=False``（默认）时一次请求都不发。
4. **只有真正发送成功才推进状态**：dry-run 演练不把命中改成「已上报」。
5. **报告不回流判定**：处置只写 ``report_markdown``，绝不改动分数与风险等级。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from app.core.config import Settings
from app.core.errors import NotFoundError, UpstreamError
from app.db.base import utcnow
from app.db.enums import EvidenceKind, FindingSource, FindingStatus, Intent, RiskLevel
from app.db.models import Finding, FindingEvidence
from app.db.session import Database
from app.engine.analyzers.ssl_icp import TlsInfo
from app.engine.contracts import SiteAssessment, Verdict
from app.engine.crawler.fetcher import FetchResult
from app.engine.reporting import (
    TEMPLATE_PROVIDER,
    ReportArtifact,
    ReportContext,
    ReportingPipeline,
)
from app.services.abuse import AbuseService, WebhookAbuseChannel
from app.services.disposition import NOTES, VERDICT_BY_RISK, DispositionService
from app.services.evidence import EvidenceCollector, EvidenceStore
from app.services.findings import fingerprint_for
from app.utils.ssrf import SsrfGuard
from sqlalchemy import select

ENDPOINT = "https://abuse.example.test/api/report"
API_KEY = "sk-abuse-secret-key"
PUBLIC_IP = "93.184.216.34"
DOMAIN = "fake.example"
LOGIN_URL = f"https://{DOMAIN}/login"

HTML = "<html><head><title>示例登录</title></head><body>请登录后充值提现</body></html>"


def public_resolver(_host: str) -> tuple[str, ...]:
    return (PUBLIC_IP,)


def make_settings(**overrides: object) -> Settings:
    base: dict[str, object] = {
        "secret_key": "unit-test-key",
        "features": {"abuse_channel_enabled": True},
    }
    base.update(overrides)
    return Settings(_env_file=None, **base)  # type: ignore[arg-type]


class FakeFetcher:
    name = "fake"

    def __init__(self, *, error: Exception | None = None) -> None:
        self._error = error
        self.calls: list[str] = []

    async def fetch(self, url: str, *, respect_robots: bool | None = None) -> FetchResult:
        self.calls.append(url)
        if self._error is not None:
            raise self._error
        return FetchResult(
            requested_url=url,
            final_url=url,
            status_code=200,
            content_type="text/html",
            text=HTML,
            headers={"content-type": "text/html"},
            hops=0,
            elapsed_ms=8.0,
            truncated=False,
        )


class FakeTls:
    name = "fake"

    async def inspect(self, host: str, port: int = 443) -> TlsInfo:
        return TlsInfo(host=host, protocol="TLSv1.3", san_domains=(host,), organization="Example")


class CapturingRegistry:
    """记录报告生成实际用到的上下文（用于断言「文本证据被复用」）。"""

    def __init__(self) -> None:
        self.contexts: list[ReportContext] = []

    async def generate(self, context: ReportContext) -> ReportArtifact:
        self.contexts.append(context)
        return ReportArtifact(
            markdown=f"# 报告 {context.domain}",
            provider="capture",
            model="fake-model",
            prompt_version="report-v1",
            generated_at=utcnow(),
        )


class BrokenReporting:
    """永远抛错的报告生成器：用于验证「报告失败不影响其余环节」。"""

    name = "broken"

    async def generate(self, context: ReportContext) -> ReportArtifact:
        raise RuntimeError("报告通道炸了")


def make_finding(
    database: Database,
    *,
    score: int = 88,
    status: FindingStatus = FindingStatus.PENDING_REVIEW,
    risk_level: RiskLevel = RiskLevel.HIGH,
) -> Finding:
    finding = Finding(
        fingerprint=fingerprint_for(DOMAIN),
        domain=DOMAIN,
        url=LOGIN_URL,
        protected_asset="example.com",
        source=FindingSource.REPORT,
        status=status,
        risk_level=risk_level,
        intent=Intent.PHISHING,
        score=score,
        score_factors={"scripted": 1, "skipped": ["rdap_whois", "dns_resolve"]},
        rationale=["页面存在仿冒登录表单", "证书与品牌域名不匹配"],
    )
    with database.session_scope() as session:
        session.add(finding)
        session.flush()
        session.expunge(finding)
        return finding


def make_evidence(tmp_path: Path, database: Database, *, fetcher: Any = None) -> EvidenceCollector:
    return EvidenceCollector(
        store=EvidenceStore(tmp_path / "evidence"),
        database=database,
        fetcher=fetcher if fetcher is not None else FakeFetcher(),
        tls=FakeTls(),
        ssrf_guard=SsrfGuard(resolver=public_resolver),
    )


def make_abuse(database: Database, *, real: bool = True) -> AbuseService:
    channel = (
        WebhookAbuseChannel(
            endpoint=ENDPOINT,
            api_key=API_KEY,
            ssrf_guard=SsrfGuard(resolver=public_resolver),
        )
        if real
        else None
    )
    return AbuseService(settings=make_settings(), database=database, channel=channel)


def make_service(
    database: Database,
    tmp_path: Path,
    *,
    reporting: Any = None,
    evidence: Any = "auto",
    abuse: Any = None,
) -> DispositionService:
    return DispositionService(
        database=database,
        reporting=reporting if reporting is not None else CapturingRegistry(),
        evidence=(make_evidence(tmp_path, database) if evidence == "auto" else evidence),
        abuse=abuse,
    )


def _finding(database: Database) -> Finding:
    with database.session_scope() as session:
        row = session.execute(select(Finding)).scalar_one()
        session.expunge(row)
        return row


def _evidence_rows(database: Database) -> list[FindingEvidence]:
    with database.session_scope() as session:
        rows = list(session.execute(select(FindingEvidence)).scalars())
        for row in rows:
            session.expunge(row)
        return rows


# ---------------------------------------------------------------------------
# 完整处置
# ---------------------------------------------------------------------------


async def test_process_runs_evidence_then_report(database: Database, tmp_path: Path) -> None:
    finding = make_finding(database)
    fetcher = FakeFetcher()
    reporting = CapturingRegistry()
    service = DispositionService(
        database=database,
        reporting=reporting,
        evidence=make_evidence(tmp_path, database, fetcher=fetcher),
    )

    outcome = await service.process(finding.id, brand="示例品牌")

    assert outcome.degraded is False
    assert outcome.report is not None
    assert outcome.report.provider == "capture"
    # 报告复用了取证抓回的正文，没有第二次网络往返
    assert fetcher.calls == [LOGIN_URL]
    assert "充值提现" in reporting.contexts[0].text_excerpt
    assert reporting.contexts[0].brand == "示例品牌"
    # 报告落库，且不回流判定字段
    stored = _finding(database)
    assert stored.report_markdown == f"# 报告 {DOMAIN}"
    assert stored.score == 88
    assert stored.risk_level is RiskLevel.HIGH
    assert stored.status is FindingStatus.PENDING_REVIEW
    assert len(_evidence_rows(database)) == 4


async def test_process_falls_back_to_stored_facts_without_assessment(
    database: Database, tmp_path: Path
) -> None:
    """没有原始评估结论时（例如历史命中的重扫），由落库字段反推结论标签。"""
    finding = make_finding(database)
    reporting = CapturingRegistry()
    service = DispositionService(
        database=database, reporting=reporting, evidence=make_evidence(tmp_path, database)
    )

    await service.process(finding.id)

    context = reporting.contexts[0]
    assert context.verdict == VERDICT_BY_RISK[RiskLevel.HIGH] == "dangerous"
    assert context.text_excerpt
    assert context.skipped_capabilities == ("rdap_whois", "dns_resolve")


async def test_process_prefers_the_fresh_assessment(database: Database, tmp_path: Path) -> None:
    finding = make_finding(database)
    reporting = CapturingRegistry()
    service = DispositionService(
        database=database, reporting=reporting, evidence=make_evidence(tmp_path, database)
    )
    assessment = SiteAssessment(
        domain=DOMAIN,
        verdict=Verdict.SUSPICIOUS,
        score=55,
        risk_level=RiskLevel.MEDIUM,
        intent=Intent.INVESTMENT_FRAUD,
        reasons=("本次新结论",),
        skipped_capabilities=("visual_similarity",),
    )

    await service.process(finding.id, assessment=assessment)

    context = reporting.contexts[0]
    assert context.verdict == "suspicious"
    assert context.score == 55
    assert context.reasons == ("本次新结论",)
    assert context.skipped_capabilities == ("visual_similarity",)


async def test_process_uses_the_template_pipeline_by_default(
    database: Database, tmp_path: Path
) -> None:
    """未配置任何大模型时，规则模板兜底仍然产出报告。"""
    finding = make_finding(database)
    service = DispositionService(
        database=database,
        reporting=ReportingPipeline(),
        evidence=make_evidence(tmp_path, database),
    )

    outcome = await service.process(finding.id)

    assert outcome.report is not None
    assert outcome.report.provider == TEMPLATE_PROVIDER
    assert "# 仿冒研判报告" in _finding(database).report_markdown


# ---------------------------------------------------------------------------
# 可重入
# ---------------------------------------------------------------------------


async def test_process_is_reentrant(database: Database, tmp_path: Path) -> None:
    finding = make_finding(database)
    service = make_service(database, tmp_path)

    first = await service.process(finding.id)
    second = await service.process(finding.id)

    assert first.report is not None and second.report is not None
    assert second.evidence is not None
    # HTML / TEXT / TLS 内容一致 → 不重复建索引；清单每次都新写一份
    assert second.evidence.reused == 3
    assert len(_evidence_rows(database)) == 5
    assert _finding(database).report_markdown == f"# 报告 {DOMAIN}"


# ---------------------------------------------------------------------------
# 降级
# ---------------------------------------------------------------------------


async def test_missing_components_are_reported_and_do_not_raise(
    database: Database,
) -> None:
    finding = make_finding(database)
    service = DispositionService(database=database)

    outcome = await service.process(finding.id)

    assert outcome.skipped == ("evidence", "report")
    assert NOTES["no_evidence"] in outcome.notes
    assert NOTES["no_reporting"] in outcome.notes
    assert outcome.degraded is True
    # 判定结论完全不受处置缺失影响
    assert _finding(database).score == 88


async def test_report_failure_keeps_the_evidence(database: Database, tmp_path: Path) -> None:
    finding = make_finding(database)
    service = DispositionService(
        database=database,
        reporting=BrokenReporting(),
        evidence=make_evidence(tmp_path, database),
    )

    outcome = await service.process(finding.id)

    assert outcome.report is None
    assert NOTES["report_failed"] in outcome.notes
    assert "report" not in outcome.skipped  # 环节跑了，只是失败
    assert outcome.evidence is not None
    assert len(_evidence_rows(database)) == 4


async def test_evidence_failure_still_produces_a_report(database: Database, tmp_path: Path) -> None:
    finding = make_finding(database)
    reporting = CapturingRegistry()
    service = DispositionService(
        database=database,
        reporting=reporting,
        evidence=make_evidence(tmp_path, database, fetcher=FakeFetcher(error=UpstreamError("炸"))),
    )

    outcome = await service.process(finding.id)

    assert outcome.report is not None
    assert reporting.contexts[0].text_excerpt == ""
    assert outcome.evidence is not None
    assert outcome.evidence.skipped == ("html", "text")
    assert outcome.degraded is True  # 取证内部降级必须透出


async def test_evidence_phase_failure_is_reported(database: Database) -> None:
    finding = make_finding(database)

    class BrokenEvidence:
        async def collect(self, **kwargs: Any) -> Any:
            raise RuntimeError("取证炸了")

    service = DispositionService(
        database=database, reporting=CapturingRegistry(), evidence=BrokenEvidence()
    )

    outcome = await service.process(finding.id)

    assert outcome.evidence is None
    assert NOTES["evidence_failed"] in outcome.notes
    assert outcome.report is not None


async def test_unknown_finding_is_rejected(database: Database) -> None:
    service = DispositionService(database=database)
    with pytest.raises(NotFoundError):
        await service.process(999)


# ---------------------------------------------------------------------------
# 举报环节
# ---------------------------------------------------------------------------


async def test_abuse_is_not_submitted_by_default(database: Database, tmp_path: Path) -> None:
    finding = make_finding(database)
    service = make_service(database, tmp_path, abuse=make_abuse(database))

    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(ENDPOINT)
        outcome = await service.process(finding.id)

    assert route.called is False
    assert outcome.abuse is None
    assert _finding(database).status is FindingStatus.PENDING_REVIEW


async def test_dry_run_abuse_keeps_the_finding_status(database: Database, tmp_path: Path) -> None:
    finding = make_finding(database)
    service = make_service(database, tmp_path, abuse=make_abuse(database))

    outcome = await service.process(finding.id, submit_abuse=True)

    assert outcome.abuse is not None
    assert outcome.abuse.dry_run is True
    assert _finding(database).status is FindingStatus.PENDING_REVIEW


async def test_confirmed_abuse_marks_the_finding_reported(
    database: Database, tmp_path: Path
) -> None:
    finding = make_finding(database)
    service = make_service(database, tmp_path, abuse=make_abuse(database))

    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(ENDPOINT).mock(return_value=httpx.Response(200, json={}))
        outcome = await service.process(
            finding.id, submit_abuse=True, confirm_abuse=True, actor="reviewer"
        )

    assert route.called
    assert outcome.abuse is not None
    assert outcome.abuse.status == "submitted"
    stored = _finding(database)
    assert stored.status is FindingStatus.REPORTED
    assert stored.reviewed_by == "reviewer"
    # 举报带上证据清单引用，但不外传证据本体
    body = route.calls[-1].request.content.decode("utf-8")
    assert "manifest.json" in body
    assert HTML not in body


async def test_abuse_carries_the_manifest_reference(database: Database, tmp_path: Path) -> None:
    finding = make_finding(database)
    service = make_service(database, tmp_path, abuse=make_abuse(database, real=False))

    outcome = await service.process(finding.id, submit_abuse=True)

    assert outcome.abuse is not None
    assert outcome.abuse.request_body["evidence_manifest"].endswith("manifest.json")


async def test_missing_abuse_service_is_reported(database: Database, tmp_path: Path) -> None:
    finding = make_finding(database)
    service = make_service(database, tmp_path, abuse=None)

    outcome = await service.process(finding.id, submit_abuse=True)

    assert "abuse" in outcome.skipped
    assert NOTES["no_abuse"] in outcome.notes


async def test_abuse_failure_is_reported_without_raising(
    database: Database, tmp_path: Path
) -> None:
    finding = make_finding(database)

    class BrokenAbuse:
        async def submit_finding(self, *args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("通道炸了")

    service = make_service(database, tmp_path, abuse=BrokenAbuse())
    outcome = await service.process(finding.id, submit_abuse=True)

    assert outcome.abuse is None
    assert "abuse" in outcome.skipped
    assert outcome.degraded is True
    assert NOTES["abuse_failed"] in outcome.notes
    assert _finding(database).status is FindingStatus.PENDING_REVIEW


# ---------------------------------------------------------------------------
# 其他
# ---------------------------------------------------------------------------


def test_capabilities_reports_the_assembly_state(database: Database) -> None:
    empty = DispositionService(database=database)
    assert empty.capabilities == {"evidence": False, "reporting": False, "abuse": False}


def test_verdict_mapping_covers_every_risk_level() -> None:
    for level in RiskLevel:
        assert level in VERDICT_BY_RISK
    assert VERDICT_BY_RISK[RiskLevel.CRITICAL] == "dangerous"
    assert VERDICT_BY_RISK[RiskLevel.LOW] == "suspicious"
    assert VERDICT_BY_RISK[RiskLevel.UNKNOWN] == "indeterminate"


async def test_outcome_summary_is_serialisable(database: Database, tmp_path: Path) -> None:
    finding = make_finding(database)
    service = make_service(database, tmp_path, abuse=make_abuse(database, real=False))
    outcome = await service.process(finding.id, submit_abuse=True)

    payload = outcome.as_dict()
    assert json.loads(json.dumps(payload, ensure_ascii=False)) == payload
    assert payload["report"]["llm"] is True
    assert payload["evidence"]["indexed"] == 4
    assert payload["abuse"]["dry_run"] is True
    assert set(payload) == {
        "finding_id",
        "degraded",
        "skipped",
        "notes",
        "report",
        "evidence",
        "abuse",
    }


async def test_evidence_kinds_are_expected_ones(database: Database, tmp_path: Path) -> None:
    finding = make_finding(database)
    service = make_service(database, tmp_path)
    outcome = await service.process(finding.id, create_report=False)

    assert outcome.evidence is not None
    assert {item.kind for item in outcome.evidence.artifacts} == {
        EvidenceKind.HTML,
        EvidenceKind.TEXT,
        EvidenceKind.TLS,
        EvidenceKind.REPORT,
    }
    assert outcome.report is None
    assert _finding(database).report_markdown == ""
