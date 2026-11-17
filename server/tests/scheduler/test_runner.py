"""``app.scheduler.runner`` 的单元测试。

核心契约
--------
1. **每个任务类型都有明确行为**：要么执行，要么明确跳过并说明原因（不留黑洞）。
2. **成本可控**：候选生成量、落库命中数、重扫条数都受配置上限约束。
3. **单点失败不中断**：某个候选评估失败只计数降级，整轮扫描照常完成。
4. **全程落库留痕**：每次执行都有 ``TaskRecord``（状态、执行/跳过步骤、说明）。
5. **默认不对外发送**：举报任务只生成演练留痕，不推进处置状态。

全部依赖均为注入的假实现，测试不访问真实网络。
"""

from __future__ import annotations

import asyncio
import random
from pathlib import Path
from typing import Any

from app.core.config import ScheduleSettings, Settings
from app.core.errors import InputError, UpstreamError
from app.db.base import utcnow
from app.db.enums import FindingSource, FindingStatus, Intent, RiskLevel, TaskKind, TaskStatus
from app.db.models import AbuseReportRecord, Finding, FindingEvidence, TaskRecord
from app.db.session import Database
from app.engine.analyzers.ssl_icp import TlsInfo
from app.engine.contracts import SiteAssessment, Verdict
from app.engine.crawler.fetcher import FetchResult
from app.engine.dga.generator import DomainGenerator
from app.engine.dga.watcher import DomainRecord, StaticDomainFeed
from app.engine.reporting import ReportingPipeline
from app.scheduler.runner import NOTES, UNSCHEDULABLE_NOTES, TaskRunner
from app.services.abuse import AbuseService
from app.services.disposition import DispositionService
from app.services.evidence import EvidenceCollector, EvidenceStore
from app.services.findings import FindingRecorder
from app.services.lists import ListSnapshot, StaticListRepository
from app.utils.ssrf import SsrfGuard
from sqlalchemy import select

DOMAIN = "fake.example"
PUBLIC_IP = "93.184.216.34"

#: 需要真正执行（而非明确跳过）的任务类型。
SCHEDULED_KINDS = (
    TaskKind.TYPOSQUAT_SCAN,
    TaskKind.NEW_DOMAIN_WATCH,
    TaskKind.CONTENT_CHECK,
    TaskKind.FORENSICS,
    TaskKind.ABUSE_REPORT,
)


def public_resolver(_host: str) -> tuple[str, ...]:
    return (PUBLIC_IP,)


def make_settings(**overrides: object) -> Settings:
    base: dict[str, object] = {
        "secret_key": "unit-test-key",
        "features": {"abuse_channel_enabled": True},
    }
    base.update(overrides)
    return Settings(_env_file=None, **base)  # type: ignore[arg-type]


def snapshot(*, protected: tuple[str, ...] = ("example.com",)) -> ListSnapshot:
    return ListSnapshot(
        protected_domains=frozenset(protected),
        brand_labels=frozenset({"example"}),
        brand_keywords=frozenset({"example", "投资"}),
    )


class ScriptedAssessor:
    """按脚本返回结论的假评估器；记录被测域名，便于断言扫描范围。"""

    name = "scripted"

    def __init__(
        self,
        *,
        verdict: Verdict = Verdict.DANGEROUS,
        score: int = 88,
        risk_level: RiskLevel | None = None,
        fail_all: bool = False,
    ) -> None:
        self._verdict = verdict
        self._score = score
        self._risk_level = risk_level or (
            RiskLevel.HIGH if verdict is Verdict.DANGEROUS else RiskLevel.UNKNOWN
        )
        self._fail_all = fail_all
        self.calls: list[str] = []
        #: 后台扫描必须允许 AI 复核（``allow_llm=True``）。
        self.llm_calls: list[bool] = []

    async def assess(
        self, url: Any, *, protection_level: int, allow_llm: bool = False
    ) -> SiteAssessment:
        host = getattr(url, "host", "")
        self.calls.append(host)
        self.llm_calls.append(allow_llm)
        if self._fail_all:
            raise UpstreamError("脚本化失败")
        return SiteAssessment(
            domain=host,
            verdict=self._verdict,
            score=self._score,
            risk_level=self._risk_level,
            intent=Intent.PHISHING if self._verdict is Verdict.DANGEROUS else Intent.UNKNOWN,
            reasons=("脚本化结论",),
        )


class HangingAssessor:
    """永不返回的评估器，用于验证任务超时。"""

    name = "hanging"

    async def assess(
        self, url: Any, *, protection_level: int, allow_llm: bool = False
    ) -> SiteAssessment:  # pragma: no cover
        await asyncio.sleep(30)
        raise AssertionError("不应抵达")


def make_runner(
    database: Database,
    *,
    settings: Settings | None = None,
    assessor: Any = None,
    snapshot_value: ListSnapshot | None = None,
    disposition: Any = None,
    evidence: Any = None,
    feed: Any = None,
    generator: Any = None,
) -> tuple[TaskRunner, ScriptedAssessor]:
    """返回 (运行器, 假评估器)，避免测试去访问运行器的私有字段。"""
    effective = assessor if assessor is not None else ScriptedAssessor()
    runner = TaskRunner(
        settings=settings or make_settings(),
        database=database,
        lists=StaticListRepository(snapshot_value if snapshot_value is not None else snapshot()),
        assessor=effective,
        recorder=FindingRecorder(database),
        disposition=disposition,
        evidence=evidence,
        feed=feed,
        generator=generator,
    )
    return runner, effective


def make_disposition(database: Database, tmp_path: Path | None = None) -> DispositionService:
    evidence = (
        EvidenceCollector(
            store=EvidenceStore(tmp_path / "evidence"),
            database=database,
            fetcher=None,
            tls=None,
            ssrf_guard=SsrfGuard(resolver=public_resolver),
        )
        if tmp_path is not None
        else None
    )
    abuse = AbuseService(settings=make_settings(), database=database, channel=None)
    return DispositionService(
        database=database,
        # 规则模板路径永远可用，因此报告一定生得出来
        reporting=ReportingPipeline(),
        evidence=evidence,
        abuse=abuse,
    )


class FakeFetcher:
    """假抓取器：返回一段固定的页面，用于验证取证链路。"""

    name = "fake"

    async def fetch(self, url: str, *, respect_robots: bool | None = None) -> FetchResult:
        return FetchResult(
            requested_url=url,
            final_url=url,
            status_code=200,
            content_type="text/html",
            text="<html><head><title>示例登录</title></head><body>请登录</body></html>",
            headers={"content-type": "text/html"},
            hops=0,
            elapsed_ms=5.0,
            truncated=False,
        )


class FakeTls:
    """假证书检查器。"""

    name = "fake"

    async def inspect(self, host: str, port: int = 443) -> TlsInfo:
        return TlsInfo(host=host, protocol="TLSv1.3", san_domains=(host,), organization="Example")


def make_collector(
    database: Database,
    tmp_path: Path,
    *,
    fetcher: Any = None,
    tls: Any = None,
) -> EvidenceCollector:
    return EvidenceCollector(
        store=EvidenceStore(tmp_path / "evidence"),
        database=database,
        fetcher=fetcher,
        tls=tls,
        ssrf_guard=SsrfGuard(resolver=public_resolver),
    )


def _tasks(database: Database) -> list[TaskRecord]:
    with database.session_scope() as session:
        rows = list(session.execute(select(TaskRecord)).scalars())
        for row in rows:
            session.expunge(row)
        return rows


def _findings(database: Database) -> list[Finding]:
    with database.session_scope() as session:
        rows = list(session.execute(select(Finding)).scalars())
        for row in rows:
            session.expunge(row)
        return rows


def _add_finding(
    database: Database,
    *,
    domain: str = DOMAIN,
    status: FindingStatus = FindingStatus.PENDING_REVIEW,
) -> int:
    finding = FindingRecorder(database).upsert(
        domain=domain,
        url=f"https://{domain}/login",
        source=FindingSource.DGA,
        assessment=SiteAssessment(
            domain=domain,
            verdict=Verdict.DANGEROUS,
            score=88,
            risk_level=RiskLevel.HIGH,
            intent=Intent.PHISHING,
        ),
    )
    if status is not FindingStatus.PENDING_REVIEW:
        with database.session_scope() as session:
            row = session.get(Finding, finding.id)
            assert row is not None
            row.status = status
    return finding.id


# ---------------------------------------------------------------------------
# 任务清单完整性
# ---------------------------------------------------------------------------


def test_every_task_kind_has_a_defined_behaviour() -> None:
    """枚举里出现的任务类型，要么会执行，要么有明确的跳过原因。"""
    covered = set(SCHEDULED_KINDS) | set(UNSCHEDULABLE_NOTES)
    assert covered == set(TaskKind)
    assert set(SCHEDULED_KINDS).isdisjoint(UNSCHEDULABLE_NOTES)


async def test_request_driven_tasks_are_declined_with_a_reason(database: Database) -> None:
    runner, _ = make_runner(database)

    for kind in (TaskKind.GOTO_CHECK, TaskKind.REPORT_CHECK, TaskKind.INTEL_REFRESH):
        outcome = await runner.run(kind)
        assert outcome.status is TaskStatus.SKIPPED
        assert outcome.skipped == (kind.value,)
        assert outcome.notes == (UNSCHEDULABLE_NOTES[kind],)
        assert outcome.degraded is True

    assert len(_tasks(database)) == 3


# ---------------------------------------------------------------------------
# 形近域名扫描
# ---------------------------------------------------------------------------


async def test_typosquat_scan_generates_probes_and_records_hits(database: Database) -> None:
    runner, assessor = make_runner(
        database, settings=make_settings(schedule={"max_probe_per_scan": 5})
    )

    outcome = await runner.run(TaskKind.TYPOSQUAT_SCAN)

    assert outcome.status is TaskStatus.SUCCEEDED
    assert 0 < outcome.scanned <= 5
    assert len(assessor.calls) == outcome.scanned
    # 后台扫描允许 AI 复核（可疑灰区才真正调用；此处只验证传参）。
    assert assessor.llm_calls == [True] * outcome.scanned
    # 候选去重且绝不包含受保护资产本身
    assert len(set(assessor.calls)) == len(assessor.calls)
    assert "example.com" not in assessor.calls
    assert outcome.findings == len(_findings(database)) == outcome.scanned
    # 任务结果携带本轮命中的 id，界面据此展示「本次执行的成果」。
    assert len(outcome.details["finding_ids"]) == outcome.findings
    assert set(outcome.details["finding_ids"]) == {row.id for row in _findings(database)}
    assert outcome.executed == ("list_snapshot", "generate", "assess", "record")
    assert outcome.skipped == ()
    assert outcome.details["variants"] <= 5
    assert outcome.details["hits"] == outcome.findings


async def test_typosquat_scan_allocates_budget_fairly_across_brands(
    database: Database,
) -> None:
    """多个受保护域名时，候选预算必须均分，而不是被排序靠前的品牌独占。"""
    runner, assessor = make_runner(
        database,
        settings=make_settings(schedule={"max_probe_per_scan": 9}),
        snapshot_value=snapshot(protected=("alpha.com", "beta.com", "gamma.com")),
    )

    outcome = await runner.run(TaskKind.TYPOSQUAT_SCAN)

    assert outcome.scanned == 9
    assert outcome.details["brands_total"] == 3
    assert outcome.details["brands_covered"] == 3
    assert outcome.details["per_brand"] == {
        "alpha.com": 3,
        "beta.com": 3,
        "gamma.com": 3,
    }
    # 评估范围确实覆盖了三个品牌，而不是只扫第一个。
    assert len(assessor.calls) == 9


async def test_typosquat_scan_rotates_brands_when_budget_is_smaller_than_brand_count(
    database: Database,
) -> None:
    """预算小于品牌数时，跨轮次轮换起点，保证多轮内覆盖全部品牌。"""
    runner, _assessor = make_runner(
        database,
        settings=make_settings(schedule={"max_probe_per_scan": 2}),
        snapshot_value=snapshot(protected=("a1.com", "b1.com", "c1.com", "d1.com")),
    )

    first = await runner.run(TaskKind.TYPOSQUAT_SCAN)
    second = await runner.run(TaskKind.TYPOSQUAT_SCAN)

    first_brands = set(first.details["per_brand"])
    second_brands = set(second.details["per_brand"])
    assert first_brands == {"a1.com", "b1.com"}
    assert second_brands == {"c1.com", "d1.com"}
    assert first_brands.isdisjoint(second_brands)


async def test_typosquat_scan_skips_without_protected_assets(database: Database) -> None:
    runner, assessor = make_runner(database, snapshot_value=ListSnapshot())

    outcome = await runner.run(TaskKind.TYPOSQUAT_SCAN)

    assert outcome.status is TaskStatus.SKIPPED
    assert NOTES["no_asset"] in outcome.notes
    assert assessor.calls == []
    assert _findings(database) == []


async def test_typosquat_scan_counts_failed_probes_as_degradation(database: Database) -> None:
    """探测失败只计数降级，整轮扫描必须跑完（而不是中断或静默跳过）。"""
    runner, assessor = make_runner(
        database,
        assessor=ScriptedAssessor(fail_all=True),
        settings=make_settings(schedule={"max_probe_per_scan": 4}),
    )

    outcome = await runner.run(TaskKind.TYPOSQUAT_SCAN)

    assert outcome.status is TaskStatus.SUCCEEDED
    assert outcome.scanned == 0
    assert len(assessor.calls) == 4
    assert any("评估失败" in note for note in outcome.notes)
    assert _findings(database) == []


async def test_typosquat_scan_ignores_safe_candidates(database: Database) -> None:
    runner, _ = make_runner(
        database,
        assessor=ScriptedAssessor(verdict=Verdict.SAFE, score=0),
        settings=make_settings(schedule={"max_probe_per_scan": 4}),
    )

    outcome = await runner.run(TaskKind.TYPOSQUAT_SCAN)

    assert outcome.status is TaskStatus.SUCCEEDED
    assert outcome.findings == 0
    assert _findings(database) == []


async def test_findings_are_capped_per_run(database: Database) -> None:
    runner, _ = make_runner(
        database,
        settings=make_settings(schedule={"max_probe_per_scan": 10, "max_findings_per_run": 3}),
    )

    outcome = await runner.run(TaskKind.TYPOSQUAT_SCAN)

    assert outcome.findings == 3
    assert len(_findings(database)) == 3


async def test_probes_are_capped_per_scan(database: Database) -> None:
    runner, assessor = make_runner(
        database, settings=make_settings(schedule={"max_probe_per_scan": 3})
    )

    outcome = await runner.run(TaskKind.TYPOSQUAT_SCAN)

    assert len(assessor.calls) <= 3
    assert outcome.details["variants"] <= 3


async def test_hits_are_dispositioned_when_available(database: Database, tmp_path: Path) -> None:
    runner, _ = make_runner(
        database,
        settings=make_settings(schedule={"max_probe_per_scan": 3, "max_findings_per_run": 1}),
        disposition=make_disposition(database, tmp_path),
    )

    outcome = await runner.run(TaskKind.TYPOSQUAT_SCAN)

    assert outcome.dispositioned == 1
    # 未配置大模型时报告由规则模板兜底生成
    assert "# 仿冒研判报告" in _findings(database)[0].report_markdown


async def test_disposition_absence_is_reported_not_fatal(database: Database) -> None:
    runner, _ = make_runner(
        database,
        settings=make_settings(schedule={"max_probe_per_scan": 2, "max_findings_per_run": 1}),
    )

    outcome = await runner.run(TaskKind.TYPOSQUAT_SCAN)

    assert outcome.dispositioned == 0
    assert NOTES["no_disposition"] in outcome.notes
    assert outcome.status is TaskStatus.SUCCEEDED


async def test_protected_asset_is_linked_when_brand_matches(database: Database) -> None:
    runner, _ = make_runner(
        database,
        settings=make_settings(schedule={"max_probe_per_scan": 3, "max_findings_per_run": 1}),
    )

    await runner.run(TaskKind.TYPOSQUAT_SCAN)

    assert _findings(database)[0].protected_asset == "example.com"


async def test_scan_marks_findings_with_the_probed_url(database: Database) -> None:
    runner, _ = make_runner(
        database,
        settings=make_settings(schedule={"max_probe_per_scan": 2, "max_findings_per_run": 1}),
    )

    await runner.run(TaskKind.TYPOSQUAT_SCAN)

    finding = _findings(database)[0]
    assert finding.url == f"https://{finding.domain}/"


async def test_generator_can_be_injected(database: Database) -> None:
    """注入指定顶级域的生成器后，扫描范围完全可预测。"""
    runner, assessor = make_runner(
        database,
        generator=DomainGenerator(tlds=("com",), rng=random.Random(7)),
        assessor=ScriptedAssessor(verdict=Verdict.SAFE, score=0),
        settings=make_settings(schedule={"max_probe_per_scan": 4}),
    )

    outcome = await runner.run(TaskKind.TYPOSQUAT_SCAN)

    assert outcome.scanned == 4
    assert len(assessor.calls) == 4
    assert all(call.endswith(".com") for call in assessor.calls)


async def test_low_band_hits_are_still_recorded(database: Database) -> None:
    """门槛是「风险等级非未知」而不是「结论必须可疑」：域名层单独命中天然偏低。"""
    runner, _ = make_runner(
        database,
        assessor=ScriptedAssessor(verdict=Verdict.SAFE, score=20, risk_level=RiskLevel.LOW),
        settings=make_settings(schedule={"max_probe_per_scan": 2, "max_findings_per_run": 2}),
    )

    outcome = await runner.run(TaskKind.TYPOSQUAT_SCAN)

    assert outcome.findings == 2
    # 低分命中落在 NEW 状态，不会挤进人审队列
    assert all(item.status is FindingStatus.NEW for item in _findings(database))


async def test_scan_payload_can_raise_the_probe_limit(database: Database) -> None:
    runner, assessor = make_runner(
        database, settings=make_settings(schedule={"max_probe_per_scan": 2})
    )

    outcome = await runner.run(TaskKind.TYPOSQUAT_SCAN, payload={"max_probe": 6})

    assert outcome.scanned == 6
    assert len(assessor.calls) == 6


async def test_scan_payload_with_invalid_limit_falls_back(database: Database) -> None:
    runner, assessor = make_runner(
        database, settings=make_settings(schedule={"max_probe_per_scan": 2})
    )

    outcome = await runner.run(TaskKind.TYPOSQUAT_SCAN, payload={"max_probe": "abc"})

    assert len(assessor.calls) == 2
    assert outcome.status is TaskStatus.SUCCEEDED


# ---------------------------------------------------------------------------
# 新注册域名监控
# ---------------------------------------------------------------------------


async def test_new_domain_watch_skips_without_a_feed(database: Database) -> None:
    runner, _ = make_runner(database)

    outcome = await runner.run(TaskKind.NEW_DOMAIN_WATCH)

    assert outcome.status is TaskStatus.SKIPPED
    assert NOTES["no_feed"] in outcome.notes
    assert outcome.skipped == ("feed",)


async def test_new_domain_watch_records_suspicious_registrations(database: Database) -> None:
    feed = StaticDomainFeed(
        [
            DomainRecord(domain="example-login.top", registered_at=utcnow()),
            DomainRecord(domain="random-blog-post.top", registered_at=utcnow()),
        ]
    )
    runner, _ = make_runner(
        database, feed=feed, settings=make_settings(schedule={"max_findings_per_run": 5})
    )

    outcome = await runner.run(TaskKind.NEW_DOMAIN_WATCH, payload={"min_suspicion": 10})

    assert outcome.status is TaskStatus.SUCCEEDED
    assert outcome.scanned == 2
    assert outcome.executed == ("list_snapshot", "feed", "watch", "record")

    findings = _findings(database)
    assert [item.domain for item in findings] == ["example-login.top"]
    # 命中来源是情报源；分数由统一评分模块给出，不是臆造的
    assert findings[0].source is FindingSource.INTEL
    assert findings[0].score > 0
    assert findings[0].risk_level is not RiskLevel.UNKNOWN
    assert findings[0].intent is Intent.BRAND_INFRINGEMENT


async def test_new_domain_watch_needs_protected_assets(database: Database) -> None:
    feed = StaticDomainFeed([DomainRecord(domain="example-login.top", registered_at=utcnow())])
    runner, _ = make_runner(database, feed=feed, snapshot_value=ListSnapshot())

    outcome = await runner.run(TaskKind.NEW_DOMAIN_WATCH)

    assert outcome.status is TaskStatus.SKIPPED
    assert NOTES["no_asset"] in outcome.notes


async def test_new_domain_watch_honours_age_and_suspicion_payload(database: Database) -> None:
    feed = StaticDomainFeed([DomainRecord(domain="example-login.top", registered_at=utcnow())])
    runner, _ = make_runner(database, feed=feed)

    outcome = await runner.run(
        TaskKind.NEW_DOMAIN_WATCH, payload={"min_suspicion": 100, "max_age_days": 1}
    )

    # 门槛拉到 100 → 没有命中，但扫描确实执行了
    assert outcome.status is TaskStatus.SUCCEEDED
    assert outcome.findings == 0
    assert _findings(database) == []


# ---------------------------------------------------------------------------
# 历史命中重扫
# ---------------------------------------------------------------------------


async def test_content_check_rescans_pending_findings(database: Database) -> None:
    _add_finding(database)
    _add_finding(database, domain="other.example")

    runner, assessor = make_runner(
        database, assessor=ScriptedAssessor(verdict=Verdict.SUSPICIOUS, score=30)
    )
    outcome = await runner.run(TaskKind.CONTENT_CHECK)

    assert outcome.status is TaskStatus.SUCCEEDED
    assert outcome.scanned == 2
    assert len(assessor.calls) == 2
    # 重扫不改动已有结论（只升不降），也不改写首次来源
    assert all(item.score == 88 for item in _findings(database))
    assert all(item.source is FindingSource.DGA for item in _findings(database))


async def test_content_check_skips_when_nothing_to_do(database: Database) -> None:
    runner, _ = make_runner(database)

    outcome = await runner.run(TaskKind.CONTENT_CHECK)

    assert outcome.status is TaskStatus.SKIPPED
    assert NOTES["no_target"] in outcome.notes
    assert outcome.skipped == ("assess",)


async def test_content_check_respects_the_batch_limit(database: Database) -> None:
    for index in range(4):
        _add_finding(database, domain=f"fake{index}.example")

    runner, assessor = make_runner(
        database, settings=make_settings(schedule={"max_assessments_per_run": 2})
    )
    outcome = await runner.run(TaskKind.CONTENT_CHECK)

    assert outcome.scanned == 2
    assert len(assessor.calls) == 2


async def test_content_check_ignores_dismissed_findings(database: Database) -> None:
    _add_finding(database, status=FindingStatus.DISMISSED)
    runner, assessor = make_runner(database)

    outcome = await runner.run(TaskKind.CONTENT_CHECK)

    assert outcome.status is TaskStatus.SKIPPED
    assert assessor.calls == []


# ---------------------------------------------------------------------------
# 取证补齐
# ---------------------------------------------------------------------------


async def test_forensics_requires_the_collector(database: Database) -> None:
    _add_finding(database)
    runner, _ = make_runner(database)

    outcome = await runner.run(TaskKind.FORENSICS)

    assert outcome.status is TaskStatus.SKIPPED
    assert NOTES["no_evidence"] in outcome.notes


async def test_forensics_collects_for_findings_without_evidence(
    database: Database, tmp_path: Path
) -> None:
    _add_finding(database)
    runner, _ = make_runner(
        database, evidence=make_collector(database, tmp_path, fetcher=FakeFetcher(), tls=FakeTls())
    )

    outcome = await runner.run(TaskKind.FORENSICS)

    assert outcome.status is TaskStatus.SUCCEEDED
    assert outcome.scanned == 1
    assert outcome.executed == ("load_findings", "collect")
    assert outcome.findings == 1
    # HTML / 文本 / 证书 / 证据清单 四件证据
    assert outcome.details["artifacts"] == 4
    with database.session_scope() as session:
        assert len(list(session.execute(select(FindingEvidence)).scalars())) == 4


async def test_forensics_without_capture_capabilities_records_nothing(
    database: Database, tmp_path: Path
) -> None:
    """没有抓取器也没有证书检查器时：取证只产生说明，不产生文件（如实降级）。"""
    _add_finding(database)
    runner, _ = make_runner(database, evidence=make_collector(database, tmp_path))

    outcome = await runner.run(TaskKind.FORENSICS)

    assert outcome.status is TaskStatus.SUCCEEDED
    assert outcome.details["artifacts"] == 0
    assert outcome.notes
    with database.session_scope() as session:
        assert list(session.execute(select(FindingEvidence)).scalars()) == []


async def test_forensics_skips_when_everything_is_already_covered(
    database: Database, tmp_path: Path
) -> None:
    finding_id = _add_finding(database)
    with database.session_scope() as session:
        session.add(FindingEvidence(finding_id=finding_id, kind="html", sha256="a" * 64))

    runner, _ = make_runner(database, evidence=make_collector(database, tmp_path))
    outcome = await runner.run(TaskKind.FORENSICS)

    assert outcome.status is TaskStatus.SKIPPED
    assert NOTES["no_target"] in outcome.notes


# ---------------------------------------------------------------------------
# 举报留痕
# ---------------------------------------------------------------------------


async def test_abuse_report_requires_an_abuse_service(database: Database) -> None:
    _add_finding(database, status=FindingStatus.CONFIRMED)
    runner, _ = make_runner(database, disposition=DispositionService(database=database))

    outcome = await runner.run(TaskKind.ABUSE_REPORT)

    assert outcome.status is TaskStatus.SKIPPED
    assert NOTES["no_abuse"] in outcome.notes


async def test_abuse_report_only_touches_confirmed_findings(
    database: Database, tmp_path: Path
) -> None:
    _add_finding(database, status=FindingStatus.PENDING_REVIEW)
    runner, _ = make_runner(database, disposition=make_disposition(database, tmp_path))

    outcome = await runner.run(TaskKind.ABUSE_REPORT)

    assert outcome.status is TaskStatus.SKIPPED
    assert NOTES["confirm_first"] in outcome.notes
    with database.session_scope() as session:
        assert list(session.execute(select(AbuseReportRecord)).scalars()) == []


async def test_abuse_report_dry_runs_for_confirmed_findings(
    database: Database, tmp_path: Path
) -> None:
    _add_finding(database, status=FindingStatus.CONFIRMED)
    runner, _ = make_runner(database, disposition=make_disposition(database, tmp_path))

    outcome = await runner.run(TaskKind.ABUSE_REPORT)

    assert outcome.status is TaskStatus.SUCCEEDED
    assert outcome.dispositioned == 1
    with database.session_scope() as session:
        records = list(session.execute(select(AbuseReportRecord)).scalars())
    assert len(records) == 1
    assert records[0].status == "dry_run"
    # 演练不推进处置状态
    assert _findings(database)[0].status is FindingStatus.CONFIRMED


# ---------------------------------------------------------------------------
# 记录、超时与辅助
# ---------------------------------------------------------------------------


async def test_task_record_captures_steps_and_payload(database: Database) -> None:
    _add_finding(database)
    runner, _ = make_runner(database)

    await runner.run(TaskKind.FORENSICS, payload={"why": "test"}, target_value=DOMAIN)

    record = _tasks(database)[0]
    assert record.kind is TaskKind.FORENSICS
    assert record.status is TaskStatus.SKIPPED
    assert record.target_value == DOMAIN
    assert record.protection_level == 2
    assert record.attempts == 1
    assert record.started_at is not None
    assert record.finished_at is not None
    assert record.skipped_capabilities == ["collect"]
    assert record.payload["triggered_by"] == "scheduler"
    assert record.payload["input"] == {"why": "test"}
    assert record.payload["notes"]


async def test_task_timeout_is_recorded_as_failure(database: Database) -> None:
    """任务超时必须收敛为 FAILED 记录，绝不能把调度器拖死。"""
    # 生产下限是 5 秒；这里用 model_copy 绕过校验把预算压到 1 秒，避免测试白等。
    tight = ScheduleSettings(task_timeout_seconds=5).model_copy(update={"task_timeout_seconds": 1})
    settings = make_settings(goto={"decision_timeout_ms": 30_000}).model_copy(
        update={"schedule": tight}
    )
    runner = TaskRunner(
        settings=settings,
        database=database,
        lists=StaticListRepository(snapshot()),
        assessor=HangingAssessor(),
        recorder=FindingRecorder(database),
    )

    outcome = await runner.run(TaskKind.TYPOSQUAT_SCAN, payload={"max_probe": 1})

    assert outcome.status is TaskStatus.FAILED
    assert outcome.error_code == "task_timeout"
    assert outcome.degraded is True
    assert _tasks(database)[0].status is TaskStatus.FAILED


async def test_storage_failure_is_recorded_as_failed(database: Database) -> None:
    """落库层面出问题（例如唯一键冲突）不能静默。"""

    class ExplodingRecorder(FindingRecorder):
        def upsert(self, **kwargs: Any) -> Any:
            raise InputError("模拟落库失败")

    runner = TaskRunner(
        settings=make_settings(schedule={"max_probe_per_scan": 1}),
        database=database,
        lists=StaticListRepository(snapshot()),
        assessor=ScriptedAssessor(),
        recorder=ExplodingRecorder(database),
    )

    outcome = await runner.run(TaskKind.TYPOSQUAT_SCAN)

    # 单条命中落库失败只记降级，其余流程照常完成
    assert outcome.status is TaskStatus.SUCCEEDED
    assert NOTES["store_failed"] in outcome.notes
    assert outcome.findings == 0


def test_list_recent_orders_by_creation(database: Database) -> None:
    runner, _ = make_runner(database)
    for index in range(3):
        runner._open(
            TaskKind.FORENSICS, target_value=f"t{index}", payload=None, triggered_by="test"
        )

    rows = runner.list_recent(limit=2)
    assert len(rows) == 2
    assert rows[0].created_at >= rows[1].created_at


def test_schedule_settings_defaults_are_conservative() -> None:
    defaults = ScheduleSettings()
    assert defaults.enabled is False
    assert defaults.task_timeout_seconds == 900
    assert defaults.max_probe_per_scan == 50
    assert defaults.max_findings_per_run == 20
