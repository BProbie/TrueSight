"""周期任务编排（「做什么」与「何时做」分离）。

为什么单独一层
--------------
:mod:`app.scheduler.service` 只负责「按时触发」（APScheduler 的 job 定义与生命周期），
本模块负责「触发之后做什么」。分开之后：

* 任务的业务逻辑可以在测试里直接 ``await runner.run(kind)``，不需要真的等定时器；
* 换调度器（APScheduler → 外部 cron / 系统计划任务）不需要改任何任务代码。

任务语义：**每一个 :class:`~app.db.enums.TaskKind` 都必须有明确行为**
--------------------------------------------------------------
要么真的执行，要么明确「本部署不执行这一步」并给出人可读原因（见
:data:`UNSCHEDULABLE_NOTES`）。这样可以避免出现「任务清单里有一项，但谁也不知道
它是否在跑」这种运维黑洞 —— 与引擎里「计划内能力必然落在 executed ∪ skipped」
是同一条设计原则。

成本控制
--------
形近域名空间在百万量级，任何周期扫描都必须限流，否则会把目标站点和本机资源
一起拖垮。因此每一次扫描都受三个上限约束：候选生成量、单次探测数、单次落库
命中数（见 :class:`~app.core.config.ScheduleSettings`）。

降级
----
* 缺能力（无情报源、无取证器）→ 该任务 ``SKIPPED`` 并说明原因；
* 单个候选探测失败 → 计数并在说明里体现，不中断整体扫描；
* 任务超时或抛错 → 记录 ``FAILED`` 与错误码，调度器继续排下一次。
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select

from app.core.config import Settings
from app.core.errors import TrueSightError, to_truesight_error
from app.core.logging import get_logger, log_event
from app.db.base import utcnow
from app.db.enums import FindingSource, FindingStatus, RiskLevel, TaskKind, TaskStatus
from app.db.models import Finding, FindingEvidence, TaskRecord
from app.db.session import Database
from app.engine.contracts import SiteAssessment, SiteAssessor
from app.engine.dga.generator import DomainGenerator, DomainVariant
from app.engine.dga.watcher import (
    DEFAULT_MAX_AGE_DAYS,
    DEFAULT_MIN_SUSPICION,
    DomainFeed,
    DomainWatcher,
)
from app.engine.scoring import ScoreInput, score
from app.services.disposition import DispositionService
from app.services.evidence import EvidenceCollector
from app.services.findings import REVIEW_THRESHOLD, FindingRecorder
from app.services.lists import ListSnapshot, brand_label_from_domain
from app.utils.urls import normalize_url

logger = get_logger(__name__)

#: 任务产出的降级说明（面向用户，不含内部细节）。
NOTES: dict[str, str] = {
    "no_asset": "未配置受保护资产，本次未执行扫描。",
    "no_variant": "未从受保护资产生成任何候选域名，本次未做探测。",
    "no_feed": "未配置新增域名情报源，本次未执行新域监控。",
    "no_intel": "未配置威胁情报源，本次情报刷新无数据可用。",
    "no_evidence": "未配置取证能力，本次未固定证据。",
    "no_disposition": "未配置命中处置能力，本次仅落命中记录。",
    "no_abuse": "未配置举报通道服务，本次未生成举报留痕。",
    "no_target": "没有需要处理的历史命中，本次未做任何改动。",
    "request_driven": "该任务由请求路径触发（goto / report），不参与周期调度。",
    "confirm_first": "只有人工确认过的命中才生成举报留痕。",
    "assess_failed": "部分目标未能完成评估，已按降级跳过。",
    "store_failed": "命中记录写入失败，已跳过该条。",
}

#: 本部署不参与周期调度的任务 → 明确的跳过原因。
#:
#: ``goto_check`` / ``report_check`` 的判定发生在用户请求路径上（实时完成），
#: 不需要也无法「定时补跑」；``intel_refresh`` 依赖尚未接入的威胁情报源。
UNSCHEDULABLE_NOTES: dict[TaskKind, str] = {
    TaskKind.GOTO_CHECK: NOTES["request_driven"],
    TaskKind.REPORT_CHECK: NOTES["request_driven"],
    TaskKind.INTEL_REFRESH: NOTES["no_intel"],
}


@dataclass(frozen=True, slots=True)
class _Hit:
    """待登记的一条命中（含它属于哪个受保护资产）。"""

    domain: str
    url: str
    assessment: SiteAssessment
    #: 已知的品牌归属；为空时由 :meth:`TaskRunner._asset_for` 推断。
    asset: str = ""


@dataclass(frozen=True, slots=True)
class TaskReport:
    """一次任务执行的结果（与 :class:`TaskOutcome` 的区别：不含持久化字段）。"""

    scanned: int = 0
    findings: int = 0
    dispositioned: int = 0
    executed: tuple[str, ...] = ()
    skipped: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class TaskOutcome:
    """任务执行的对外结果（含记录主键与状态）。"""

    task_id: int
    kind: TaskKind
    status: TaskStatus
    scanned: int = 0
    findings: int = 0
    dispositioned: int = 0
    executed: tuple[str, ...] = ()
    skipped: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()
    error_code: str = ""
    error_message: str = ""
    #: 任务自报的结构化明细（候选数、feed 统计等），用于排查与展示。
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        """是否正常完成（含「明确跳过」）。"""
        return self.status in (TaskStatus.SUCCEEDED, TaskStatus.SKIPPED)

    @property
    def degraded(self) -> bool:
        """是否发生了降级（跳过的步骤、明确的跳过状态或失败）。"""
        return (
            self.status in (TaskStatus.SKIPPED, TaskStatus.FAILED, TaskStatus.CANCELLED)
            or bool(self.skipped)
            or bool(self.error_code)
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.task_id,
            "kind": self.kind.value,
            "status": self.status.value,
            "scanned": self.scanned,
            "findings": self.findings,
            "dispositioned": self.dispositioned,
            "executed": list(self.executed),
            "skipped": list(self.skipped),
            "notes": list(self.notes),
            "error_code": self.error_code,
            "error_message": self.error_message,
            "details": dict(self.details),
            "degraded": self.degraded,
        }


class TaskRunner:
    """按任务类型执行后台作业，并把每次执行落成 :class:`~app.db.models.TaskRecord`。"""

    def __init__(
        self,
        *,
        settings: Settings,
        database: Database,
        lists: Any,
        assessor: SiteAssessor,
        recorder: FindingRecorder,
        disposition: DispositionService | None = None,
        evidence: EvidenceCollector | None = None,
        generator: DomainGenerator | None = None,
        feed: DomainFeed | None = None,
    ) -> None:
        self._settings = settings
        self._database = database
        self._lists = lists
        self._assessor = assessor
        self._recorder = recorder
        self._disposition = disposition
        self._evidence = evidence
        self._generator = generator or DomainGenerator()
        self._feed = feed
        #: 跨轮次的品牌轮转游标。
        #:
        #: 当单轮候选预算小于受保护域名数量时，只有轮换起点才能保证所有品牌
        #: 在多轮内都被覆盖；旧实现永远从排序后的第一个品牌开始，后面的品牌
        #: 一次也轮不到。这是进程内状态：重启后从头开始不影响正确性（只是重新轮转）。
        self._brand_rotation = 0

    @property
    def schedulable_kinds(self) -> tuple[TaskKind, ...]:
        """真正会执行（而非明确跳过）的任务类型。"""
        return tuple(kind for kind in TaskKind if kind not in UNSCHEDULABLE_NOTES)

    # -- 对外 -------------------------------------------------------------

    async def run(
        self,
        kind: TaskKind,
        *,
        payload: Mapping[str, Any] | None = None,
        target_value: str = "",
        triggered_by: str = "scheduler",
    ) -> TaskOutcome:
        """执行一次任务；任何失败都收敛为 ``FAILED`` 记录，不向调用方抛错。"""
        task_id = self._open(
            kind, target_value=target_value, payload=payload, triggered_by=triggered_by
        )
        timeout = float(self._settings.schedule.task_timeout_seconds)

        try:
            report = await asyncio.wait_for(self._dispatch(kind, payload or {}), timeout=timeout)
        except asyncio.CancelledError:
            # 取消（调度器关闭、进程退出）必须原样传播，但要先留痕，否则记录会
            # 永久停在 RUNNING，运维看到的就是「有个任务一直没结束」。
            self._finish(
                task_id, kind, TaskStatus.CANCELLED, TaskReport(), error_message="任务被取消。"
            )
            raise
        except TimeoutError:
            return self._finish(
                task_id,
                kind,
                TaskStatus.FAILED,
                TaskReport(),
                error_code="task_timeout",
                error_message=f"任务执行超过 {timeout:.0f} 秒，已中止。",
            )
        except TrueSightError as error:
            return self._finish(
                task_id,
                kind,
                TaskStatus.FAILED,
                TaskReport(),
                error_code=error.code.value,
                error_message=error.message,
            )
        except BaseException as exc:
            error = to_truesight_error(exc)
            log_event(
                logger,
                logging.ERROR,
                "任务异常终止",
                kind=kind.value,
                error_code=error.code.value,
                error_type=type(exc).__name__,
            )
            return self._finish(
                task_id,
                kind,
                TaskStatus.FAILED,
                TaskReport(),
                error_code=error.code.value,
                error_message=error.message,
            )

        status = TaskStatus.SKIPPED if _is_declined(report) else TaskStatus.SUCCEEDED
        return self._finish(task_id, kind, status, report)

    # -- 查询 -------------------------------------------------------------

    def list_recent(self, *, limit: int = 50) -> list[TaskRecord]:
        """按创建时间倒序返回任务记录。"""
        with self._database.session_scope() as session:
            rows = list(
                session.execute(
                    select(TaskRecord).order_by(TaskRecord.created_at.desc()).limit(max(1, limit))
                ).scalars()
            )
            for row in rows:
                session.expunge(row)
            return rows

    # -- 分发 -------------------------------------------------------------

    async def _dispatch(self, kind: TaskKind, payload: Mapping[str, Any]) -> TaskReport:
        if kind in UNSCHEDULABLE_NOTES:
            return TaskReport(skipped=(kind.value,), notes=(UNSCHEDULABLE_NOTES[kind],))

        handlers: dict[TaskKind, Callable[[], Awaitable[TaskReport]]] = {
            TaskKind.TYPOSQUAT_SCAN: lambda: self._typosquat_scan(payload),
            TaskKind.NEW_DOMAIN_WATCH: lambda: self._new_domain_watch(payload),
            TaskKind.CONTENT_CHECK: lambda: self._content_check(),
            TaskKind.FORENSICS: lambda: self._forensics(),
            TaskKind.ABUSE_REPORT: lambda: self._abuse_report(),
        }
        handler = handlers.get(kind)
        if handler is None:  # pragma: no cover - 枚举已全覆盖，留作防御
            return TaskReport(skipped=(kind.value,), notes=("该任务类型尚无实现，本次跳过。",))
        return await handler()

    # -- 任务实现：形近域名扫描 -------------------------------------------

    async def _typosquat_scan(self, payload: Mapping[str, Any]) -> TaskReport:
        snapshot = self._lists.snapshot()
        if not snapshot.protected_domains:
            return TaskReport(
                executed=("list_snapshot",), skipped=("generate",), notes=(NOTES["no_asset"],)
            )

        limit = _as_limit(payload.get("max_probe"), self._settings.schedule.max_probe_per_scan)
        candidates = self._generate_candidates(snapshot, limit)
        if not candidates:
            return TaskReport(
                executed=("list_snapshot", "generate"),
                skipped=("assess",),
                notes=(NOTES["no_variant"],),
            )

        # 每品牌实际拿到的候选数：排查「资源是否被某个品牌独占」的直接证据。
        per_brand: dict[str, int] = {}
        for _variant, brand in candidates:
            per_brand[brand] = per_brand.get(brand, 0) + 1

        hits: list[_Hit] = []
        assessed = 0
        failures = 0
        for variant, brand in candidates:
            url = f"https://{variant.domain}/"
            assessment = await self._assess(url)
            if assessment is None:
                failures += 1
                continue
            assessed += 1
            if _is_reportable(assessment):
                hits.append(
                    _Hit(domain=variant.domain, url=url, assessment=assessment, asset=brand)
                )

        notes: list[str] = []
        if failures:
            notes.append(f"{failures} 个候选域名评估失败，{NOTES['assess_failed']}")
        findings, dispositioned, finding_ids = await self._store_hits(
            hits, source=FindingSource.DGA, snapshot=snapshot, notes=notes
        )
        return TaskReport(
            scanned=assessed,
            findings=findings,
            dispositioned=dispositioned,
            executed=("list_snapshot", "generate", "assess", "record"),
            notes=tuple(notes),
            details={
                "variants": len(candidates),
                "assessed": assessed,
                "hits": len(hits),
                "failed": failures,
                "brands_total": len(snapshot.protected_domains),
                "brands_covered": len(per_brand),
                "per_brand": per_brand,
                # 供「立即执行任务」直接拉取本轮成果；不额外增加表结构。
                "finding_ids": finding_ids,
            },
        )

    # -- 任务实现：新注册域名监控 -----------------------------------------

    async def _new_domain_watch(self, payload: Mapping[str, Any]) -> TaskReport:
        feed = self._feed
        if feed is None:
            return TaskReport(
                executed=("list_snapshot",), skipped=("feed",), notes=(NOTES["no_feed"],)
            )

        snapshot = self._lists.snapshot()
        if not snapshot.protected_domains:
            return TaskReport(
                executed=("list_snapshot",), skipped=("watch",), notes=(NOTES["no_asset"],)
            )

        watcher = DomainWatcher(
            brand_domains=sorted(snapshot.protected_domains),
            keywords=sorted(snapshot.brand_keywords),
            max_age_days=int(payload.get("max_age_days") or DEFAULT_MAX_AGE_DAYS),
            min_suspicion=int(payload.get("min_suspicion") or DEFAULT_MIN_SUSPICION),
        )
        report = watcher.scan(feed, now=utcnow())

        # 监控源已按自己的门槛筛过一轮，这里不再用评分结论二次过滤：
        # 域名层单独的分值天然偏低（合成权重 0.40），若再要求「至少可疑」，
        # 新注册的可疑域名会几乎全部被丢掉。低于阈值的记录会落在 NEW 状态，
        # 不会挤进人审队列（见 ``FindingRecorder.default_status_for``）。
        hits: list[_Hit] = [
            _Hit(
                domain=hit.domain,
                url=f"https://{hit.domain}/",
                assessment=_assessment_from_signals(hit.domain, hit.signals),
                asset=self._asset_for(hit.domain, snapshot),
            )
            for hit in report.hits
        ]

        notes: list[str] = []
        findings, dispositioned, finding_ids = await self._store_hits(
            hits, source=FindingSource.INTEL, snapshot=snapshot, notes=notes
        )
        return TaskReport(
            scanned=report.scanned,
            findings=findings,
            dispositioned=dispositioned,
            executed=("list_snapshot", "feed", "watch", "record"),
            notes=tuple(notes),
            details={**report.as_dict(), "finding_ids": finding_ids},
        )

    # -- 任务实现：历史命中重扫 -------------------------------------------

    async def _content_check(self) -> TaskReport:
        limit = self._settings.schedule.max_assessments_per_run
        rows = self._load_findings(
            statuses=(FindingStatus.NEW, FindingStatus.PENDING_REVIEW), limit=limit
        )
        if not rows:
            return TaskReport(
                executed=("load_findings",), skipped=("assess",), notes=(NOTES["no_target"],)
            )

        hits: list[_Hit] = []
        failures = 0
        for finding in rows:
            assessment = await self._assess(finding.url or f"https://{finding.domain}/")
            if assessment is None:
                failures += 1
                continue
            hits.append(
                _Hit(
                    domain=finding.domain,
                    url=finding.url,
                    assessment=assessment,
                    # 重扫不改动品牌归属，沿用记录里已有的资产
                    asset=finding.protected_asset,
                )
            )

        notes: list[str] = []
        if failures:
            notes.append(f"{failures} 条历史命中评估失败，{NOTES['assess_failed']}")
        # 重扫不改动已有来源，因此这里显式传 ``source=None``（保持原样）。
        findings, dispositioned, finding_ids = await self._store_hits(
            hits, source=None, snapshot=self._lists.snapshot(), notes=notes
        )
        return TaskReport(
            scanned=len(hits),
            findings=findings,
            dispositioned=dispositioned,
            executed=("load_findings", "assess", "record"),
            notes=tuple(notes),
            details={
                "candidates": len(rows),
                "assessed": len(hits),
                "failed": failures,
                "finding_ids": finding_ids,
            },
        )

    # -- 任务实现：补齐取证 -----------------------------------------------

    async def _forensics(self) -> TaskReport:
        collector = self._evidence
        if collector is None:
            return TaskReport(
                executed=("load_findings",), skipped=("collect",), notes=(NOTES["no_evidence"],)
            )

        limit = self._settings.schedule.max_findings_per_run
        rows = self._load_findings_without_evidence(limit=limit)
        if not rows:
            return TaskReport(
                executed=("load_findings",), skipped=("collect",), notes=(NOTES["no_target"],)
            )

        notes: list[str] = []
        collected = 0
        for finding in rows:
            try:
                outcome = await collector.collect(
                    finding_id=finding.id, domain=finding.domain, url=finding.url
                )
            except TrueSightError as error:
                notes.append("取证失败，已跳过该条命中。")
                log_event(
                    logger,
                    logging.WARNING,
                    "取证任务单条失败，已降级",
                    finding_id=finding.id,
                    error_code=error.code.value,
                )
                continue
            notes.extend(outcome.notes)
            collected += len(outcome.artifacts)

        return TaskReport(
            scanned=len(rows),
            findings=len(rows),
            executed=("load_findings", "collect"),
            notes=tuple(dict.fromkeys(notes)),
            details={"artifacts": collected},
        )

    # -- 任务实现：已确认命中的举报留痕 -----------------------------------

    async def _abuse_report(self) -> TaskReport:
        service = self._disposition
        if service is None or service.capabilities["abuse"] is False:
            return TaskReport(
                executed=("load_findings",), skipped=("abuse",), notes=(NOTES["no_abuse"],)
            )

        limit = self._settings.schedule.max_findings_per_run
        rows = self._load_findings(statuses=(FindingStatus.CONFIRMED,), limit=limit)
        if not rows:
            return TaskReport(
                executed=("load_findings",),
                skipped=("abuse",),
                notes=(NOTES["confirm_first"],),
            )

        notes: list[str] = []
        submitted = 0
        for finding in rows:
            try:
                outcome = await service.process(
                    finding.id,
                    submit_abuse=True,
                    confirm_abuse=False,  # 周期任务永不自动对外发送
                    create_report=False,
                    collect_evidence=False,
                    actor="scheduler",
                )
            except TrueSightError as error:
                notes.append("举报留痕生成失败，已跳过该条命中。")
                log_event(
                    logger,
                    logging.WARNING,
                    "举报任务单条失败，已降级",
                    finding_id=finding.id,
                    error_code=error.code.value,
                )
                continue
            if outcome.abuse is not None:
                submitted += 1
            notes.extend(outcome.notes)

        return TaskReport(
            scanned=len(rows),
            dispositioned=submitted,
            executed=("load_findings", "abuse"),
            notes=tuple(dict.fromkeys(notes)),
        )

    # -- 内部：探测 -------------------------------------------------------

    def _generate_candidates(
        self, snapshot: ListSnapshot, limit: int
    ) -> list[tuple[DomainVariant, str]]:
        """按受保护资产**公平轮转**生成候选，返回 ``(候选, 所属品牌域名)``。

        旧实现把整个预算交给排序后的第一个品牌：只要它能生成足够多的候选，
        后面的品牌永远分不到资源（表现就是「只扫描排最前/最新添加的域名」）。
        现在的分配规则：

        * 每个品牌先按均分额度预生成一个候选池（上限 ``2 × 均分额度``），
          然后**逐轮各取一个**，保证同一轮内每个品牌拿到的数量最多差 1；
        * 某个品牌候选不足时，其余品牌会吸收剩余预算（不会浪费配额）；
        * 预算小于品牌数时，跨轮次轮换起点，保证多轮内覆盖全部品牌；
        * 候选域名跨品牌去重，避免同一目标被重复探测。
        """
        brands = sorted(snapshot.protected_domains)
        if not brands or limit <= 0:
            return []

        offset = self._brand_rotation % len(brands)
        ordered = brands[offset:] + brands[:offset]
        # 推进游标：预算小于品牌数时，下一轮正好从这一轮没轮到的品牌开始。
        self._brand_rotation = (offset + limit) % len(brands)

        # 均分额度向上取整；池子放大一倍用于吸收其他品牌的候选缺口。
        base = max(1, (limit + len(ordered) - 1) // len(ordered))
        pool_size = min(limit, base * 2)
        pools = {
            brand: self._generator.generate(brand, max_variants=pool_size) for brand in ordered
        }

        selected: dict[str, tuple[DomainVariant, str]] = {}
        cursors = dict.fromkeys(ordered, 0)
        while len(selected) < limit:
            progressed = False
            for brand in ordered:
                if len(selected) >= limit:
                    break
                pool = pools[brand]
                position = cursors[brand]
                # 跳过已被其他品牌先选走的重复候选。
                while position < len(pool):
                    variant = pool[position]
                    position += 1
                    if variant.domain in selected:
                        continue
                    selected[variant.domain] = (variant, brand)
                    progressed = True
                    break
                cursors[brand] = position
            if not progressed:
                break  # 所有品牌的候选池都已耗尽
        return list(selected.values())

    async def _assess(self, raw_url: str) -> Any:
        """评估一个候选目标；失败返回 ``None``（由调用方计入降级）。"""
        try:
            info = normalize_url(raw_url)
        except TrueSightError as error:
            log_event(logger, logging.DEBUG, "候选地址非法，已跳过", error_code=error.code.value)
            return None

        # 后台扫描不在用户点击的关键路径上，可以承担 AI 复核的耗时：
        # 在判定预算之外再加上单次 AI 超时，只对可疑灰区样本真正多花时间。
        timeout = self._settings.goto.decision_timeout_ms / 1000.0
        if self._settings.ai.detection_enabled:
            timeout += self._settings.ai.judgement_timeout_seconds
        try:
            return await asyncio.wait_for(
                self._assessor.assess(
                    info,
                    protection_level=self._settings.protection_level,
                    allow_llm=True,
                ),
                timeout=timeout,
            )
        except asyncio.CancelledError:
            # 取消必须原样传播：外层任务超时靠它生效，吞掉取消会让超时形同虚设。
            raise
        except TimeoutError:
            log_event(logger, logging.INFO, "候选评估超时，已跳过")
            return None
        except TrueSightError as error:
            log_event(logger, logging.INFO, "候选评估失败，已跳过", error_code=error.code.value)
            return None
        except BaseException as exc:
            error = to_truesight_error(exc)
            log_event(
                logger,
                logging.WARNING,
                "候选评估异常，已跳过",
                error_code=error.code.value,
                error_type=type(exc).__name__,
            )
            return None

    # -- 内部：落库与处置 -------------------------------------------------

    async def _store_hits(
        self,
        hits: Sequence[_Hit],
        *,
        source: FindingSource | None,
        snapshot: ListSnapshot,
        notes: list[str],
    ) -> tuple[int, int, list[int]]:
        """把命中落库，并对进入人审队列的记录做处置（条数受配置约束）。

        :return: ``(落库条数, 已处置条数, 命中的数据库 id 列表)``。
            id 列表随任务结果返回，界面据此展示「本次执行的成果」。
        """
        limit = self._settings.schedule.max_findings_per_run
        ranked = sorted(hits, key=lambda item: -int(item.assessment.score))[:limit]

        findings = 0
        dispositioned = 0
        finding_ids: list[int] = []
        for hit in ranked:
            try:
                finding = self._recorder.upsert(
                    domain=hit.domain,
                    url=hit.url,
                    source=source,
                    assessment=hit.assessment,
                    protected_asset=hit.asset or self._asset_for(hit.domain, snapshot),
                )
            except TrueSightError as error:
                notes.append(NOTES["store_failed"])
                log_event(
                    logger,
                    logging.WARNING,
                    "命中落库失败，已跳过",
                    error_code=error.code.value,
                )
                continue
            findings += 1
            finding_ids.append(finding.id)
            if hit.assessment.score >= REVIEW_THRESHOLD:
                dispositioned += await self._dispose(finding.id, hit.assessment, notes)

        return findings, dispositioned, finding_ids

    async def _dispose(self, finding_id: int, assessment: Any, notes: list[str]) -> int:
        """对一条命中做处置；未配置处置能力时如实说明。"""
        service = self._disposition
        if service is None:
            if NOTES["no_disposition"] not in notes:
                notes.append(NOTES["no_disposition"])
            return 0
        try:
            outcome = await service.process(finding_id, assessment=assessment)
        except TrueSightError as error:
            notes.append("命中处置失败，本轮跳过该条。")
            log_event(
                logger,
                logging.WARNING,
                "命中处置失败，已降级",
                finding_id=finding_id,
                error_code=error.code.value,
            )
            return 0
        notes.extend(outcome.notes)
        return 1

    # -- 内部：查询 -------------------------------------------------------

    def _load_findings(self, *, statuses: Sequence[FindingStatus], limit: int) -> list[Finding]:
        with self._database.session_scope() as session:
            rows = list(
                session.execute(
                    select(Finding)
                    .where(Finding.status.in_(list(statuses)))
                    .order_by(Finding.last_seen_at.desc())
                    .limit(max(1, limit))
                ).scalars()
            )
            for row in rows:
                session.expunge(row)
            return rows

    def _load_findings_without_evidence(self, *, limit: int) -> list[Finding]:
        """取「尚无任何证据」的命中（按最近发现时间倒序，限量）。"""
        with self._database.session_scope() as session:
            covered = select(FindingEvidence.finding_id)
            rows = list(
                session.execute(
                    select(Finding)
                    .where(Finding.id.notin_(covered))
                    .order_by(Finding.last_seen_at.desc())
                    .limit(max(1, limit))
                ).scalars()
            )
            for row in rows:
                session.expunge(row)
            return rows

    @staticmethod
    def _asset_for(domain: str, snapshot: ListSnapshot) -> str:
        """找到该域名对应的受保护资产（同品牌标签即视为同一品牌）。"""
        label = brand_label_from_domain(domain)
        if not label:
            return ""
        for protected in sorted(snapshot.protected_domains):
            if brand_label_from_domain(protected) == label:
                return protected
        return ""

    # -- 内部：任务记录 ---------------------------------------------------

    def _open(
        self,
        kind: TaskKind,
        *,
        target_value: str,
        payload: Mapping[str, Any] | None,
        triggered_by: str,
    ) -> int:
        with self._database.session_scope() as session:
            record = TaskRecord(
                kind=kind,
                status=TaskStatus.RUNNING,
                target_value=target_value,
                protection_level=self._settings.protection_level,
                attempts=1,
                started_at=utcnow(),
                payload={"triggered_by": triggered_by, "input": dict(payload or {})},
            )
            session.add(record)
            session.flush()
            return record.id

    def _finish(
        self,
        task_id: int,
        kind: TaskKind,
        status: TaskStatus,
        report: TaskReport,
        *,
        error_code: str = "",
        error_message: str = "",
    ) -> TaskOutcome:
        with self._database.session_scope() as session:
            record = session.get(TaskRecord, task_id)
            if record is not None:
                record.status = status
                record.finished_at = utcnow()
                record.executed_capabilities = list(report.executed)
                record.skipped_capabilities = list(report.skipped)
                record.error_code = error_code
                record.error_message = error_message
                record.payload = {
                    **(record.payload or {}),
                    "scanned": report.scanned,
                    "findings": report.findings,
                    "dispositioned": report.dispositioned,
                    "notes": list(report.notes),
                    "details": dict(report.details),
                }

        log_event(
            logger,
            logging.WARNING if status is TaskStatus.FAILED else logging.INFO,
            "后台任务执行完成",
            task_id=task_id,
            kind=kind.value,
            status=status.value,
            scanned=report.scanned,
            findings=report.findings,
            dispositioned=report.dispositioned,
            error_code=error_code,
        )
        return TaskOutcome(
            task_id=task_id,
            kind=kind,
            status=status,
            scanned=report.scanned,
            findings=report.findings,
            dispositioned=report.dispositioned,
            executed=report.executed,
            skipped=report.skipped,
            notes=report.notes,
            error_code=error_code,
            error_message=error_message,
            details=report.details,
        )


def _assessment_from_signals(domain: str, signals: Any) -> SiteAssessment:
    """把域名层信号过一遍统一定分逻辑，得到与主流程一致的结论。"""
    result = score(ScoreInput(domain_signals=signals))
    return SiteAssessment(
        domain=domain,
        verdict=result.verdict,
        score=result.score,
        risk_level=result.risk_level,
        intent=result.intent,
        reasons=tuple(result.reasons),
        factors={"score": result.as_dict(), "domain": signals.as_dict()},
        executed_capabilities=("dga_typosquat",),
    )


def _is_reportable(assessment: SiteAssessment) -> bool:
    """扫描命中的登记门槛：风险等级不是 ``UNKNOWN``（即分数 ≥ 15）。

    之所以用「有没有把风险推起来」而不是「结论必须是可疑/危险」：域名层单独
    命中的合成分天然偏低（权重 0.40），若按结论过滤，大量真实存在的形近域名
    会被静默丢掉。低分记录落在 ``NEW`` 状态，不会污染人审队列。
    """
    return assessment.risk_level is not RiskLevel.UNKNOWN


def _is_declined(report: TaskReport) -> bool:
    """该结果是否属于「明确不做」（此时记录为 ``SKIPPED``）。

    判据：有步骤被跳过，且**没有产出任何结果**（没扫到目标、没落命中、没处置）。
    只要有实质产出，哪怕其中一步降级了，也算「跑过了」。
    """
    return (
        bool(report.skipped)
        and report.scanned == 0
        and report.findings == 0
        and report.dispositioned == 0
    )


def _as_limit(value: Any, default: int) -> int:
    if value is None:
        return default
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return parsed if parsed > 0 else default


__all__ = [
    "NOTES",
    "UNSCHEDULABLE_NOTES",
    "TaskOutcome",
    "TaskReport",
    "TaskRunner",
]
