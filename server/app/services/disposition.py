"""命中处置编排（方案 §3⑤、§4⑤）。

一条命中记录从「判定成立」到「可维权」需要三步，它们**互相独立、可分别降级**：

1. **自动化取证** —— 固定页面原文 / 文本 / 证书 + 证据清单（:mod:`app.services.evidence`）；
2. **研判报告** —— 大模型优先、规则模板兜底，因此永远有报告（:mod:`app.engine.reporting`）；
3. **对外举报** —— 默认只演练留痕，人工确认后才真正发送（:mod:`app.services.abuse`）。

为什么先取证、后报告
--------------------
取证本来就要抓一次页面，抓回来的正文顺手喂给报告生成，可以省掉「报告再抓一次」
的网络往返；且报告夹带的页面原文因此**必然等于已固定的证据**，人工复核时
「报告里说的内容」与「证据文件」不会出现不一致。

设计原则
--------
* 三步都是**增益动作**：任一步失败只记降级说明，绝不改变已经成立的判定结论，
  也绝不向调用方抛错（``run_with_fallback`` 统一收口）；
* 处置**可重入**：同一条命中可被反复处置（后台周期扫描、人工重扫）。报告覆盖、
  证据按内容去重累积、举报留痕按记录更新，因此重复调用不会产生垃圾数据；
* 处置运行在 ``goto`` 热路径**之外**：它可能耗时数十秒（模型 + 取证），
  绝不能拖慢用户的跳转体验。
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select

from app.core.degradation import run_with_fallback
from app.core.errors import NotFoundError, TrueSightError
from app.core.logging import get_logger, log_event
from app.db.enums import EvidenceKind, FindingStatus, RiskLevel
from app.db.models import Finding
from app.db.session import Database
from app.engine.contracts import SiteAssessment
from app.engine.reporting import ReportArtifact, ReportContext, ReportingPipeline
from app.services.abuse import STATUS_SUBMITTED, AbuseOutcome, AbuseService
from app.services.evidence import EvidenceCollector, EvidenceOutcome
from app.services.findings import sync_dashboard_event

logger = get_logger(__name__)

#: 处置各环节的降级说明（面向用户，不含内部细节）。
NOTES: dict[str, str] = {
    "no_evidence": "未配置取证能力，本次未固定证据。",
    "evidence_failed": "取证实务失败，本次未固定证据。",
    "text_unreadable": "已固定的文本证据无法读取，报告仅依据结构化事实生成。",
    "no_reporting": "未配置研判报告能力，本次未生成报告。",
    "report_failed": "研判报告生成失败，本次未产出报告。",
    "no_abuse": "未配置举报通道服务，本次未生成举报留痕。",
    "abuse_failed": "举报提交未成功，已留痕待人工处理。",
}

#: 风险等级 → 结论标签。
#:
#: 当处置方拿不到原始 :class:`~app.engine.contracts.SiteAssessment`（例如对历史
#: 命中做人工重扫）时，只能由落库的风险等级反推一个结论标签；映射关系与
#: :func:`app.engine.scoring.score` 的分档保持一致（high/critical 即危险档）。
VERDICT_BY_RISK: dict[RiskLevel, str] = {
    RiskLevel.CRITICAL: "dangerous",
    RiskLevel.HIGH: "dangerous",
    RiskLevel.MEDIUM: "suspicious",
    RiskLevel.LOW: "suspicious",
    RiskLevel.UNKNOWN: "indeterminate",
}


@dataclass(frozen=True, slots=True)
class DispositionOutcome:
    """一次命中处置的结果。"""

    finding_id: int
    report: ReportArtifact | None = None
    evidence: EvidenceOutcome | None = None
    abuse: AbuseOutcome | None = None
    #: 未完成的处置环节标签（``evidence`` / ``report`` / ``abuse``）。
    skipped: tuple[str, ...] = ()
    #: 面向用户的中文说明。
    notes: tuple[str, ...] = ()

    @property
    def degraded(self) -> bool:
        """是否存在未完成的环节（含取证环节内部的降级）。"""
        return bool(self.skipped) or bool(self.evidence and self.evidence.degraded)

    def as_dict(self) -> dict[str, Any]:
        """脱敏摘要（报告正文另行取用，避免大字段在列表里反复搬运）。"""
        return {
            "finding_id": self.finding_id,
            "degraded": self.degraded,
            "skipped": list(self.skipped),
            "notes": list(self.notes),
            "report": self.report.summary() if self.report is not None else None,
            "evidence": self.evidence.summary() if self.evidence is not None else None,
            "abuse": self.abuse.as_dict() if self.abuse is not None else None,
        }


class DispositionService:
    """把取证、报告、举报三步串成一条可重入的处置链。"""

    name = "disposition"

    def __init__(
        self,
        *,
        database: Database,
        reporting: ReportingPipeline | None = None,
        evidence: EvidenceCollector | None = None,
        abuse: AbuseService | None = None,
    ) -> None:
        self._database = database
        self._reporting = reporting
        self._evidence = evidence
        self._abuse = abuse

    @property
    def capabilities(self) -> dict[str, bool]:
        """三个环节是否已装配（管理后台「服务」页展示用）。"""
        return {
            "evidence": self._evidence is not None,
            "reporting": self._reporting is not None,
            "abuse": self._abuse is not None,
        }

    async def process(
        self,
        finding_id: int,
        *,
        assessment: SiteAssessment | None = None,
        brand: str = "",
        text_excerpt: str = "",
        image: bytes | None = None,
        collect_evidence: bool = True,
        create_report: bool = True,
        submit_abuse: bool = False,
        confirm_abuse: bool = False,
        actor: str = "auto",
    ) -> DispositionOutcome:
        """对一条命中记录执行处置。

        :param assessment: 刚得到的评估结论；缺省时由落库的风险等级反推标签。
        :param submit_abuse: 是否生成举报留痕；``False``（默认）时完全不碰通道。
        :param confirm_abuse: 是否已人工确认对外发送；默认 ``False`` → 只演练。
        """
        finding = self._load_finding(finding_id)
        skipped: list[str] = []
        notes: list[str] = []

        # 1) 取证（同时拿到页面正文供报告使用）
        evidence_outcome: EvidenceOutcome | None = None
        excerpt = text_excerpt
        if collect_evidence:
            collector = self._evidence
            if collector is None:
                skipped.append("evidence")
                notes.append(NOTES["no_evidence"])
            else:
                evidence_outcome = await self._attempt(
                    "evidence",
                    lambda: collector.collect(
                        finding_id=finding.id, domain=finding.domain, url=finding.url
                    ),
                )
                if evidence_outcome is None:
                    notes.append(NOTES["evidence_failed"])
                else:
                    notes.extend(evidence_outcome.notes)
                    if not excerpt:
                        excerpt, read_note = self._read_excerpt(collector, evidence_outcome)
                        if read_note:
                            notes.append(read_note)

        # 2) 研判报告
        report: ReportArtifact | None = None
        if create_report:
            pipeline = self._reporting
            if pipeline is None:
                skipped.append("report")
                notes.append(NOTES["no_reporting"])
            else:
                context = self._build_context(
                    finding, assessment=assessment, brand=brand, text_excerpt=excerpt, image=image
                )
                report = await self._attempt("report", lambda: pipeline.generate(context))
                if report is None:
                    notes.append(NOTES["report_failed"])
                else:
                    self._store_report(finding.id, report)

        # 3) 对外举报（默认不提交）
        abuse_outcome: AbuseOutcome | None = None
        if submit_abuse:
            service = self._abuse
            if service is None:
                skipped.append("abuse")
                notes.append(NOTES["no_abuse"])
            else:
                manifest = _manifest_path(evidence_outcome)
                abuse_outcome = await self._attempt(
                    "abuse",
                    lambda: service.submit_finding(
                        finding,
                        confirmed=confirm_abuse,
                        brand=brand,
                        evidence_manifest=manifest,
                        actor=actor,
                    ),
                )
                if abuse_outcome is None:
                    skipped.append("abuse")
                    notes.append(NOTES["abuse_failed"])
                elif abuse_outcome.status == STATUS_SUBMITTED:
                    self._mark_reported(finding.id, actor)

        outcome = DispositionOutcome(
            finding_id=finding.id,
            report=report,
            evidence=evidence_outcome,
            abuse=abuse_outcome,
            skipped=tuple(dict.fromkeys(skipped)),
            notes=tuple(dict.fromkeys(notes)),
        )
        log_event(
            logger,
            logging.INFO,
            "命中处置完成",
            finding_id=finding.id,
            report=report.provider if report is not None else "",
            evidence=len(evidence_outcome.artifacts) if evidence_outcome is not None else 0,
            abuse=abuse_outcome.status if abuse_outcome is not None else "",
            degraded=outcome.degraded,
        )
        return outcome

    # -- 内部：上下文与落库 -----------------------------------------------

    @staticmethod
    def _build_context(
        finding: Finding,
        *,
        assessment: SiteAssessment | None,
        brand: str,
        text_excerpt: str,
        image: bytes | None,
    ) -> ReportContext:
        """构造报告输入：优先用刚得到的评估结论，退化为落库字段。"""
        if assessment is not None:
            return ReportContext.from_assessment(
                assessment,
                target_url=finding.url,
                brand=brand or finding.protected_asset,
                text_excerpt=text_excerpt,
                image=image,
            )
        factors = dict(finding.score_factors or {})
        return ReportContext(
            domain=finding.domain,
            target_url=finding.url,
            verdict=VERDICT_BY_RISK.get(finding.risk_level, "indeterminate"),
            score=int(finding.score or 0),
            risk_level=_enum_value(finding.risk_level),
            intent=_enum_value(finding.intent),
            reasons=tuple(str(item) for item in (finding.rationale or [])),
            brand=brand or finding.protected_asset,
            text_excerpt=text_excerpt,
            skipped_capabilities=tuple(str(item) for item in factors.get("skipped", []) or []),
            image_bytes=image,
        )

    @staticmethod
    def _read_excerpt(collector: EvidenceCollector, outcome: EvidenceOutcome) -> tuple[str, str]:
        """从已固定的文本证据里读回正文；读不到不影响报告生成。"""
        artifact = next(
            (item for item in outcome.artifacts if item.kind is EvidenceKind.TEXT), None
        )
        if artifact is None:
            # 没有文本证据的原因（robots 拒绝、抓取失败）已由取证环节说明，无需重复。
            return "", ""
        try:
            content = collector.store.absolute_path(artifact.relative_path).read_text(
                encoding="utf-8"
            )
        except (OSError, TrueSightError) as error:
            log_event(
                logger,
                logging.WARNING,
                "文本证据读取失败，报告降级为结构化事实",
                error_type=type(error).__name__,
            )
            return "", NOTES["text_unreadable"]
        return content, ""

    def _store_report(self, finding_id: int, report: ReportArtifact) -> None:
        """把报告正文写回命中记录（报告不回流判定，只做人可读产物）。"""
        with self._database.session_scope() as session:
            finding = session.get(Finding, finding_id)
            if finding is None:  # pragma: no cover - 调用前已校验
                return
            finding.report_markdown = report.markdown
        log_event(
            logger,
            logging.INFO,
            "研判报告已落库",
            finding_id=finding_id,
            provider=report.provider,
            length=len(report.markdown),
        )

    def _mark_reported(self, finding_id: int, actor: str) -> None:
        """举报成功提交后把命中推进到「已上报」。

        只有真正对外发送成功才改状态：dry-run 演练不改变处置状态，
        否则「已上报」会变成一句空话。
        """
        with self._database.session_scope() as session:
            finding = session.get(Finding, finding_id)
            if finding is None:  # pragma: no cover - 调用前已校验
                return
            if finding.status in (FindingStatus.PENDING_REVIEW, FindingStatus.CONFIRMED):
                finding.status = FindingStatus.REPORTED
                finding.reviewed_by = actor
                session.flush()
                sync_dashboard_event(session, finding)

    def _load_finding(self, finding_id: int) -> Finding:
        with self._database.session_scope() as session:
            finding = session.execute(
                select(Finding).where(Finding.id == finding_id)
            ).scalar_one_or_none()
            if finding is None:
                raise NotFoundError("命中记录不存在", detail={"finding_id": finding_id})
            session.expunge(finding)
            return finding

    # -- 内部：通用兜底 ---------------------------------------------------

    @staticmethod
    async def _attempt[T](label: str, step: Callable[[], Awaitable[T]]) -> T | None:
        """执行一个处置环节；失败只记降级说明，绝不抛出（取消除外）。

        不在这里拼说明文案，是为了让调用方按环节决定该说什么 —— 例如「举报
        没发成功」要说清是否已经留痕，而「报告没生成」不必。
        """
        outcome = await run_with_fallback([step])
        if outcome.succeeded:
            return outcome.value

        error = outcome.errors[-1] if outcome.errors else TrueSightError("处置失败")
        log_event(
            logger,
            logging.WARNING,
            "处置环节失败，已降级",
            step=label,
            error_code=error.code.value,
        )
        return None


def _manifest_path(outcome: EvidenceOutcome | None) -> str:
    """取证据清单的相对路径（举报提交时以引用方式带上，证据本体不出网）。"""
    if outcome is None:
        return ""
    for artifact in outcome.artifacts:
        if artifact.kind is EvidenceKind.REPORT and artifact.relative_path.endswith(
            "manifest.json"
        ):
            return artifact.relative_path
    return ""


def _enum_value(value: Any) -> str:
    """枚举 → 字符串值（已是字符串时原样返回）。"""
    return value.value if hasattr(value, "value") else str(value)


__all__ = [
    "NOTES",
    "VERDICT_BY_RISK",
    "DispositionOutcome",
    "DispositionService",
]
