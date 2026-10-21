"""``/api/v1/report`` 的举报受理服务。

流程（对应方案 §3②③）
----------------------
1. 开关、限流、人机验证（按保护等级）。
2. 规范化 ``target`` 并做 SSRF 裁决。
3. 命中受保护资产 / 白名单 → 直接判为无效举报。
4. 去重：同域短时间内重复提交记为 ``DUPLICATE``，避免刷队列。
5. 自动初筛：调用评估器；达到阈值则 ``AUTO_VERIFIED`` 并落一条命中记录，
   否则进入 ``PENDING_REVIEW`` 人工审核队列。
"""

from __future__ import annotations

import asyncio
import hmac
import logging
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import select

from app.core.config import Settings
from app.core.errors import FeatureDisabledError, to_truesight_error
from app.core.logging import get_logger, log_event
from app.core.security import SecurityServices, hash_identifier
from app.db.base import utcnow
from app.db.enums import FindingSource, SubmissionStatus
from app.db.models import ReportSubmission
from app.db.session import Database
from app.engine.contracts import SiteAssessment, SiteAssessor, Verdict
from app.services.findings import REVIEW_THRESHOLD, FindingRecorder
from app.services.lists import ListSnapshot
from app.utils.ssrf import SsrfGuard
from app.utils.urls import UrlInfo, normalize_url

logger = get_logger(__name__)

#: 同一目标域在该时间窗内重复提交视为重复举报。
DUPLICATE_WINDOW_MINUTES = 30


@dataclass(frozen=True, slots=True)
class ReportOutcome:
    """举报受理结果（对外只暴露必要字段）。"""

    submission_id: int
    status: SubmissionStatus
    target_domain: str
    reason: str
    finding_id: int | None = None
    duplicate_of: int | None = None

    @property
    def accepted_for_review(self) -> bool:
        return self.status in (SubmissionStatus.AUTO_VERIFIED, SubmissionStatus.PENDING_REVIEW)


class ReportService:
    """人工举报受理编排。"""

    def __init__(
        self,
        *,
        settings: Settings,
        security: SecurityServices,
        database: Database,
        lists: object,
        assessor: SiteAssessor,
        recorder: FindingRecorder,
        ssrf_guard: SsrfGuard | None = None,
    ) -> None:
        self._settings = settings
        self._security = security
        self._database = database
        self._lists = lists
        self._assessor = assessor
        self._recorder = recorder
        self._ssrf = ssrf_guard or SsrfGuard.from_settings(settings)

    @property
    def security(self) -> SecurityServices:
        return self._security

    async def submit(
        self,
        *,
        target_raw: str,
        note: str = "",
        client_key: str = "",
        human_token: str | None = None,
    ) -> ReportOutcome:
        """受理一次举报。"""
        if not self._settings.features.report_enabled:
            raise FeatureDisabledError("举报接口当前未启用")

        # 1) 限流（恶意并发与刷队列的第一道闸门）
        self._security.rate_limiter.check(f"report:{client_key}")

        # 2) 高保护等级下要求人工点击验证。
        #    常驻票据是管理员显式开启的受控通道；未开启或未配置时完全走短时效票据。
        if (
            self._settings.protection_level >= self._settings.goto.human_verify_from_level
            and not self._standing_ticket_matches(human_token)
        ):
            self._security.human.require(human_token, client_key)

        target = self._normalize(target_raw)
        snapshot: ListSnapshot = self._lists.snapshot()  # type: ignore[union-attr]

        # 3) 举报自家资产或白名单站点 → 无效举报
        if snapshot.is_whitelisted(target.host):
            return self._persist(
                target=target,
                note=note,
                client_key=client_key,
                status=SubmissionStatus.REJECTED,
                reason="目标属于受保护资产或白名单站点。",
                verdict={},
            )

        # 4) 去重
        duplicate = self._find_recent_duplicate(target.host)
        if duplicate is not None:
            return ReportOutcome(
                submission_id=duplicate.id,
                status=SubmissionStatus.DUPLICATE,
                target_domain=target.host,
                reason="该目标在近期已被举报。",
                duplicate_of=duplicate.id,
            )

        # 5) 自动初筛（失败即降级为人审，不影响举报受理本身）
        assessment = await self._assess(target)
        verdict = assessment.summary()

        if assessment.verdict is Verdict.DANGEROUS and assessment.score >= REVIEW_THRESHOLD:
            finding = self._recorder.upsert(
                domain=target.host,
                url=target.full_url,
                source=FindingSource.REPORT,
                assessment=assessment,
            )
            return self._persist(
                target=target,
                note=note,
                client_key=client_key,
                status=SubmissionStatus.AUTO_VERIFIED,
                reason="自动初筛确认存在仿冒风险。",
                verdict=verdict,
                finding_id=finding.id,
            )

        return self._persist(
            target=target,
            note=note,
            client_key=client_key,
            status=SubmissionStatus.PENDING_REVIEW,
            reason="自动初筛未能确认，已转入人工审核队列。",
            verdict=verdict,
        )

    # -- 内部 -------------------------------------------------------------

    def _normalize(self, raw: str) -> UrlInfo:
        target = normalize_url(raw)
        self._ssrf.assert_allowed(target)
        return target

    def _standing_ticket_matches(self, token: str | None) -> bool:
        """常驻票据校验（恒时比较；未启用/未配置/未提供一律不通过）。"""
        config = self._settings.report
        if not config.standing_ticket_enabled or not config.standing_ticket:
            return False
        if not token:
            return False
        return hmac.compare_digest(token.strip(), config.standing_ticket)

    def _find_recent_duplicate(self, domain: str) -> ReportSubmission | None:
        threshold = utcnow() - timedelta(minutes=DUPLICATE_WINDOW_MINUTES)
        with self._database.session_scope() as session:
            row = session.execute(
                select(ReportSubmission)
                .where(ReportSubmission.target_domain == domain)
                .where(
                    ReportSubmission.status.in_(
                        [
                            SubmissionStatus.RECEIVED,
                            SubmissionStatus.AUTO_VERIFIED,
                            SubmissionStatus.PENDING_REVIEW,
                        ]
                    )
                )
                .where(ReportSubmission.created_at >= threshold)
                .order_by(ReportSubmission.created_at.desc())
                .limit(1)
            ).scalar_one_or_none()
            if row is not None:
                session.expunge(row)
            return row

    async def _assess(self, target: UrlInfo) -> SiteAssessment:
        timeout = self._settings.goto.decision_timeout_ms / 1000.0
        try:
            return await asyncio.wait_for(
                self._assessor.assess(target, protection_level=self._settings.protection_level),
                timeout=timeout,
            )
        except TimeoutError:
            log_event(logger, logging.WARNING, "举报初筛超时，转人工审核", target_host=target.host)
            return SiteAssessment(domain=target.host, verdict=Verdict.INDETERMINATE)
        except Exception as exc:
            error = to_truesight_error(exc)
            log_event(
                logger,
                logging.ERROR,
                "举报初筛失败，转人工审核",
                target_host=target.host,
                error_code=error.code.value,
            )
            return SiteAssessment(domain=target.host, verdict=Verdict.INDETERMINATE)

    def _persist(
        self,
        *,
        target: UrlInfo,
        note: str,
        client_key: str,
        status: SubmissionStatus,
        reason: str,
        verdict: dict[str, object],
        finding_id: int | None = None,
    ) -> ReportOutcome:
        salt = self._settings.secret_key.get_secret_value()
        with self._database.session_scope() as session:
            submission = ReportSubmission(
                target_domain=target.host,
                target_url=target.full_url,
                note=note[:2000],
                # 隐私：只落带盐哈希，不落原始客户端标识。
                submitter_hash=hash_identifier(client_key or "anonymous", salt=salt),
                status=status,
                auto_verdict=dict(verdict),
                finding_id=finding_id,
            )
            if status in (SubmissionStatus.AUTO_VERIFIED, SubmissionStatus.REJECTED):
                submission.reviewed_at = utcnow()
                submission.reviewed_by = "auto"
            session.add(submission)
            session.flush()
            submission_id = submission.id

        log_event(
            logger,
            logging.WARNING if status is SubmissionStatus.PENDING_REVIEW else logging.INFO,
            "举报已受理",
            target_host=target.host,
            status=status.value,
        )
        return ReportOutcome(
            submission_id=submission_id,
            status=status,
            target_domain=target.host,
            reason=reason,
            finding_id=finding_id,
        )


def submission_is_open(status: SubmissionStatus) -> bool:
    """该举报是否仍在待处理流程中。"""
    return status in (
        SubmissionStatus.RECEIVED,
        SubmissionStatus.PENDING_REVIEW,
        SubmissionStatus.AUTO_VERIFIED,
    )


def describe_status(status: SubmissionStatus) -> str:
    """把状态翻译为面向举报人的中文说明。"""
    mapping = {
        SubmissionStatus.RECEIVED: "已收到，等待自动初筛。",
        SubmissionStatus.AUTO_VERIFIED: "自动初筛已确认存在仿冒风险。",
        SubmissionStatus.PENDING_REVIEW: "已转入人工审核队列。",
        SubmissionStatus.ACCEPTED: "已受理并进入处置流程。",
        SubmissionStatus.REJECTED: "经核实不属于仿冒站点。",
        SubmissionStatus.DUPLICATE: "重复举报，已合并处理。",
    }
    return mapping.get(status, "状态未知。")


__all__ = [
    "DUPLICATE_WINDOW_MINUTES",
    "ReportOutcome",
    "ReportService",
    "describe_status",
    "submission_is_open",
]
