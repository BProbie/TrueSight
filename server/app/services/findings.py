"""命中记录的写入与更新。

去重键
------
``fingerprint = sha256("domain:" + 可注册域)``。

同一个仿冒域名无论被多少条路径发现（DGA 扫描、用户举报、goto 拦截、
威胁情报），都汇聚成同一条 :class:`~app.db.models.Finding`，只在
``sources`` 语义上更新分数、风险等级与「最近发现时间」。
"""

from __future__ import annotations

import hashlib
from datetime import datetime

from sqlalchemy import select

from app.core.errors import InputError
from app.core.logging import get_logger
from app.db.base import utcnow
from app.db.enums import FindingSource, FindingStatus, Intent, RiskLevel
from app.db.models import DashboardEvent, Finding
from app.db.session import Database
from app.engine.contracts import SiteAssessment, Verdict
from app.utils.domains import registrable_domain

logger = get_logger(__name__)

#: 命中即可进入「待人工审核」的评分阈值。
REVIEW_THRESHOLD = 60

_FINGERPRINT_SALT = "domain"


def fingerprint_for(domain: str) -> str:
    """由可注册域计算稳定去重键。"""
    normalized = domain.strip().lower().rstrip(".")
    if not normalized:
        raise ValueError("domain 不能为空")
    return hashlib.sha256(f"{_FINGERPRINT_SALT}:{normalized}".encode()).hexdigest()


def default_status_for(score: int) -> FindingStatus:
    """按评分决定初始处置状态：高分进人审队列，低分先记为新增。"""
    return FindingStatus.PENDING_REVIEW if score >= REVIEW_THRESHOLD else FindingStatus.NEW


class FindingRecorder:
    """把评估结论落成命中记录。"""

    def __init__(self, database: Database) -> None:
        self._database = database

    def upsert(
        self,
        *,
        domain: str,
        url: str,
        source: FindingSource | None,
        assessment: SiteAssessment,
        protected_asset: str = "",
        now: datetime | None = None,
    ) -> Finding:
        """写入或更新一条命中记录，返回持久化后的对象。

        :param source: 命中来源；仅在**新建**记录时生效。传 ``None`` 表示保持原样
            （后台重扫同一条记录时用它，避免把「首次是谁发现的」永久改写）。
        :raises InputError: 新建记录时未提供来源。
        """
        moment = now or utcnow()
        fingerprint = fingerprint_for(domain)

        with self._database.session_scope() as session:
            finding = session.execute(
                select(Finding).where(Finding.fingerprint == fingerprint)
            ).scalar_one_or_none()

            if finding is None:
                if source is None:
                    raise InputError("新建命中记录必须提供来源", detail={"domain": domain})
                finding = Finding(
                    fingerprint=fingerprint,
                    domain=domain,
                    url=url,
                    protected_asset=protected_asset,
                    content_accessible=assessment.content_accessible,
                    source=source,
                    status=default_status_for(assessment.score),
                    risk_level=assessment.risk_level,
                    intent=assessment.intent,
                    score=assessment.score,
                    score_factors=dict(assessment.factors),
                    rationale=list(assessment.reasons),
                    first_seen_at=moment,
                    last_seen_at=moment,
                )
                session.add(finding)
            else:
                finding.last_seen_at = moment
                finding.url = url or finding.url
                if assessment.content_accessible is not None:
                    # 记录最近一次「页面是否可访问」的成功观测；未抓取（None）不覆盖历史。
                    finding.content_accessible = assessment.content_accessible
                if protected_asset:
                    finding.protected_asset = protected_asset
                # 只升不降：已有结论更强时保留原结论，避免被低分再次发现覆盖。
                if assessment.score >= finding.score:
                    finding.score = assessment.score
                    finding.risk_level = assessment.risk_level
                    finding.intent = assessment.intent
                    finding.score_factors = dict(assessment.factors)
                    finding.rationale = list(assessment.reasons)
                if (
                    finding.status in (FindingStatus.NEW, FindingStatus.DISMISSED)
                    and assessment.score >= REVIEW_THRESHOLD
                ):
                    finding.status = FindingStatus.PENDING_REVIEW

            session.flush()
            sync_dashboard_event(session, finding)
            session.expunge(finding)
            return finding

    def list_recent(self, *, limit: int = 50) -> list[Finding]:
        """按最近发现时间倒序返回命中记录。"""
        with self._database.session_scope() as session:
            rows = list(
                session.execute(
                    select(Finding).order_by(Finding.last_seen_at.desc()).limit(limit)
                ).scalars()
            )
            for row in rows:
                session.expunge(row)
            return rows


def sync_dashboard_event(session: object, finding: Finding) -> None:
    """把命中单向投影到公网看板表（幂等）。

    为什么在写入命中时同步，而不是定时重算：公网侧只能读投影表，
    如果投影不随命中更新，看板会长期停在 0（真实用户看到的就是「没反应」）。
    同一个 ``fingerprint`` 只保留一条投影；重扫更新分数与状态，
    ``occurred_at`` 固定为首次发现时间，趋势才代表「发现」而不是「最近刷新」。
    """
    event = session.execute(  # type: ignore[attr-defined]
        select(DashboardEvent).where(DashboardEvent.fingerprint == finding.fingerprint)
    ).scalar_one_or_none()
    domain = registrable_domain(finding.domain) or finding.domain
    if event is None:
        session.add(  # type: ignore[attr-defined]
            DashboardEvent(
                fingerprint=finding.fingerprint,
                domain_masked=domain,
                intent=finding.intent,
                risk_level=finding.risk_level,
                score=int(finding.score or 0),
                status=finding.status,
                occurred_at=finding.first_seen_at,
                metrics={"source": finding.source.value},
            )
        )
        return
    event.domain_masked = domain
    event.intent = finding.intent
    event.risk_level = finding.risk_level
    event.score = int(finding.score or 0)
    event.status = finding.status
    event.occurred_at = finding.first_seen_at
    event.metrics = {"source": finding.source.value}


def backfill_dashboard_projection(database: Database) -> int:
    """启动时补齐历史命中的公网看板投影（幂等）。

    为什么需要：投影同步是在本轮新增的；升级前已存在的命中没有对应事件，
    公网看板会继续显示 0。这里只为缺失的 fingerprint 补一条，不重复追加，
    也不覆盖已有事件的分数与状态（那些由后续扫描/审核实时更新）。
    """
    with database.session_scope() as session:
        known = {
            str(value)
            for value in session.execute(
                select(DashboardEvent.fingerprint).where(DashboardEvent.fingerprint.is_not(None))
            ).scalars()
        }
        findings = list(session.execute(select(Finding)).scalars())
        added = 0
        for finding in findings:
            if finding.fingerprint in known:
                continue
            sync_dashboard_event(session, finding)
            added += 1
        return added


def verdict_to_risk_level(verdict: Verdict) -> RiskLevel:
    """把结论映射到风险等级（用于无评分场景的兜底）。"""
    if verdict is Verdict.DANGEROUS:
        return RiskLevel.HIGH
    if verdict is Verdict.SUSPICIOUS:
        return RiskLevel.MEDIUM
    return RiskLevel.UNKNOWN


def intent_is_actionable(intent: Intent) -> bool:
    """该意图分类是否值得进入人审/上报流程。"""
    return intent in (Intent.PHISHING, Intent.INVESTMENT_FRAUD, Intent.BRAND_INFRINGEMENT)
