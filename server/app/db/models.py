"""ORM 模型。

表设计围绕方案的核心对象展开：

* 配置类：:class:`SettingRecord` / :class:`ProtectedAsset` / :class:`ListEntry`
  / :class:`LlmProviderRecord`
* 检测类：:class:`TaskRecord` / :class:`Finding` / :class:`FindingEvidence`
* 交互类：:class:`ReportSubmission` / :class:`AbuseReportRecord`
* 运维类：:class:`AuditLogRecord`

隐私约束（重要）
----------------
* 举报者 IP 只存 **带盐哈希**（``submitter_hash``），不存原文。
* 证据文件本体存放于 ``data/evidence/``，库里只记录相对路径与内容哈希。
* 公网模式（``public``）只读投影表（:class:`DashboardEvent`），
  不含 WHOIS 注册人、精确 IP、原始证据。
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, str_enum, utcnow
from app.db.enums import (
    AssetKind,
    EvidenceKind,
    FindingSource,
    FindingStatus,
    Intent,
    ListEntryKind,
    ListType,
    LlmPurpose,
    RiskLevel,
    SubmissionStatus,
    TaskKind,
    TaskStatus,
)


class SettingRecord(Base, TimestampMixin):
    """键值设置表（管理后台「设置」页的持久化容器）。"""

    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    value: Mapped[Any] = mapped_column(JSON, nullable=False)
    scope: Mapped[str] = mapped_column(String(32), default="basic", nullable=False, index=True)


class ProtectedAsset(Base, TimestampMixin):
    """受保护的域名/资产名单。

    方案要求「必填，自动加入白名单且无法删除」，因此本表条目不可删除，
    只能通过 :attr:`enabled` 临时停用。
    """

    __tablename__ = "protected_assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    kind: Mapped[AssetKind] = str_enum(AssetKind, default=AssetKind.DOMAIN, index=True)
    #: 规范化后的值：域名小写 IDNA、URL 为 canonical 形式。
    value: Mapped[str] = mapped_column(String(512), nullable=False, unique=True)
    registrable_domain: Mapped[str] = mapped_column(String(255), default="", index=True)
    label: Mapped[str] = mapped_column(String(128), default="")
    #: 品牌关键词，用于 DGA 生成与语义匹配。
    brand_keywords: Mapped[list[str]] = mapped_column(JSON, default=list)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    #: 该资产是否属于「强制锁定」，不可停用（对应「无法删除」的语义）。
    locked: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="")


class ListEntry(Base, TimestampMixin):
    """黑白名单与字典集条目。"""

    __tablename__ = "list_entries"
    __table_args__ = (
        UniqueConstraint("list_type", "kind", "value", name="uq_list_entries_type_kind_value"),
        Index("ix_list_entries_lookup", "list_type", "kind", "value"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    list_type: Mapped[ListType] = str_enum(ListType, nullable=False, index=True)
    kind: Mapped[ListEntryKind] = str_enum(ListEntryKind, nullable=False)
    value: Mapped[str] = mapped_column(String(512), nullable=False)
    reason: Mapped[str] = mapped_column(String(255), default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)


class LlmProviderRecord(Base, TimestampMixin):
    """AI 供应商配置（对应方案「模型」页）。

    :attr:`api_key_encrypted` 为本地 Fernet 密文；任何接口都只返回遮蔽值。
    """

    __tablename__ = "llm_providers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    base_url: Mapped[str] = mapped_column(String(255), nullable=False)
    api_key_encrypted: Mapped[str] = mapped_column(Text, default="")
    #: 分工 → 模型名，例如 ``{"vision": "Qwen/Qwen2.5-VL-7B-Instruct"}``。
    purpose_models: Mapped[dict[str, str]] = mapped_column(JSON, default=dict)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    priority: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="")

    def model_for(self, purpose: LlmPurpose) -> str:
        """取某分工下的模型名；缺失时回退到 ``general``。"""
        mapping = self.purpose_models or {}
        return str(mapping.get(purpose.name) or mapping.get(LlmPurpose.GENERAL.name) or "")


class TaskRecord(Base, TimestampMixin):
    """后台任务（扫描、抓取、取证、上报等）的执行记录。"""

    __tablename__ = "tasks"
    __table_args__ = (
        Index("ix_tasks_kind_status", "kind", "status"),
        Index("ix_tasks_target_created", "target_value", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    kind: Mapped[TaskKind] = str_enum(TaskKind, nullable=False, index=True)
    status: Mapped[TaskStatus] = str_enum(TaskStatus, default=TaskStatus.PENDING, index=True)
    target_value: Mapped[str] = mapped_column(String(512), default="", index=True)
    protection_level: Mapped[int] = mapped_column(Integer, default=2, nullable=False)
    #: 本次实际执行 / 被降级跳过的能力清单。
    executed_capabilities: Mapped[list[str]] = mapped_column(JSON, default=list)
    skipped_capabilities: Mapped[list[str]] = mapped_column(JSON, default=list)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    error_code: Mapped[str] = mapped_column(String(64), default="")
    error_message: Mapped[str] = mapped_column(Text, default="")
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


class Finding(Base, TimestampMixin):
    """命中记录：一个被判定为可疑/仿冒的站点。

    ``fingerprint`` 是「受保护资产 + 目标可注册域」的稳定哈希，用于去重与幂等 upsert。
    """

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("fingerprint", name="uq_findings_fingerprint"),
        Index("ix_findings_status_risk", "status", "risk_level"),
        Index("ix_findings_domain", "domain"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    domain: Mapped[str] = mapped_column(String(255), nullable=False)
    url: Mapped[str] = mapped_column(String(1024), default="")
    protected_asset: Mapped[str] = mapped_column(String(255), default="", index=True)
    #: 页面内容是否可访问（取得 2xx 响应）。``None`` 表示未尝试抓取（如命中白名单短路）。
    content_accessible: Mapped[bool | None] = mapped_column(
        Boolean, nullable=True, default=None, index=True
    )

    source: Mapped[FindingSource] = str_enum(FindingSource, nullable=False, index=True)
    status: Mapped[FindingStatus] = str_enum(FindingStatus, default=FindingStatus.NEW, index=True)
    risk_level: Mapped[RiskLevel] = str_enum(RiskLevel, default=RiskLevel.UNKNOWN, index=True)
    intent: Mapped[Intent] = str_enum(Intent, default=Intent.UNKNOWN, index=True)

    score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    #: 评分因子的逐项明细，供「可解释性」展示。
    score_factors: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    #: 结论依据（人可读），对应「检测结果可解释」。
    rationale: Mapped[list[str]] = mapped_column(JSON, default=list)
    #: 提交给大模型的研判报告正文（Markdown）。
    report_markdown: Mapped[str] = mapped_column(Text, default="")

    whois_summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    dns_summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    tls_summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    http_summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)

    first_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    reviewed_by: Mapped[str] = mapped_column(String(64), default="")

    evidences: Mapped[list[FindingEvidence]] = relationship(
        back_populates="finding",
        cascade="all, delete-orphan",
        lazy="selectin",
    )


class FindingEvidence(Base, TimestampMixin):
    """证据链条目。

    文件本体不入库，只存相对路径 + SHA-256，便于校验完整性与打包维权。
    """

    __tablename__ = "finding_evidences"
    __table_args__ = (Index("ix_finding_evidences_finding_kind", "finding_id", "kind"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    finding_id: Mapped[int] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), nullable=False
    )
    kind: Mapped[EvidenceKind] = str_enum(EvidenceKind, nullable=False)
    #: 相对 ``data/evidence/`` 的路径；为空表示证据是内联的结构化数据。
    relative_path: Mapped[str] = mapped_column(String(512), default="")
    sha256: Mapped[str] = mapped_column(String(64), default="", index=True)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    #: 采集时间（用于证据链时间戳）。
    captured_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    #: 取证时的上下文（UA、IP 哈希、HTTP 状态等），不含敏感原文。
    context: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)

    finding: Mapped[Finding] = relationship(back_populates="evidences")


class ReportSubmission(Base, TimestampMixin):
    """人工举报记录（``/api/v1/report``）。

    隐私：不存举报者原始 IP，只存 :attr:`submitter_hash`（带盐 SHA-256）。
    """

    __tablename__ = "report_submissions"
    __table_args__ = (
        Index("ix_report_submissions_status_created", "status", "created_at"),
        Index("ix_report_submissions_domain", "target_domain"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    target_domain: Mapped[str] = mapped_column(String(255), nullable=False)
    target_url: Mapped[str] = mapped_column(String(1024), default="")
    note: Mapped[str] = mapped_column(Text, default="")
    submitter_hash: Mapped[str] = mapped_column(String(64), default="", index=True)
    status: Mapped[SubmissionStatus] = str_enum(
        SubmissionStatus, default=SubmissionStatus.RECEIVED, index=True
    )
    #: 自动初筛结论（未通过初筛则进入人审队列）。
    auto_verdict: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    finding_id: Mapped[int | None] = mapped_column(
        ForeignKey("findings.id", ondelete="SET NULL"), nullable=True
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    reviewed_by: Mapped[str] = mapped_column(String(64), default="")


class AbuseReportRecord(Base, TimestampMixin):
    """对外举报通道的提交记录（默认 dry-run，需人工审核）。"""

    __tablename__ = "abuse_reports"
    __table_args__ = (Index("ix_abuse_reports_channel_status", "channel", "status"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    finding_id: Mapped[int | None] = mapped_column(
        ForeignKey("findings.id", ondelete="SET NULL"), nullable=True
    )
    channel: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="dry_run", nullable=False)
    request_body: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    response_summary: Mapped[str] = mapped_column(Text, default="")
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    reviewed_by: Mapped[str] = mapped_column(String(64), default="")


class AuditLogRecord(Base, TimestampMixin):
    """管理操作审计日志。"""

    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_logs_action_created", "action", "created_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    actor: Mapped[str] = mapped_column(String(64), default="local-admin")
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    target: Mapped[str] = mapped_column(String(255), default="")
    detail: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    ip_hash: Mapped[str] = mapped_column(String(64), default="")


class DashboardEvent(Base, TimestampMixin):
    """公网看板的只读脱敏投影表。

    ``local`` 模式生产，``public`` 模式消费；字段经脱敏投影后写入，
    因此公网侧即使被拖库也无法还原原始证据与注册人信息。
    """

    __tablename__ = "dashboard_events"
    __table_args__ = (
        Index("ix_dashboard_events_created", "created_at"),
        Index("ix_dashboard_events_risk", "risk_level", "status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    #: 对应命中的去重键：同一个域名只保留一条投影，重扫时更新而不是追加。
    fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    #: 脱敏后的域名：保留可注册域，隐去子域路径等细节由展示层负责。
    domain_masked: Mapped[str] = mapped_column(String(255), nullable=False)
    intent: Mapped[Intent] = str_enum(Intent, default=Intent.UNKNOWN, index=True)
    risk_level: Mapped[RiskLevel] = str_enum(RiskLevel, default=RiskLevel.UNKNOWN, index=True)
    score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    status: Mapped[FindingStatus] = str_enum(FindingStatus, default=FindingStatus.NEW, index=True)
    #: ISO 3166-1 alpha-2；未知时为空（不得臆造）。
    country_code: Mapped[str] = mapped_column(String(2), default="", index=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    #: 额外脱敏统计（如风险因子分布），不得含任何原始证据。
    metrics: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
