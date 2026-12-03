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
    AnnouncementAudience,
    AnnouncementKind,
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
    TenantStatus,
    UserRole,
    UserStatus,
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


class BrandProfileRecord(Base, TimestampMixin):
    """受保护品牌的官方身份基线（页面模板、资源、图标哈希等）。

    基线不是“资产”本身：资产回答“哪些域名属于我”，基线回答“我的品牌页面长什么样”。
    没有基线时，引擎只能依赖关键词判断，无法区分“新闻提及”与“复制登录页”。
    """

    __tablename__ = "brand_profiles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    #: 基线对应的受保护域名（规范化小写，唯一）。
    domain: Mapped[str] = mapped_column(String(255), nullable=False, unique=True, index=True)
    #: 采集来源（官方页面 URL）。
    source_url: Mapped[str] = mapped_column(String(1024), default="")
    #: 结构化基线：模板签名、资源路径、联系方式、图标哈希等（见 brand_identity）。
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    #: 最后一次成功采集时间（UTC）。
    captured_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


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


class ApiClient(Base, TimestampMixin):
    """对外开放情报接口的调用方。

    安全约定
    --------
    * 只存 API Key 的 SHA-256 与展示前缀，明文只在创建时返回一次；
    * ``scopes`` 限定可访问的 feed（``intel.confirmed`` / ``intel.processed``）；
    * 停用采用软删除（``enabled=False``），保留审计与历史调用归属。
    """

    __tablename__ = "api_clients"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    key_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    #: 只用于界面识别（例如 ``ts_ab12cd34``），不足以反推完整密钥。
    key_prefix: Mapped[str] = mapped_column(String(16), default="")
    scopes: Mapped[list[str]] = mapped_column(JSON, default=list)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)
    rate_limit_per_minute: Mapped[int] = mapped_column(Integer, default=60, nullable=False)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    notes: Mapped[str] = mapped_column(Text, default="")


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
    #: 「确定处理」的执行状态：``None`` / ``processing`` / ``processed`` / ``failed``。
    #:
    #: 它是确认仿冒之上的**动作标记**，不是新的命中状态：已处理记录仍然是 confirmed，
    #: 因此不会破坏「确认仿冒」视图、清空保留规则与既有筛选。
    processing_state: Mapped[str | None] = mapped_column(
        String(16), nullable=True, default=None, index=True
    )
    processed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    processed_by: Mapped[str | None] = mapped_column(String(64), nullable=True, default=None)
    #: 处置链的脱敏结果（步骤、跳过项、说明），用于界面展示与追溯。
    processing_trace: Mapped[dict[str, Any] | None] = mapped_column(
        JSON, nullable=True, default=None
    )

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


class Tenant(Base, TimestampMixin):
    """租户（一期单机部署只存在一个 ``default`` 租户）。

    二期把 ``/`` 与 ``/admin`` 卖给企业后，每个企业是一个租户：账号、订阅、
    资产配额与审计都以租户为边界。单机部署通过「默认租户」保持既有行为。
    """

    __tablename__ = "tenants"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    #: 稳定标识（小写、URL 友好）；登录时可用于区分租户。
    slug: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[TenantStatus] = str_enum(TenantStatus, default=TenantStatus.ACTIVE, index=True)
    #: 当前套餐代码（模块 8 接入套餐与订阅后才有实际权益含义）。
    plan_code: Mapped[str] = mapped_column(String(32), default="free", index=True)
    #: 套餐到期时间；为空表示不限期（自建/内部部署）。
    plan_expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    #: 该租户单账号允许的会话数；为空时使用全局默认（A 端可按企业调整）。
    max_sessions: Mapped[int | None] = mapped_column(Integer, nullable=True)
    notes: Mapped[str] = mapped_column(Text, default="")


class User(Base, TimestampMixin):
    """租户成员账号。

    安全约定
    --------
    * ``password_hash`` 只存 scrypt 派生结果，任何接口都不返回；
    * 失败次数与锁定时间落库，重启进程不会把「爆破计数」清零；
    * 停用采用软删除（``status=DISABLED``），保留审计归属。
    """

    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("tenant_id", "username", name="uq_users_tenant_id_username"),
        Index("ix_users_tenant_id_role", "tenant_id", "role"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[int] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    username: Mapped[str] = mapped_column(String(64), nullable=False)
    display_name: Mapped[str] = mapped_column(String(64), default="")
    email: Mapped[str] = mapped_column(String(255), default="")
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    #: 头像：空串表示使用首字母占位；否则为压缩后的 data URL（后端限制体积）。
    #: 可空是为了让旧库能通过 ``create_all`` 的自动补列升级（NULL 视同空串）。
    avatar: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: 手机号（仅用于找回密码/通知，不公开）；同样可为空以兼容旧库。
    phone: Mapped[str | None] = mapped_column(String(32), nullable=True)
    role: Mapped[UserRole] = str_enum(UserRole, default=UserRole.ANALYST, index=True)
    status: Mapped[UserStatus] = str_enum(UserStatus, default=UserStatus.ACTIVE, index=True)
    failed_login_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    password_changed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    #: 首次登录/管理员重置后强制改密（避免默认口令长期存在）。
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class AuthSession(Base, TimestampMixin):
    """登录会话。

    只存令牌的 SHA-256：即使数据库泄露，攻击者也无法直接复用 Cookie。
    CSRF 令牌与会话绑定，配合「请求头双提交」防御跨站写操作。
    """

    __tablename__ = "auth_sessions"
    __table_args__ = (
        Index("ix_auth_sessions_user_revoked", "user_id", "revoked_at"),
        Index("ix_auth_sessions_expires_at", "expires_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    csrf_token: Mapped[str] = mapped_column(String(64), nullable=False)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    tenant_id: Mapped[int] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    #: 客户端指纹哈希（IP + UA），用于「异常设备」排查，不落明文。
    client_hash: Mapped[str] = mapped_column(String(64), default="")
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Plan(Base, TimestampMixin):
    """套餐（FREE / VIP / SVIP / INTERNAL）。

    ``code`` 是稳定标识，订阅与版本都引用它而不是自增 ID：套餐行可以重建，
    但历史订阅不应因此失去含义。
    """

    __tablename__ = "plans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    code: Mapped[str] = mapped_column(String(32), nullable=False, unique=True, index=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    #: 等级：0 免费 / 1 VIP / 2 SVIP / 90 内部（不参与对外展示）。
    level: Mapped[int] = mapped_column(Integer, default=0, nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)
    sort_order: Mapped[int] = mapped_column(Integer, default=0, nullable=False)


class PlanVersion(Base, TimestampMixin):
    """套餐权益版本（按生效时间切换）。

    为什么不做「直接改套餐表」
    --------------------------
    方案要求 A 端修改权益时可以设置生效时间，且「权益在真正发生修改的时候
    才响应到订阅界面」。把每次变更写成一条带 ``effective_from`` 的版本记录，
    历史可追溯、未来可预约，到点自动生效，无需定时任务去改数据。
    """

    __tablename__ = "plan_versions"
    __table_args__ = (
        UniqueConstraint("plan_code", "effective_from", name="uq_plan_versions_code_effective"),
        Index("ix_plan_versions_code_effective", "plan_code", "effective_from"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    plan_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    #: 受保护资产上限；``-1`` 表示不限（内部部署）。
    quota_assets: Mapped[int] = mapped_column(Integer, default=10, nullable=False)
    #: 预留的差异化权益（例如接口配额、并发数），键值必须可 JSON 序列化。
    features: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    effective_from: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    created_by: Mapped[str] = mapped_column(String(64), default="system")
    note: Mapped[str] = mapped_column(Text, default="")


class Subscription(Base, TimestampMixin):
    """租户订阅记录（按时间判定是否生效，不做定时状态翻转）。"""

    __tablename__ = "subscriptions"
    __table_args__ = (Index("ix_subscriptions_tenant_expires", "tenant_id", "expires_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[int] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    plan_code: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    starts_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    cancelled_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    #: 来源：``trial`` / ``self_service`` / ``manual`` / ``platform``。
    source: Mapped[str] = mapped_column(String(32), default="manual", nullable=False)
    created_by: Mapped[str] = mapped_column(String(64), default="system")
    note: Mapped[str] = mapped_column(Text, default="")


class TenantOverride(Base, TimestampMixin):
    """租户级权益覆盖（A 端对单个企业做例外调整）。

    键目前只有 ``quota.assets``；值用 JSON 保存，便于以后扩展为结构化权益。
    覆盖也带生效时间，未来生效的覆盖不会提前影响订阅界面。
    """

    __tablename__ = "tenant_overrides"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id", "key", "effective_from", name="uq_tenant_overrides_tenant_key_effective"
        ),
        Index("ix_tenant_overrides_lookup", "tenant_id", "key", "effective_from"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[int] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    key: Mapped[str] = mapped_column(String(64), nullable=False)
    value: Mapped[Any] = mapped_column(JSON, nullable=False)
    effective_from: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_by: Mapped[str] = mapped_column(String(64), default="system")
    note: Mapped[str] = mapped_column(Text, default="")


class Announcement(Base, TimestampMixin):
    """平台公告（A 端发布，B 端按生效时间读取）。

    「设置生效时间 + 是否发布公告」是方案里的明确要求：因此公告本身也有
    ``effective_from`` / ``expires_at``，未到点或已过期的公告不会出现在
    B 端列表里，不依赖任何定时任务。
    """

    __tablename__ = "announcements"
    __table_args__ = (Index("ix_announcements_effective", "published", "effective_from"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    body: Mapped[str] = mapped_column(Text, default="")
    kind: Mapped[AnnouncementKind] = str_enum(
        AnnouncementKind, default=AnnouncementKind.NOTICE, index=True
    )
    audience: Mapped[AnnouncementAudience] = str_enum(
        AnnouncementAudience, default=AnnouncementAudience.ALL
    )
    #: 受众为单个租户时必填；``ALL`` 时为空。
    tenant_id: Mapped[int | None] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), nullable=True, index=True
    )
    effective_from: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    published: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_by: Mapped[str] = mapped_column(String(64), default="platform")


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
