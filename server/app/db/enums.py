"""数据库枚举。

全部使用 :class:`enum.StrEnum`：既能在 Python 侧获得类型安全，又能以字符串
落库，避免 PostgreSQL 原生 ENUM 的迁移痛点（见 :func:`app.db.base.str_enum`）。
"""

from __future__ import annotations

import enum


class AssetKind(enum.StrEnum):
    """受保护资产的类型。"""

    DOMAIN = "domain"  # 主域名
    SUBDOMAIN = "subdomain"
    URL = "url"  # 具体页面
    APP = "app"  # 官方 App / 小程序（仅登记，不参与跳转校验）


class ListType(enum.StrEnum):
    """名单类别。"""

    WHITELIST = "whitelist"
    BLACKLIST = "blacklist"
    DICTIONARY = "dictionary"  # 用于 DGA 与语义匹配的词典集


class ListEntryKind(enum.StrEnum):
    """名单条目形态。"""

    DOMAIN = "domain"
    URL = "url"
    IP = "ip"
    KEYWORD = "keyword"
    REGEX = "regex"


class TaskKind(enum.StrEnum):
    """后台任务类型。"""

    TYPOSQUAT_SCAN = "typosquat_scan"
    NEW_DOMAIN_WATCH = "new_domain_watch"
    CONTENT_CHECK = "content_check"
    GOTO_CHECK = "goto_check"
    REPORT_CHECK = "report_check"
    INTEL_REFRESH = "intel_refresh"
    FORENSICS = "forensics"
    ABUSE_REPORT = "abuse_report"


class TaskStatus(enum.StrEnum):
    """任务状态。"""

    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    SKIPPED = "skipped"  # 因能力降级而跳过


class FindingSource(enum.StrEnum):
    """命中来源。"""

    DGA = "dga"
    REPORT = "report"
    GOTO = "goto"
    INTEL = "intel"
    MANUAL = "manual"


class FindingStatus(enum.StrEnum):
    """命中处置状态。"""

    NEW = "new"
    PENDING_REVIEW = "pending_review"
    CONFIRMED = "confirmed"
    DISMISSED = "dismissed"
    REPORTED = "reported"
    RESOLVED = "resolved"


class RiskLevel(enum.StrEnum):
    """风险等级（由 0-100 评分映射）。"""

    UNKNOWN = "unknown"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Intent(enum.StrEnum):
    """仿冒意图分类。"""

    UNKNOWN = "unknown"
    BRAND_INFRINGEMENT = "brand_infringement"  # 品牌侵权型
    PHISHING = "phishing"  # 钓鱼诈骗型
    INVESTMENT_FRAUD = "investment_fraud"  # 投资诈骗型


class EvidenceKind(enum.StrEnum):
    """证据类型。"""

    SCREENSHOT = "screenshot"
    HTML = "html"
    WHOIS = "whois"
    DNS = "dns"
    TLS = "tls"
    TEXT = "text"
    REPORT = "report"


class SubmissionStatus(enum.StrEnum):
    """人工举报的处理状态。"""

    RECEIVED = "received"
    AUTO_VERIFIED = "auto_verified"
    PENDING_REVIEW = "pending_review"
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    DUPLICATE = "duplicate"


class LlmPurpose(enum.StrEnum):
    """AI 模型的分工用途（对应方案「模型」页的「按分工分类」）。"""

    VISION = "vision"  # 看图：视觉相似度比对
    SOURCE = "source"  # 读源码：HTML/JS 分析
    TEXT = "text"  # 文本语义匹配
    REPORT = "report"  # 研判报告生成
    GENERAL = "general"


class TenantStatus(enum.StrEnum):
    """租户状态。

    ``PENDING`` 用于「已注册但尚未开通」；``SUSPENDED`` 表示被服务方停用，
    此时所有成员都无法登录 —— 这是欠费/违规处置的最小可用手段。
    """

    ACTIVE = "active"
    PENDING = "pending"
    SUSPENDED = "suspended"


class UserRole(enum.StrEnum):
    """租户内角色（权限从高到低）。

    * ``OWNER`` —— 组织所有者，可管理所有成员与订阅；
    * ``ADMIN`` —— 管理员，可管理普通成员与日常配置；
    * ``ANALYST`` —— 分析员，可查看与处置命中；
    * ``VIEWER`` —— 只读。
    """

    OWNER = "owner"
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


class UserStatus(enum.StrEnum):
    """账号状态。停用采用软删除，保留审计归属。"""

    ACTIVE = "active"
    DISABLED = "disabled"


class AnnouncementKind(enum.StrEnum):
    """公告类型。"""

    NOTICE = "notice"  # 普通通知
    MAINTENANCE = "maintenance"  # 维护窗口
    BENEFIT = "benefit"  # 权益/套餐变更
    SECURITY = "security"  # 安全提醒


class AnnouncementAudience(enum.StrEnum):
    """公告受众。"""

    ALL = "all"  # 所有租户
    TENANT = "tenant"  # 指定租户
