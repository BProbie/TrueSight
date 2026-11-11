"""统一错误分类体系。

目标
----
1. **机器可读**：每个错误携带稳定的 ``code``，便于前端与日志聚合。
2. **可安全外泄**：``public_message`` 面向公网返回，内部细节只在 ``detail`` 中，
   且仅在调试模式下才对外暴露。
3. **驱动降级与重试**：``retryable`` 决定上层是否重试或下沉到降级路径。
4. **有 HTTP 语义**：``http_status`` 让 API 层无需重复判断。

约定
----
* 任何跨边界（网络、磁盘、LLM、DNS）的失败都必须映射为本模块的错误类型，
  不允许裸 ``Exception`` 冒泡到 API 层。
* ``public_message`` 绝不允许包含 URL 原文、密钥、堆栈或内部主机名。
"""

from __future__ import annotations

import enum
from collections.abc import Mapping
from typing import Any


class ErrorCode(enum.StrEnum):
    """稳定的错误码（对外契约，不可随意更名）。"""

    INTERNAL_ERROR = "internal_error"
    CONFIG_INVALID = "config_invalid"
    INVALID_INPUT = "invalid_input"
    MISSING_PARAMETER = "missing_parameter"
    NOT_FOUND = "not_found"
    CONFLICT = "conflict"
    FEATURE_DISABLED = "feature_disabled"
    BLOCKED_SSRF = "blocked_ssrf"
    RATE_LIMITED = "rate_limited"
    TICKET_INVALID = "ticket_invalid"
    HUMAN_VERIFY_REQUIRED = "human_verify_required"
    INVALID_API_KEY = "invalid_api_key"
    INSUFFICIENT_SCOPE = "insufficient_scope"
    AUTH_FAILED = "auth_failed"
    ACCOUNT_LOCKED = "account_locked"
    FORBIDDEN = "forbidden"
    CSRF_INVALID = "csrf_invalid"
    TENANT_SUSPENDED = "tenant_suspended"
    QUOTA_EXCEEDED = "quota_exceeded"
    SECRET_UNAVAILABLE = "secret_unavailable"
    UPSTREAM_UNAVAILABLE = "upstream_unavailable"
    UPSTREAM_REJECTED = "upstream_rejected"
    CRAWL_DENIED = "crawl_denied"
    CAPABILITY_UNAVAILABLE = "capability_unavailable"
    STORAGE_ERROR = "storage_error"


class TrueSightError(Exception):
    """所有业务异常的基类。"""

    code: ErrorCode = ErrorCode.INTERNAL_ERROR
    http_status: int = 500
    retryable: bool = False
    #: ``message`` 是否可直接返回给调用方。输入类/冲突类错误的消息由业务层
    #: 用中文明确写出（如「账号已被注册」），可以直接展示；其余错误仍只返回
    #: 保守的 ``public_message``，避免泄露内部路径、主机名或堆栈。
    expose_message: bool = False
    public_message: str = "服务暂时不可用，请稍后重试。"

    def __init__(
        self,
        message: str = "",
        *,
        detail: Mapping[str, Any] | None = None,
        cause: BaseException | None = None,
    ) -> None:
        super().__init__(message or self.public_message)
        self.message: str = message or self.public_message
        self.detail: dict[str, Any] = dict(detail) if detail else {}
        if cause is not None:
            self.__cause__ = cause

    @property
    def is_retryable(self) -> bool:
        """是否值得上层重试。"""
        return self.retryable

    def to_dict(self, *, expose_internal: bool = False) -> dict[str, Any]:
        """序列化为可返回给调用方的结构。

        :param expose_internal: 仅在调试模式传 ``True``；否则只返回安全的文案。
        """
        payload: dict[str, Any] = {
            "code": self.code.value,
            "message": (
                self.message if (expose_internal or self.expose_message) else self.public_message
            ),
        }
        if expose_internal and self.detail:
            payload["detail"] = self.detail
        return payload

    def __str__(self) -> str:
        return f"[{self.code.value}] {self.message}"


# ---------------------------------------------------------------------------
# 配置与输入
# ---------------------------------------------------------------------------


class ConfigurationError(TrueSightError):
    """配置本身不合法（启动期或热更新期）。"""

    code = ErrorCode.CONFIG_INVALID
    http_status = 500
    public_message = "服务配置异常，请检查本地设置。"


class InputError(TrueSightError):
    """调用方输入不合法。"""

    code = ErrorCode.INVALID_INPUT
    http_status = 400
    expose_message = True
    public_message = "请求参数不合法。"


class MissingParameterError(InputError):
    """必填参数缺失。"""

    code = ErrorCode.MISSING_PARAMETER
    public_message = "缺少必要参数。"


class NotFoundError(TrueSightError):
    """目标资源不存在。"""

    code = ErrorCode.NOT_FOUND
    http_status = 404
    public_message = "请求的资源不存在。"


class ConflictError(TrueSightError):
    """状态冲突，例如重复创建。"""

    code = ErrorCode.CONFLICT
    http_status = 409
    expose_message = True
    public_message = "资源状态冲突，请刷新后重试。"


class FeatureDisabledError(TrueSightError):
    """对应功能已被管理员关闭。"""

    code = ErrorCode.FEATURE_DISABLED
    http_status = 403
    # 消息都是内部编写的业务原因（如「正式服务请…」），直接展示才能指导下一步。
    expose_message = True
    public_message = "该功能当前未启用。"


# ---------------------------------------------------------------------------
# 安全
# ---------------------------------------------------------------------------


class SecurityError(TrueSightError):
    """安全相关错误的基类。"""

    code = ErrorCode.INTERNAL_ERROR
    http_status = 403
    public_message = "请求被安全策略拒绝。"


class SsrfBlockedError(SecurityError):
    """目标地址命中 SSRF 防护规则。"""

    code = ErrorCode.BLOCKED_SSRF
    public_message = "目标地址不被允许访问。"


class RateLimitedError(SecurityError):
    """触发限流。"""

    code = ErrorCode.RATE_LIMITED
    http_status = 429
    retryable = True
    public_message = "请求过于频繁，请稍后再试。"


class TicketInvalidError(SecurityError):
    """票据缺失、过期或被篡改。"""

    code = ErrorCode.TICKET_INVALID
    http_status = 401
    public_message = "链接已失效，请重新获取。"


class HumanVerifyRequiredError(SecurityError):
    """需要人工点击验证。"""

    code = ErrorCode.HUMAN_VERIFY_REQUIRED
    public_message = "需要完成人工验证后继续。"


class ApiKeyInvalidError(SecurityError):
    """对外 API Key 缺失、未知或已停用。"""

    code = ErrorCode.INVALID_API_KEY
    http_status = 401
    public_message = "API Key 无效或已停用。"


class ScopeDeniedError(SecurityError):
    """API Key 有效，但没有该接口所需的作用域。"""

    code = ErrorCode.INSUFFICIENT_SCOPE
    http_status = 403
    public_message = "该 API Key 没有访问此接口的权限。"


class SecretUnavailableError(SecurityError):
    """密钥缺失或无法解密。"""

    code = ErrorCode.SECRET_UNAVAILABLE
    http_status = 500
    public_message = "服务密钥不可用，请检查本地配置。"


class AuthenticationError(SecurityError):
    """账号或密码不正确（不区分「用户不存在」与「密码错误」）。"""

    code = ErrorCode.AUTH_FAILED
    http_status = 401
    public_message = "账号或密码不正确。"


class AccountLockedError(SecurityError):
    """连续失败次数过多，账号被临时锁定。"""

    code = ErrorCode.ACCOUNT_LOCKED
    http_status = 429
    retryable = True
    public_message = "尝试次数过多，账号已临时锁定，请稍后再试。"


class ForbiddenError(SecurityError):
    """已认证，但当前角色没有该操作的权限。"""

    code = ErrorCode.FORBIDDEN
    http_status = 403
    public_message = "当前账号没有执行该操作的权限。"


class CsrfInvalidError(SecurityError):
    """写操作缺少或携带了错误的 CSRF 令牌。"""

    code = ErrorCode.CSRF_INVALID
    http_status = 403
    public_message = "请求校验失败，请刷新页面后重试。"


class TenantSuspendedError(SecurityError):
    """租户被停用（例如欠费或违规），所有成员都无法继续使用。"""

    code = ErrorCode.TENANT_SUSPENDED
    http_status = 403
    public_message = "所属组织已停用，请联系服务方。"


class QuotaExceededError(SecurityError):
    """资源配额已用完（例如受保护资产数量达到套餐上限）。"""

    code = ErrorCode.QUOTA_EXCEEDED
    http_status = 403
    public_message = "当前套餐的配额已用完，请升级套餐或联系服务方。"


# ---------------------------------------------------------------------------
# 上游依赖
# ---------------------------------------------------------------------------


class UpstreamError(TrueSightError):
    """外部依赖失败的基类，默认视为可重试。"""

    code = ErrorCode.UPSTREAM_UNAVAILABLE
    http_status = 502
    retryable = True
    public_message = "外部依赖暂时不可用，请稍后重试。"


class UpstreamRejectedError(UpstreamError):
    """上游明确拒绝（例如 4xx、额度耗尽）；重试无意义。"""

    code = ErrorCode.UPSTREAM_REJECTED
    retryable = False
    public_message = "外部依赖拒绝了本次请求。"


class CrawlDeniedError(UpstreamError):
    """robots 或站点策略拒绝抓取。"""

    code = ErrorCode.CRAWL_DENIED
    retryable = False
    public_message = "目标站点不允许自动抓取。"


class CapabilityUnavailableError(TrueSightError):
    """某项检测能力不可用，调用方应走降级路径。"""

    code = ErrorCode.CAPABILITY_UNAVAILABLE
    http_status = 503
    retryable = False
    public_message = "该检测能力当前不可用。"


class StorageError(TrueSightError):
    """持久化失败。"""

    code = ErrorCode.STORAGE_ERROR
    http_status = 500
    retryable = True
    public_message = "数据存储异常，请稍后重试。"


#: 需要公开（不做内部细节暴露）的错误类型集合，便于 API 层统一判断。
PUBLIC_ERRORS: tuple[type[TrueSightError], ...] = (
    InputError,
    SecurityError,
    NotFoundError,
    ConflictError,
    FeatureDisabledError,
    CapabilityUnavailableError,
)


def to_truesight_error(exc: BaseException) -> TrueSightError:
    """把任意异常归一为 :class:`TrueSightError`。

    已经是本体系的异常会原样返回；其余一律包装为内部错误并保留 ``__cause__``，
    避免在 API 层出现裸 ``Exception``。
    """
    if isinstance(exc, TrueSightError):
        return exc
    return TrueSightError(str(exc), cause=exc)
