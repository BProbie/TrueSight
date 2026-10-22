"""``/api/v1/goto`` 的判定服务 —— 整个旁路组件的核心。

流程（与方案 §3④ 一一对应）
----------------------------
1. 开关检查：接口被关闭时直接拒绝。
2. 保护等级 0：不做任何处理，直接放行。
3. 规范化 ``to`` 并做 SSRF 裁决（协议 / 端口 / 网段 / DNS 重绑定）。
4. 白名单快路径：``to`` 命中白名单（含受保护资产）→ 直接放行。
5. 黑名单短路：命中即高危，无需调用评估器。
6. 调用评估器（带超时）；失败则降级为 ``INDETERMINATE``。
7. 按「风险等级 × 保护等级」把结论映射为动作：

   ============  =============  ==========  ==========  ==========  ==========
   风险 \\ 等级    1             2           3           4           5
   ============  =============  ==========  ==========  ==========  ==========
   中等           放行           明细+确认1   明细+确认2   明细+确认3   直接拦截
   高危 / 极高    提示后可继续    明细+确认1   明细+确认2   明细+确认3   直接拦截
   低 / 未知      放行           放行        放行        放行        放行
   无法判定       提示后可继续    明细+确认    直接拦截     直接拦截     直接拦截
   ============  =============  ==========  ==========  ==========  ==========

8. 需要用户确认时签发票据（防篡改、防重放），由前端「风险中间页」渲染。
"""

from __future__ import annotations

import asyncio
import enum
import logging
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol

from app.core.config import Settings
from app.core.errors import (
    ErrorCode,
    FeatureDisabledError,
    HumanVerifyRequiredError,
    InputError,
    TrueSightError,
    to_truesight_error,
)
from app.core.logging import get_logger, log_event
from app.core.security import SecurityServices
from app.db.enums import Intent, RiskLevel
from app.engine.contracts import SiteAssessment, SiteAssessor, Verdict
from app.services.lists import ListSnapshot
from app.utils.ssrf import SsrfGuard
from app.utils.urls import UrlInfo, normalize_url

logger = get_logger(__name__)

#: 票据类型：``goto`` 确认票据。
TICKET_KIND = "goto"

#: 黑名单命中的固定评分（与 L0 兜底评估器保持一致）。
BLACKLIST_SCORE = 90

#: 「判定未能完成」的内部归因标记（只出现在 ``factors`` 与降级文案里，不占错误码）。
TIMEOUT_MARKER = "timeout"

#: 风险等级的强弱顺序（用于「中等及以上」这类比较）。
RISK_ORDER: tuple[RiskLevel, ...] = (
    RiskLevel.UNKNOWN,
    RiskLevel.LOW,
    RiskLevel.MEDIUM,
    RiskLevel.HIGH,
    RiskLevel.CRITICAL,
)

#: 各保护等级触发「风险提示/确认/拦截」的最低风险等级。
#:
#: 标定依据（产品口径）：
#: * 1 级只提示高危及以上，中低风险直接放行（避免过度打扰）；
#: * 2–5 级从「中等」开始纳入风险处理；
#: * 5 级直接拦截，4 级仍需多次确认。
RISK_THRESHOLD_BY_LEVEL: dict[int, RiskLevel] = {
    0: RiskLevel.UNKNOWN,
    1: RiskLevel.HIGH,
    2: RiskLevel.MEDIUM,
    3: RiskLevel.MEDIUM,
    4: RiskLevel.MEDIUM,
    5: RiskLevel.MEDIUM,
}

#: 各保护等级在确认页需要点击的次数；5 级不可前往。
CONFIRMATIONS_BY_LEVEL: dict[int, int] = {1: 1, 2: 1, 3: 2, 4: 3}

#: 确认页最多展示的风险依据条数（票据里也会同步存一份）。
MAX_TICKET_REASONS = 3
MAX_TICKET_REASON_CHARS = 160


class GotoAction(enum.StrEnum):
    """判定动作。"""

    ALLOW = "allow"  # 直接放行
    WARN = "warn"  # 提示风险，用户可继续（1 级）
    CONFIRM = "confirm"  # 风险明细 + 1/2/3 次确认（2–4 级）
    BLOCK = "block"  # 直接打回（5 级，含「无法判定」从严路径）


@dataclass(frozen=True, slots=True)
class GotoDecision:
    """一次跳转判定结果。"""

    action: GotoAction
    level: int
    target: str
    target_host: str
    reason_code: str
    reason: str
    source_host: str = ""
    assessment: SiteAssessment | None = None
    ticket: str | None = None
    #: 本次评估的风险等级；没有评估结果时为 ``unknown``。
    risk_level: RiskLevel = RiskLevel.UNKNOWN
    #: 确认页需要点击的次数；0 表示不需要确认（放行或直接拦截）。
    confirmations_required: int = 0

    @property
    def passed(self) -> bool:
        """是否直接放行。"""
        return self.action is GotoAction.ALLOW

    @property
    def needs_gate(self) -> bool:
        """是否需要经过前端「风险中间页」。"""
        return self.action is not GotoAction.ALLOW

    @property
    def degradable_verdict(self) -> bool:
        return self.assessment is not None and self.assessment.verdict is Verdict.INDETERMINATE

    def summary(self) -> dict[str, Any]:
        """供 API 返回的脱敏摘要。"""
        payload: dict[str, Any] = {
            "action": self.action.value,
            "level": self.level,
            "target_host": self.target_host,
            "source_host": self.source_host,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "risk_level": self.risk_level.value,
            "confirmations_required": self.confirmations_required,
        }
        if self.assessment is not None:
            payload["assessment"] = self.assessment.summary()
        return payload


class SnapshotProvider(Protocol):
    def snapshot(self, *, force_refresh: bool = False) -> ListSnapshot: ...


class GotoService:
    """跳转判定编排。"""

    def __init__(
        self,
        *,
        settings: Settings,
        security: SecurityServices,
        lists: SnapshotProvider,
        assessor: SiteAssessor,
        ssrf_guard: SsrfGuard | None = None,
    ) -> None:
        self._settings = settings
        self._security = security
        self._lists = lists
        self._assessor = assessor
        self._ssrf = ssrf_guard or SsrfGuard.from_settings(settings)

    # -- 对外 -------------------------------------------------------------

    @property
    def security(self) -> SecurityServices:
        """安全组件（供上层签发/校验人机验证票据）。"""
        return self._security

    @property
    def ssrf_guard(self) -> SsrfGuard:
        return self._ssrf

    async def decide(
        self,
        *,
        to_raw: str,
        from_raw: str | None = None,
        client_key: str = "",
    ) -> GotoDecision:
        """给出跳转判定。

        :param to_raw: 目标地址（必填）。
        :param from_raw: 来源地址（选填，非法时忽略）。
        :param client_key: 限流/日志用的客户端指纹（不得含明文 IP）。
        """
        if not self._settings.features.goto_enabled:
            raise FeatureDisabledError("中转接口当前未启用")

        # 限流：goto 是暴露在公网的高频入口，必须先挡住恶意并发。
        self._security.rate_limiter.check(f"goto:{client_key}")

        target = self._normalize_target(to_raw)
        source_host = self._optional_source_host(from_raw)
        level = self._settings.protection_level

        # 1) 保护等级 0：不做任何处理。
        if level == 0:
            return self._decision(
                action=GotoAction.ALLOW,
                level=level,
                target=target,
                source_host=source_host,
                reason_code="level_disabled",
                reason="保护等级为 0，不做任何校验。",
            )

        snapshot = self._lists.snapshot()

        # 2) 白名单快路径。
        if snapshot.is_whitelisted(target.host):
            return self._decision(
                action=GotoAction.ALLOW,
                level=level,
                target=target,
                source_host=source_host,
                reason_code="whitelisted",
                reason="目标命中白名单（含受保护资产），直接放行。",
            )

        # 3) 黑名单短路。
        if snapshot.is_blacklisted(target.host):
            assessment = _blacklist_assessment(target.host)
            return self._apply_assessment(target, source_host, level, assessment, "blacklist")

        # 4) 正式评估（可能降级）。
        assessment = await self._assess(target, level)
        decision = self._apply_assessment(target, source_host, level, assessment, "assessment")
        log_event(
            logger,
            _log_level(decision),
            "goto 判定完成",
            target_host=target.host,
            action=decision.action.value,
            reason_code=decision.reason_code,
            client_key=client_key,
        )
        return decision

    def resume(self, *, ticket: str, verified_human: bool, confirmations: int = 1) -> GotoDecision:
        """用户在前端「风险中间页」确认后继续。

        :param ticket: 由 :meth:`decide` 签发的票据。
        :param verified_human: 是否已通过人工点击验证。
        :param confirmations: 前端已完成的确认次数（3/4 级要求多次）。
        :raises TicketInvalidError: 票据无效或过期。
        :raises HumanVerifyRequiredError: 确认次数不足或该等级要求人工验证。
        """
        payload = self._security.tickets.verify(ticket, expected_kind=TICKET_KIND)
        level = int(payload.data.get("lv", self._settings.protection_level))
        action = GotoAction(str(payload.data.get("a", GotoAction.WARN.value)))
        target_url = str(payload.data.get("to", ""))
        source_host = str(payload.data.get("fh", ""))
        required = int(payload.data.get("cr", 1))

        if action is GotoAction.BLOCK:
            return GotoDecision(
                action=GotoAction.BLOCK,
                level=level,
                target=target_url,
                target_host=str(payload.data.get("th", "")),
                reason_code="blocked",
                reason="该目标被判定为高风险，已拦截。",
                source_host=source_host,
                risk_level=_risk_from_payload(payload.data),
            )

        if confirmations < required:
            raise HumanVerifyRequiredError(
                f"需要完成 {required} 次风险确认后才能继续",
                detail={"required": required, "received": confirmations},
            )

        if level >= self._settings.goto.human_verify_from_level and not verified_human:
            raise HumanVerifyRequiredError("该保护等级要求完成人工验证后继续")

        return GotoDecision(
            action=GotoAction.ALLOW,
            level=level,
            target=target_url,
            target_host=str(payload.data.get("th", "")),
            reason_code="user_confirmed",
            reason="用户已确认风险，允许继续访问。",
            source_host=source_host,
            risk_level=_risk_from_payload(payload.data),
        )

    def inspect_ticket(self, ticket: str) -> dict[str, object]:
        """返回票据里的风险明细（供确认页展示，不重新评估）。"""
        payload = self._security.tickets.verify(ticket, expected_kind=TICKET_KIND)
        data = payload.data
        reasons = data.get("rs", [])
        return {
            "level": int(data.get("lv", 0)),
            "action": str(data.get("a", GotoAction.WARN.value)),
            "target_host": str(data.get("th", "")),
            "verdict": str(data.get("v", "")),
            "risk_level": str(data.get("rl", RiskLevel.UNKNOWN.value)),
            "score": int(data.get("sc", 0)),
            "reasons": [str(item) for item in reasons] if isinstance(reasons, list) else [],
            "confirmations_required": int(data.get("cr", 1)),
        }

    def issue_human_challenge(self, subject: str) -> str:
        """签发人机验证挑战票据。"""
        return self._security.human.issue(subject)

    def human_required(self, level: int | None = None) -> bool:
        """该等级是否需要人工点击验证。"""
        effective = self._settings.protection_level if level is None else level
        return effective >= self._settings.goto.human_verify_from_level

    # -- 内部 -------------------------------------------------------------

    def _normalize_target(self, raw: str) -> UrlInfo:
        try:
            target = normalize_url(raw)
        except InputError:
            raise
        self._ssrf.assert_allowed(target)
        return target

    def _optional_source_host(self, raw: str | None) -> str:
        if not raw or not raw.strip():
            return ""
        try:
            return normalize_url(raw).host
        except TrueSightError as exc:
            log_event(logger, logging.WARNING, "来源地址非法，已忽略", reason=exc.code.value)
            return ""

    async def _assess(self, target: UrlInfo, level: int) -> SiteAssessment:
        timeout = self._settings.goto.decision_timeout_ms / 1000.0
        try:
            return await asyncio.wait_for(
                self._assessor.assess(target, protection_level=level),
                timeout=timeout,
            )
        except TimeoutError:
            log_event(logger, logging.WARNING, "评估超时，进入降级路径", target_host=target.host)
            return _indeterminate(target.host, TIMEOUT_MARKER)
        except Exception as exc:
            error = to_truesight_error(exc)
            log_event(
                logger,
                logging.ERROR,
                "评估失败，进入降级路径",
                target_host=target.host,
                error_code=error.code.value,
            )
            return _indeterminate(target.host, error.code.value)

    def _apply_assessment(
        self,
        target: UrlInfo,
        source_host: str,
        level: int,
        assessment: SiteAssessment,
        origin: str,
    ) -> GotoDecision:
        action, reason_code, reason = _map_action(
            assessment.verdict,
            level,
            risk_level=assessment.risk_level,
            cause=assessment.reasons[0] if assessment.reasons else "",
        )
        confirmations = 0
        if action is GotoAction.WARN:
            confirmations = CONFIRMATIONS_BY_LEVEL.get(1, 1)
        elif action is GotoAction.CONFIRM:
            confirmations = CONFIRMATIONS_BY_LEVEL.get(level, 1)
        decision = self._decision(
            action=action,
            level=level,
            target=target,
            source_host=source_host,
            reason_code=f"{origin}.{reason_code}",
            reason=reason,
            assessment=assessment,
            confirmations=confirmations,
        )
        return decision

    def _decision(
        self,
        *,
        action: GotoAction,
        level: int,
        target: UrlInfo,
        source_host: str,
        reason_code: str,
        reason: str,
        assessment: SiteAssessment | None = None,
        confirmations: int = 0,
    ) -> GotoDecision:
        ticket: str | None = None
        risk_level = assessment.risk_level if assessment else RiskLevel.UNKNOWN
        if action is not GotoAction.ALLOW:
            ticket = self._security.tickets.issue(
                TICKET_KIND,
                {
                    "to": target.full_url,
                    "th": target.host,
                    "fh": source_host,
                    "lv": level,
                    "v": assessment.verdict.value if assessment else "",
                    "a": action.value,
                    "rl": risk_level.value,
                    "sc": assessment.score if assessment else 0,
                    "rs": _ticket_reasons(assessment),
                    "cr": confirmations,
                },
            )
        return GotoDecision(
            action=action,
            level=level,
            target=target.full_url,
            target_host=target.host,
            reason_code=reason_code,
            reason=reason,
            source_host=source_host,
            assessment=assessment,
            ticket=ticket,
            risk_level=risk_level,
            confirmations_required=confirmations,
        )


# ---------------------------------------------------------------------------
# 纯函数：便于单测与复用
# ---------------------------------------------------------------------------


def _map_action(
    verdict: Verdict,
    level: int,
    *,
    risk_level: RiskLevel = RiskLevel.UNKNOWN,
    cause: str = "",
) -> tuple[GotoAction, str, str]:
    """把结论、风险等级与保护等级映射为动作、原因码与文案。

    ``cause`` 是「为什么没判定出来」的如实说明（超时 / 能力不可用 / 内部异常）。
    三者的运维含义完全不同 —— 超时值得重试、能力不可用要补配置、内部异常要查日志；
    糊成一句「服务暂不可用」等于把可诊断信息丢掉。

    风险处理范围（产品口径）：

    * 1 级：仅高危及以上提示，中低风险放行；
    * 2–5 级：中等及以上进入风险处理；
    * 2 级确认 1 次，3 级 2 次，4 级 3 次，5 级不可前往。
    """
    if verdict is Verdict.INDETERMINATE:
        reason = cause or "检测未能完成，本次未做判定。"
        if level <= 1:
            return GotoAction.WARN, "degraded_warn", f"{reason}已按保护等级降级放行（仅记录）。"
        if level == 2:
            return GotoAction.CONFIRM, "degraded_confirm", f"{reason}请确认后继续。"
        return GotoAction.BLOCK, "degraded_block", f"{reason}已按从严策略拦截。"

    effective_risk = _effective_risk(verdict, risk_level)
    threshold = RISK_THRESHOLD_BY_LEVEL.get(level, RiskLevel.MEDIUM)
    if not _risk_at_least(effective_risk, threshold):
        return (
            GotoAction.ALLOW,
            "risk_below_threshold",
            "风险等级未达到当前保护等级的处理范围，放行。",
        )

    if level <= 1:
        return GotoAction.WARN, "risk_warn", "发现仿冒风险，请谨慎前往。"
    if level == 2:
        return GotoAction.CONFIRM, "risk_confirm", "发现仿冒风险，请查看明细后确认。"
    if level == 3:
        return GotoAction.CONFIRM, "risk_confirm", "发现仿冒风险，请查看明细并完成 2 次确认后继续。"
    if level == 4:
        return (
            GotoAction.CONFIRM,
            "risk_confirm",
            "该目标风险较高，请查看明细并完成 3 次确认后继续。",
        )
    return GotoAction.BLOCK, "risk_block", "该目标存在风险，已按当前保护等级直接拦截。"


def _effective_risk(verdict: Verdict, risk_level: RiskLevel) -> RiskLevel:
    """评估结果未带风险等级时，用结论推断一个保守等级。

    真实的引擎会同时给出两者；测试或外部评估器可能只给结论，
    此时不能把 ``DANGEROUS`` 当成 ``unknown`` 而放行。
    """
    if risk_level is not RiskLevel.UNKNOWN:
        return risk_level
    if verdict is Verdict.DANGEROUS:
        return RiskLevel.HIGH
    if verdict is Verdict.SUSPICIOUS:
        return RiskLevel.MEDIUM
    return RiskLevel.UNKNOWN


def _risk_at_least(value: RiskLevel, threshold: RiskLevel) -> bool:
    """风险等级是否达到阈值（按 ``RISK_ORDER`` 比较）。"""
    try:
        return RISK_ORDER.index(value) >= RISK_ORDER.index(threshold)
    except ValueError:  # pragma: no cover - 枚举成员固定，防御性兜底
        return False


def _ticket_reasons(assessment: SiteAssessment | None) -> list[str]:
    """票据里携带的风险依据：最多 3 条、每条截断，避免 URL 过长。"""
    if assessment is None:
        return []
    return [reason[:MAX_TICKET_REASON_CHARS] for reason in assessment.reasons[:MAX_TICKET_REASONS]]


def _risk_from_payload(data: Mapping[str, object]) -> RiskLevel:
    """从票据载荷还原风险等级；未知值回退 ``unknown``。"""
    raw = str(data.get("rl", RiskLevel.UNKNOWN.value))
    try:
        return RiskLevel(raw)
    except ValueError:
        return RiskLevel.UNKNOWN


def _blacklist_assessment(host: str) -> SiteAssessment:
    return SiteAssessment(
        domain=host,
        verdict=Verdict.DANGEROUS,
        score=BLACKLIST_SCORE,
        risk_level=RiskLevel.CRITICAL,
        intent=Intent.UNKNOWN,
        reasons=("目标命中本地黑名单。",),
        factors={"blacklist_hit": True},
    )


def _indeterminate(host: str, error_code: str) -> SiteAssessment:
    """构造「未能完成判定」的结论（原因如实写在 ``reasons`` 与 ``factors`` 里）。"""
    return SiteAssessment(
        domain=host,
        verdict=Verdict.INDETERMINATE,
        reasons=(_indeterminate_reason(error_code),),
        factors={"error_code": error_code},
    )


def _indeterminate_reason(error_code: str) -> str:
    """把「为什么没能判定出来」翻译成人话（面向用户与运维同一句）。"""
    if error_code == TIMEOUT_MARKER:
        return "判定超时：未能在时间预算内完成检测，本次未做判定。"
    if error_code == ErrorCode.CAPABILITY_UNAVAILABLE.value:
        return "检测能力当前不可用（未配置或被熔断），本次未做判定。"
    return "检测未能完成（可能为内部错误），本次未做判定。"


def _log_level(decision: GotoDecision) -> int:
    """按动作选择日志级别，避免把正常放行也打成警告。"""
    if decision.action is GotoAction.BLOCK:
        return logging.ERROR
    if decision.needs_gate:
        return logging.WARNING
    return logging.INFO
