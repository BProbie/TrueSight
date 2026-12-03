"""分级降级：能力矩阵、保护等级执行计划、熔断器与兜底链。

这是整份方案「分级降级」要求的唯一落点，其他模块只消费这里的能力与状态。

三层含义
--------
1. **分级**：保护等级 0-5 → 欲执行的能力集合（:data:`PROTECTION_PLAN`）。
2. **降级**：某项能力不可用时，从计划中剔除并记录原因，而不是让主链路失败。
3. **冗余**：同一语义允许多条实现路径（如"视觉比对"可先走多模态 LLM，
   再退到感知哈希），由 :func:`run_with_fallback` 依次尝试。
"""

from __future__ import annotations

import asyncio
import enum
import time
from collections import deque
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Any

from app.core.errors import (
    CapabilityUnavailableError,
    ErrorCode,
    InputError,
    TrueSightError,
    to_truesight_error,
)

# ---------------------------------------------------------------------------
# 能力与分层
# ---------------------------------------------------------------------------


class CapabilityTier(enum.IntEnum):
    """能力所属的检测层级（数字即优先级顺序）。"""

    DOMAIN = 0  # L0 域名层
    CONTENT = 1  # L1 静态内容层
    MULTIMODAL = 2  # L2 多模态层
    RESPONSE = 3  # L3 处置层


class Capability(enum.StrEnum):
    """可被独立开关与熔断的最小能力单元。"""

    # -- L0 域名层 --
    DGA_TYPOSQUAT = "dga_typosquat"
    RDAP_WHOIS = "rdap_whois"
    DNS_RESOLVE = "dns_resolve"
    THREAT_INTEL = "threat_intel"

    # -- L1 静态内容层 --
    CRAWLER = "crawler"
    TEXT_SEMANTIC = "text_semantic"
    BRAND_IDENTITY = "brand_identity"
    SSL_ICP = "ssl_icp"

    # -- L2 多模态层 --
    VISUAL_SIMILARITY = "visual_similarity"
    LLM_JUDGEMENT = "llm_judgement"
    REPORT_GENERATION = "report_generation"

    # -- L3 处置层 --
    ABUSE_CHANNEL = "abuse_channel"


#: 能力 → 中文名（界面以中文为主、英文标识为辅）。
CAPABILITY_LABELS: dict[Capability, str] = {
    Capability.DGA_TYPOSQUAT: "域名形近筛查",
    Capability.RDAP_WHOIS: "域名注册信息（RDAP/WHOIS）",
    Capability.DNS_RESOLVE: "DNS 解析",
    Capability.THREAT_INTEL: "威胁情报比对",
    Capability.CRAWLER: "页面抓取",
    Capability.TEXT_SEMANTIC: "文本语义分析",
    Capability.BRAND_IDENTITY: "品牌身份比对",
    Capability.SSL_ICP: "证书与备案核验",
    Capability.VISUAL_SIMILARITY: "视觉相似度比对",
    Capability.LLM_JUDGEMENT: "AI 研判",
    Capability.REPORT_GENERATION: "研判报告生成",
    Capability.ABUSE_CHANNEL: "对外举报通道",
}

#: 能力 → 层级。
CAPABILITY_TIER: dict[Capability, CapabilityTier] = {
    Capability.DGA_TYPOSQUAT: CapabilityTier.DOMAIN,
    Capability.RDAP_WHOIS: CapabilityTier.DOMAIN,
    Capability.DNS_RESOLVE: CapabilityTier.DOMAIN,
    Capability.THREAT_INTEL: CapabilityTier.DOMAIN,
    Capability.CRAWLER: CapabilityTier.CONTENT,
    Capability.TEXT_SEMANTIC: CapabilityTier.CONTENT,
    Capability.BRAND_IDENTITY: CapabilityTier.CONTENT,
    Capability.SSL_ICP: CapabilityTier.CONTENT,
    Capability.VISUAL_SIMILARITY: CapabilityTier.MULTIMODAL,
    Capability.LLM_JUDGEMENT: CapabilityTier.MULTIMODAL,
    Capability.REPORT_GENERATION: CapabilityTier.MULTIMODAL,
    Capability.ABUSE_CHANNEL: CapabilityTier.RESPONSE,
}

#: 保护等级 0-5 → 欲执行的能力集合。
#: 0=不处理；1=快速校验；2=性价比校验（默认）；3=严格校验；4-5=预留（4 已含处置层，5 与 4 相同）。
PROTECTION_PLAN: dict[int, tuple[Capability, ...]] = {
    0: (),
    1: (
        Capability.DGA_TYPOSQUAT,
        Capability.RDAP_WHOIS,
        Capability.DNS_RESOLVE,
    ),
    2: (
        Capability.DGA_TYPOSQUAT,
        Capability.RDAP_WHOIS,
        Capability.DNS_RESOLVE,
        Capability.THREAT_INTEL,
        Capability.CRAWLER,
        Capability.TEXT_SEMANTIC,
        Capability.SSL_ICP,
    ),
    3: (
        Capability.DGA_TYPOSQUAT,
        Capability.RDAP_WHOIS,
        Capability.DNS_RESOLVE,
        Capability.THREAT_INTEL,
        Capability.CRAWLER,
        Capability.TEXT_SEMANTIC,
        Capability.SSL_ICP,
        Capability.VISUAL_SIMILARITY,
        Capability.LLM_JUDGEMENT,
        Capability.REPORT_GENERATION,
    ),
    4: (
        Capability.DGA_TYPOSQUAT,
        Capability.RDAP_WHOIS,
        Capability.DNS_RESOLVE,
        Capability.THREAT_INTEL,
        Capability.CRAWLER,
        Capability.TEXT_SEMANTIC,
        Capability.SSL_ICP,
        Capability.VISUAL_SIMILARITY,
        Capability.LLM_JUDGEMENT,
        Capability.REPORT_GENERATION,
        Capability.ABUSE_CHANNEL,
    ),
    5: (
        Capability.DGA_TYPOSQUAT,
        Capability.RDAP_WHOIS,
        Capability.DNS_RESOLVE,
        Capability.THREAT_INTEL,
        Capability.CRAWLER,
        Capability.TEXT_SEMANTIC,
        Capability.SSL_ICP,
        Capability.VISUAL_SIMILARITY,
        Capability.LLM_JUDGEMENT,
        Capability.REPORT_GENERATION,
        Capability.ABUSE_CHANNEL,
    ),
}

#: 支持的保护等级范围。
MIN_PROTECTION_LEVEL = 0
MAX_PROTECTION_LEVEL = 5


def capabilities_for_level(level: int) -> tuple[Capability, ...]:
    """返回某保护等级应执行的能力集合。

    :raises InputError: 等级越界。
    """
    if not MIN_PROTECTION_LEVEL <= level <= MAX_PROTECTION_LEVEL:
        raise InputError(
            f"保护等级必须在 {MIN_PROTECTION_LEVEL}-{MAX_PROTECTION_LEVEL} 之间，收到 {level}",
            detail={"protection_level": level},
        )
    return PROTECTION_PLAN[level]


# ---------------------------------------------------------------------------
# 能力状态与熔断
# ---------------------------------------------------------------------------


class CapabilityState(enum.StrEnum):
    """能力当前状态。"""

    AVAILABLE = "available"  # 正常
    DEGRADED = "degraded"  # 曾失败或受限，但仍可尝试（半开/降级运行）
    UNAVAILABLE = "unavailable"  # 已熔断或被管理员关闭


#: 能力状态 → 中文名（界面主文案；英文值仍保留在 API 中作为稳定标识）。
CAPABILITY_STATE_LABELS: dict[CapabilityState, str] = {
    CapabilityState.AVAILABLE: "可用",
    CapabilityState.DEGRADED: "降级运行",
    CapabilityState.UNAVAILABLE: "不可用",
}


@dataclass
class CapabilityStatus:
    """单个能力的运行时状态。"""

    state: CapabilityState = CapabilityState.AVAILABLE
    reason: str = ""
    failures: int = 0
    opened_at: float | None = None
    manual: bool = False  # 由管理员显式开关，不参与自动恢复


@dataclass(frozen=True)
class DegradationEvent:
    """一次状态变更记录，用于可观测性与前端展示。"""

    capability: Capability
    previous: CapabilityState
    current: CapabilityState
    reason: str
    at: float


class CapabilityRegistry:
    """带熔断的能力注册表。

    规则
    ----
    * 连续失败达到 ``failure_threshold`` → 熔断（``UNAVAILABLE``）。
    * 熔断后经过 ``cooldown_seconds`` → 半开探针，允许再试一次。
    * 一次非连续失败 → ``DEGRADED``（可见但可用）。
    * 管理员显式开关（``set_available`` / ``set_unavailable``）优先于自动恢复。
    """

    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        cooldown_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        event_buffer: int = 200,
    ) -> None:
        if failure_threshold < 1:
            raise InputError("failure_threshold 必须 >= 1")
        if cooldown_seconds < 0:
            raise InputError("cooldown_seconds 必须 >= 0")
        self._threshold = failure_threshold
        self._cooldown = cooldown_seconds
        self._clock = clock
        self._status: dict[Capability, CapabilityStatus] = {
            capability: CapabilityStatus() for capability in Capability
        }
        self._events: deque[DegradationEvent] = deque(maxlen=event_buffer)

    # -- 查询 -------------------------------------------------------------

    def state_of(self, capability: Capability) -> CapabilityState:
        """返回能力状态（会顺带推进半开探针）。"""
        self._advance_half_open(capability)
        return self._status[capability].state

    def status_of(self, capability: Capability) -> CapabilityStatus:
        """返回能力状态的只读副本。"""
        self._advance_half_open(capability)
        status = self._status[capability]
        return CapabilityStatus(
            state=status.state,
            reason=status.reason,
            failures=status.failures,
            opened_at=status.opened_at,
            manual=status.manual,
        )

    def is_available(self, capability: Capability) -> bool:
        """该能力此刻是否允许被尝试。"""
        return self.state_of(capability) is not CapabilityState.UNAVAILABLE

    def snapshot(self) -> dict[Capability, CapabilityStatus]:
        """返回全部能力的状态快照（供管理后台「服务」页展示）。"""
        return {capability: self.status_of(capability) for capability in Capability}

    def events(self) -> tuple[DegradationEvent, ...]:
        """返回已记录的状态变更事件（时间升序）。"""
        return tuple(self._events)

    # -- 变更 -------------------------------------------------------------

    def mark_success(self, capability: Capability) -> None:
        """标记一次成功：清除失败计数并恢复可用。"""
        status = self._status[capability]
        status.failures = 0
        status.opened_at = None
        if status.manual and status.state is CapabilityState.UNAVAILABLE:
            return  # 管理员显式关闭的能力不因一次成功而自动开启
        self._transition(capability, CapabilityState.AVAILABLE, reason="")

    def mark_degraded(self, capability: Capability, reason: str = "") -> None:
        """标记为降级运行（仍可用，但有约束，例如抓取被限速）。"""
        self._transition(capability, CapabilityState.DEGRADED, reason=reason)

    def mark_failure(self, capability: Capability, reason: str = "") -> CapabilityState:
        """标记一次失败；达到阈值则熔断。返回变更后的状态。"""
        status = self._status[capability]
        status.failures += 1
        if status.failures >= self._threshold:
            status.opened_at = self._clock()
            self._transition(
                capability,
                CapabilityState.UNAVAILABLE,
                reason=reason or f"连续失败 {status.failures} 次",
            )
        else:
            self._transition(capability, CapabilityState.DEGRADED, reason=reason)
        return status.state

    def set_available(self, capability: Capability) -> None:
        """管理员显式开启能力。"""
        status = self._status[capability]
        status.failures = 0
        status.opened_at = None
        status.manual = False
        self._transition(capability, CapabilityState.AVAILABLE, reason="管理员开启")

    def set_unavailable(self, capability: Capability, reason: str = "管理员关闭") -> None:
        """管理员显式关闭能力。"""
        status = self._status[capability]
        status.manual = True
        status.opened_at = self._clock()
        self._transition(capability, CapabilityState.UNAVAILABLE, reason=reason)

    def reset(self, capability: Capability | None = None) -> None:
        """重置状态（测试与热重载使用）。"""
        targets = [capability] if capability is not None else list(Capability)
        for target in targets:
            self._status[target] = CapabilityStatus()

    # -- 内部 -------------------------------------------------------------

    def _advance_half_open(self, capability: Capability) -> None:
        status = self._status[capability]
        if status.state is not CapabilityState.UNAVAILABLE:
            return
        if status.manual:
            return
        if status.opened_at is None:
            return
        if self._clock() - status.opened_at >= self._cooldown:
            # 半开：允许再试一次。
            self._transition(capability, CapabilityState.DEGRADED, reason="冷却结束，半开探针")

    def _transition(self, capability: Capability, state: CapabilityState, *, reason: str) -> None:
        status = self._status[capability]
        if status.state is state and status.reason == reason:
            return
        previous = status.state
        status.state = state
        status.reason = reason
        self._events.append(
            DegradationEvent(
                capability=capability,
                previous=previous,
                current=state,
                reason=reason,
                at=self._clock(),
            )
        )


# ---------------------------------------------------------------------------
# 执行计划
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ExecutionPlan:
    """某保护等级下的实际执行计划。"""

    protection_level: int
    requested: tuple[Capability, ...]
    executable: tuple[Capability, ...]
    skipped: tuple[Capability, ...]
    reasons: tuple[str, ...] = ()

    @property
    def degraded(self) -> bool:
        """是否有能力被降级剔除。"""
        return bool(self.skipped)

    @property
    def is_noop(self) -> bool:
        """保护等级 0（不做任何处理）。"""
        return not self.requested


def build_plan(level: int, registry: CapabilityRegistry | None = None) -> ExecutionPlan:
    """根据保护等级与当前能力状态，生成执行计划。"""
    requested = capabilities_for_level(level)
    if registry is None:
        return ExecutionPlan(level, requested, requested, (), ())

    executable: list[Capability] = []
    skipped: list[Capability] = []
    reasons: list[str] = []
    for capability in requested:
        if registry.is_available(capability):
            executable.append(capability)
        else:
            status = registry.status_of(capability)
            skipped.append(capability)
            reasons.append(f"{capability.value}: {status.reason or '能力不可用'}")
    return ExecutionPlan(level, requested, tuple(executable), tuple(skipped), tuple(reasons))


# ---------------------------------------------------------------------------
# 兜底链
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FallbackOutcome[T]:
    """兜底链的执行结果。"""

    value: T | None = None
    used_step: int = -1
    attempts: int = 0
    skipped: int = 0
    errors: tuple[TrueSightError, ...] = ()

    @property
    def succeeded(self) -> bool:
        """是否有任一步骤成功。"""
        return self.used_step >= 0

    @property
    def degraded(self) -> bool:
        """成功了但并非由首选步骤完成。"""
        return self.succeeded and self.used_step > 0


async def run_with_fallback[T](
    steps: Sequence[Callable[[], Awaitable[T]]],
    *,
    capabilities: Sequence[Capability | None] | None = None,
    registry: CapabilityRegistry | None = None,
    on_failure: Callable[[int, TrueSightError], None] | None = None,
    unavailable_reason: str = "能力不可用，已跳过",
) -> FallbackOutcome[T]:
    """依次尝试多条实现路径，任一成功即返回。

    :param steps: 候选实现（按优先级排列）。
    :param capabilities: 与 ``steps`` 对齐的能力标签，用于熔断与统计。
    :param registry: 能力注册表；缺省则不做熔断判断。
    :param on_failure: 每次失败的回调（下标, 归一化错误）。
    :param unavailable_reason: 被熔断跳过时记录的错误文案。
    """
    if capabilities is not None and len(capabilities) != len(steps):
        raise InputError("capabilities 必须与 steps 等长")

    errors: list[TrueSightError] = []
    attempts = 0
    skipped = 0

    for index, step in enumerate(steps):
        capability = capabilities[index] if capabilities is not None else None

        if (
            registry is not None
            and capability is not None
            and not registry.is_available(capability)
        ):
            skipped += 1
            errors.append(
                CapabilityUnavailableError(
                    unavailable_reason, detail={"capability": capability.value}
                )
            )
            continue

        attempts += 1
        try:
            value = await step()
        except asyncio.CancelledError:
            # 取消必须原样向上传播：否则调用方的 ``asyncio.wait_for`` 超时后
            # 本协程会「吞掉取消」并继续跑后续步骤，超时保护就形同虚设。
            raise
        except BaseException as exc:
            error = to_truesight_error(exc)
            errors.append(error)
            # 「没有配置 / 未接入」是部署缺项，不是服务商故障：
            # 把它计入熔断会让「没配文本模型」显示成「AI 研判总是失败」，
            # 而且补上配置后还要等熔断冷却，属于错误归因。
            if (
                registry is not None
                and capability is not None
                and error.code is not ErrorCode.CAPABILITY_UNAVAILABLE
            ):
                registry.mark_failure(capability, reason=str(error))
            if on_failure is not None:
                on_failure(index, error)
            continue

        if registry is not None and capability is not None:
            registry.mark_success(capability)
        return FallbackOutcome(
            value=value,
            used_step=index,
            attempts=attempts,
            skipped=skipped,
            errors=tuple(errors),
        )

    return FallbackOutcome(
        value=None,
        used_step=-1,
        attempts=attempts,
        skipped=skipped,
        errors=tuple(errors),
    )


def plan_summary(plan: ExecutionPlan) -> dict[str, Any]:
    """把执行计划转成便于日志/接口输出的字典。"""
    return {
        "protection_level": plan.protection_level,
        "requested": [c.value for c in plan.requested],
        "executable": [c.value for c in plan.executable],
        "skipped": [c.value for c in plan.skipped],
        "degraded": plan.degraded,
        "reasons": list(plan.reasons),
    }


__all__ = [
    "CAPABILITY_TIER",
    "MAX_PROTECTION_LEVEL",
    "MIN_PROTECTION_LEVEL",
    "PROTECTION_PLAN",
    "Capability",
    "CapabilityRegistry",
    "CapabilityState",
    "CapabilityStatus",
    "CapabilityTier",
    "DegradationEvent",
    "ExecutionPlan",
    "FallbackOutcome",
    "build_plan",
    "capabilities_for_level",
    "plan_summary",
    "run_with_fallback",
]
