"""``app.core.degradation`` 的单元测试。

覆盖：保护等级→能力计划的映射、熔断状态机（含半开与人工开关）、
执行计划裁剪、兜底链的冗余与错误归一。
"""

from __future__ import annotations

import asyncio

import pytest
from app.core.degradation import (
    CAPABILITY_TIER,
    PROTECTION_PLAN,
    Capability,
    CapabilityRegistry,
    CapabilityState,
    CapabilityTier,
    build_plan,
    capabilities_for_level,
    plan_summary,
    run_with_fallback,
)
from app.core.errors import CapabilityUnavailableError, InputError, TrueSightError


class FakeClock:
    """可手动推进的单调时钟，用于确定性地测试冷却与半开。"""

    def __init__(self, now: float = 0.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture()
def registry() -> CapabilityRegistry:
    return CapabilityRegistry(failure_threshold=3, cooldown_seconds=60.0, clock=FakeClock())


# ---------------------------------------------------------------------------
# 分级：能力与保护等级
# ---------------------------------------------------------------------------


def test_every_capability_has_a_tier() -> None:
    for capability in Capability:
        assert capability in CAPABILITY_TIER


def test_tier_grouping_is_sane() -> None:
    assert CAPABILITY_TIER[Capability.DGA_TYPOSQUAT] is CapabilityTier.DOMAIN
    assert CAPABILITY_TIER[Capability.CRAWLER] is CapabilityTier.CONTENT
    assert CAPABILITY_TIER[Capability.VISUAL_SIMILARITY] is CapabilityTier.MULTIMODAL
    assert CAPABILITY_TIER[Capability.ABUSE_CHANNEL] is CapabilityTier.RESPONSE


def test_level_zero_is_noop() -> None:
    assert capabilities_for_level(0) == ()


def test_protection_plan_is_monotonically_increasing() -> None:
    for level in range(0, 5):
        lower = set(capabilities_for_level(level))
        upper = set(capabilities_for_level(level + 1))
        assert lower.issubset(upper), f"等级 {level + 1} 应包含等级 {level}"


def test_level_three_adds_multimodal_layer() -> None:
    level_two = set(capabilities_for_level(2))
    level_three = set(capabilities_for_level(3))
    assert Capability.VISUAL_SIMILARITY in level_three
    assert Capability.VISUAL_SIMILARITY not in level_two
    assert Capability.ABUSE_CHANNEL not in level_three


def test_level_four_adds_response_layer() -> None:
    assert Capability.ABUSE_CHANNEL in capabilities_for_level(4)
    assert Capability.ABUSE_CHANNEL not in capabilities_for_level(3)


def test_plan_table_covers_all_levels() -> None:
    assert set(PROTECTION_PLAN) == {0, 1, 2, 3, 4, 5}


@pytest.mark.parametrize("bad_level", [-1, 6])
def test_capabilities_for_level_rejects_out_of_range(bad_level: int) -> None:
    with pytest.raises(InputError):
        capabilities_for_level(bad_level)


# ---------------------------------------------------------------------------
# 熔断状态机
# ---------------------------------------------------------------------------


def test_new_registry_is_fully_available(registry: CapabilityRegistry) -> None:
    for capability in Capability:
        assert registry.state_of(capability) is CapabilityState.AVAILABLE
        assert registry.is_available(capability)


def test_single_failure_degrades_but_stays_available(registry: CapabilityRegistry) -> None:
    registry.mark_failure(Capability.CRAWLER, reason="timeout")
    assert registry.state_of(Capability.CRAWLER) is CapabilityState.DEGRADED
    assert registry.is_available(Capability.CRAWLER)


def test_consecutive_failures_open_the_circuit(registry: CapabilityRegistry) -> None:
    registry.mark_failure(Capability.CRAWLER)
    registry.mark_failure(Capability.CRAWLER)
    state = registry.mark_failure(Capability.CRAWLER)
    assert state is CapabilityState.UNAVAILABLE
    assert registry.is_available(Capability.CRAWLER) is False


def test_success_resets_failure_counter(registry: CapabilityRegistry) -> None:
    registry.mark_failure(Capability.CRAWLER)
    registry.mark_failure(Capability.CRAWLER)
    registry.mark_success(Capability.CRAWLER)
    assert registry.status_of(Capability.CRAWLER).failures == 0
    # 再失败两次不应熔断（计数已归零）
    registry.mark_failure(Capability.CRAWLER)
    assert registry.is_available(Capability.CRAWLER)


def test_cool_down_reopens_circuit_as_half_open() -> None:
    clock = FakeClock()
    registry = CapabilityRegistry(failure_threshold=1, cooldown_seconds=60.0, clock=clock)

    registry.mark_failure(Capability.CRAWLER)
    assert registry.is_available(Capability.CRAWLER) is False

    clock.advance(59)
    assert registry.is_available(Capability.CRAWLER) is False

    clock.advance(1)
    assert registry.is_available(Capability.CRAWLER) is True
    assert registry.state_of(Capability.CRAWLER) is CapabilityState.DEGRADED


def test_half_open_failure_reopens_circuit() -> None:
    clock = FakeClock()
    registry = CapabilityRegistry(failure_threshold=1, cooldown_seconds=30.0, clock=clock)
    registry.mark_failure(Capability.CRAWLER)
    clock.advance(30)
    assert registry.is_available(Capability.CRAWLER) is True

    registry.mark_failure(Capability.CRAWLER)
    assert registry.is_available(Capability.CRAWLER) is False
    clock.advance(29)
    assert registry.is_available(Capability.CRAWLER) is False


def test_manual_disable_survives_success_and_cooldown() -> None:
    clock = FakeClock()
    registry = CapabilityRegistry(failure_threshold=1, cooldown_seconds=10.0, clock=clock)
    registry.set_unavailable(Capability.ABUSE_CHANNEL)

    clock.advance(1000)
    assert registry.is_available(Capability.ABUSE_CHANNEL) is False

    registry.mark_success(Capability.ABUSE_CHANNEL)
    assert registry.is_available(Capability.ABUSE_CHANNEL) is False

    registry.set_available(Capability.ABUSE_CHANNEL)
    assert registry.is_available(Capability.ABUSE_CHANNEL) is True


def test_mark_degraded_records_reason(registry: CapabilityRegistry) -> None:
    registry.mark_degraded(Capability.CRAWLER, reason="被 robots 限速")
    status = registry.status_of(Capability.CRAWLER)
    assert status.state is CapabilityState.DEGRADED
    assert status.reason == "被 robots 限速"


def test_events_are_recorded_in_order(registry: CapabilityRegistry) -> None:
    registry.mark_failure(Capability.CRAWLER, reason="timeout")
    registry.mark_success(Capability.CRAWLER)
    events = registry.events()
    assert len(events) == 2
    assert events[0].capability is Capability.CRAWLER
    assert events[0].current is CapabilityState.DEGRADED
    assert events[1].current is CapabilityState.AVAILABLE


def test_snapshot_and_reset(registry: CapabilityRegistry) -> None:
    registry.set_unavailable(Capability.THREAT_INTEL)
    snapshot = registry.snapshot()
    assert snapshot[Capability.THREAT_INTEL].state is CapabilityState.UNAVAILABLE

    registry.reset()
    assert registry.state_of(Capability.THREAT_INTEL) is CapabilityState.AVAILABLE
    assert registry.status_of(Capability.THREAT_INTEL).manual is False


@pytest.mark.parametrize(("threshold", "cooldown"), [(0, 1.0), (1, -1.0)])
def test_invalid_registry_config_rejected(threshold: int, cooldown: float) -> None:
    with pytest.raises(InputError):
        CapabilityRegistry(failure_threshold=threshold, cooldown_seconds=cooldown)


# ---------------------------------------------------------------------------
# 执行计划裁剪
# ---------------------------------------------------------------------------


def test_build_plan_without_registry_returns_full_plan() -> None:
    plan = build_plan(2)
    assert plan.executable == plan.requested
    assert plan.skipped == ()
    assert plan.degraded is False
    assert plan.is_noop is False


def test_build_plan_level_zero_is_noop() -> None:
    plan = build_plan(0, CapabilityRegistry())
    assert plan.is_noop is True
    assert plan.degraded is False


def test_build_plan_removes_unavailable_capabilities(registry: CapabilityRegistry) -> None:
    registry.set_unavailable(Capability.CRAWLER, reason="抓取服务离线")
    registry.set_unavailable(Capability.LLM_JUDGEMENT, reason="未配置密钥")

    plan = build_plan(3, registry)

    assert Capability.CRAWLER not in plan.executable
    assert Capability.LLM_JUDGEMENT not in plan.executable
    assert plan.skipped == (Capability.CRAWLER, Capability.LLM_JUDGEMENT)
    assert plan.degraded is True
    assert len(plan.reasons) == 2
    assert "抓取服务离线" in plan.reasons[0]


def test_plan_summary_is_serializable(registry: CapabilityRegistry) -> None:
    registry.set_unavailable(Capability.ABUSE_CHANNEL)
    summary = plan_summary(build_plan(4, registry))
    assert summary["protection_level"] == 4
    assert isinstance(summary["requested"], list)
    assert "abuse_channel" in summary["skipped"]
    assert summary["degraded"] is True


# ---------------------------------------------------------------------------
# 兜底链
# ---------------------------------------------------------------------------


async def test_first_step_success_is_not_degraded() -> None:
    async def primary() -> str:
        return "primary"

    outcome = await run_with_fallback([primary])
    assert outcome.succeeded is True
    assert outcome.value == "primary"
    assert outcome.used_step == 0
    assert outcome.attempts == 1
    assert outcome.degraded is False
    assert outcome.errors == ()


async def test_second_step_rescues_after_first_fails(registry: CapabilityRegistry) -> None:
    async def broken() -> str:
        raise ValueError("primary exploded")

    async def backup() -> str:
        return "backup"

    failures: list[tuple[int, TrueSightError]] = []
    outcome = await run_with_fallback(
        [broken, backup],
        capabilities=[Capability.VISUAL_SIMILARITY, Capability.TEXT_SEMANTIC],
        registry=registry,
        on_failure=lambda index, err: failures.append((index, err)),
    )

    assert outcome.succeeded is True
    assert outcome.value == "backup"
    assert outcome.used_step == 1
    assert outcome.attempts == 2
    assert outcome.degraded is True
    assert len(outcome.errors) == 1
    assert isinstance(outcome.errors[0], TrueSightError)
    assert outcome.errors[0].__cause__ is not None
    assert failures and failures[0][0] == 0

    # 首选能力被记为一次失败（降级），备选能力正常
    assert registry.state_of(Capability.VISUAL_SIMILARITY) is CapabilityState.DEGRADED
    assert registry.state_of(Capability.TEXT_SEMANTIC) is CapabilityState.AVAILABLE


async def test_all_steps_failing_returns_unsuccessful_outcome() -> None:
    async def broken_a() -> str:
        raise RuntimeError("a")

    async def broken_b() -> str:
        raise RuntimeError("b")

    outcome = await run_with_fallback([broken_a, broken_b])

    assert outcome.succeeded is False
    assert outcome.used_step == -1
    assert outcome.value is None
    assert outcome.attempts == 2
    assert len(outcome.errors) == 2


async def test_legitimately_none_value_still_counts_as_success() -> None:
    async def returns_none() -> None:
        return None

    outcome = await run_with_fallback([returns_none])
    assert outcome.succeeded is True
    assert outcome.value is None


async def test_cancellation_is_not_swallowed_by_the_fallback_chain() -> None:
    """取消必须原样传播：被兜底链吞掉会让调用方的 ``wait_for`` 超时保护失效。"""
    calls = 0

    async def cancelled() -> str:
        nonlocal calls
        calls += 1
        raise asyncio.CancelledError

    async def never_reached() -> str:
        raise AssertionError("取消后不得继续尝试后续实现")

    with pytest.raises(asyncio.CancelledError):
        await run_with_fallback([cancelled, never_reached])

    assert calls == 1


async def test_unavailable_capability_is_skipped_not_attempted(
    registry: CapabilityRegistry,
) -> None:
    registry.set_unavailable(Capability.LLM_JUDGEMENT, reason="无密钥")
    calls = 0

    async def should_not_run() -> str:
        nonlocal calls
        calls += 1
        return "llm"

    async def fallback() -> str:
        return "rules"

    outcome = await run_with_fallback(
        [should_not_run, fallback],
        capabilities=[Capability.LLM_JUDGEMENT, Capability.TEXT_SEMANTIC],
        registry=registry,
    )

    assert calls == 0
    assert outcome.skipped == 1
    assert outcome.attempts == 1
    assert outcome.value == "rules"
    assert outcome.used_step == 1
    assert isinstance(outcome.errors[0], CapabilityUnavailableError)


async def test_steps_are_skipped_when_all_capabilities_unavailable(
    registry: CapabilityRegistry,
) -> None:
    registry.set_unavailable(Capability.LLM_JUDGEMENT)

    async def never() -> str:
        raise AssertionError("不应被执行")

    outcome = await run_with_fallback(
        [never],
        capabilities=[Capability.LLM_JUDGEMENT],
        registry=registry,
    )
    assert outcome.succeeded is False
    assert outcome.skipped == 1
    assert outcome.attempts == 0


async def test_missing_provider_does_not_trip_the_breaker(
    registry: CapabilityRegistry,
) -> None:
    """「没配置模型」是部署缺项，不是服务商故障；不能因此把能力标成不可用。"""

    async def no_provider() -> str:
        raise CapabilityUnavailableError("没有可用于文本研判的供应商")

    for _ in range(5):
        outcome = await run_with_fallback(
            [no_provider],
            capabilities=[Capability.LLM_JUDGEMENT],
            registry=registry,
        )
        assert outcome.succeeded is False

    assert registry.state_of(Capability.LLM_JUDGEMENT) is CapabilityState.AVAILABLE


async def test_empty_step_sequence_yields_unsuccessful_outcome() -> None:
    outcome = await run_with_fallback([])
    assert outcome.succeeded is False
    assert outcome.attempts == 0
    assert outcome.errors == ()


async def test_capabilities_length_mismatch_rejected() -> None:
    async def noop() -> None:
        return None

    with pytest.raises(InputError):
        await run_with_fallback([noop], capabilities=[])
