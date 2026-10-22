"""``app.services.goto`` 的单元测试。

覆盖：保护等级 → 动作的完整决策矩阵、白名单快路径、黑名单短路、
评估超时/异常的分级降级、票据签发与续行、SSRF 与开关约束。
"""

from __future__ import annotations

import asyncio

import pytest
from app.core.config import Settings
from app.core.errors import (
    ErrorCode,
    FeatureDisabledError,
    HumanVerifyRequiredError,
    InputError,
    RateLimitedError,
    SsrfBlockedError,
    TicketInvalidError,
)
from app.core.security import SecurityServices
from app.db.enums import Intent, RiskLevel
from app.engine.contracts import SiteAssessment, Verdict
from app.services.goto import (
    TIMEOUT_MARKER,
    GotoAction,
    GotoService,
    _indeterminate,
    _map_action,
)
from app.services.lists import ListSnapshot, StaticListRepository
from app.utils.ssrf import SsrfGuard

#: 测试用的固定解析结果（公网 IP），避免任何真实 DNS 查询。
FAKE_PUBLIC_IP = "93.184.216.34"


def fake_resolver(_host: str) -> tuple[str, ...]:
    return (FAKE_PUBLIC_IP,)


class ScriptedAssessor:
    """按脚本返回结论的假评估器，用于精确控制判定路径。"""

    name = "scripted"

    def __init__(
        self,
        assessment: SiteAssessment | None = None,
        *,
        delay: float = 0.0,
        error: BaseException | None = None,
    ) -> None:
        self._assessment = assessment
        self._delay = delay
        self._error = error
        self.calls: list[tuple[str, int]] = []

    async def assess(
        self, url: object, *, protection_level: int, allow_llm: bool = False
    ) -> SiteAssessment:
        host = getattr(url, "host", "")
        self.calls.append((host, protection_level))
        if self._delay:
            await asyncio.sleep(self._delay)
        if self._error is not None:
            raise self._error
        assert self._assessment is not None
        return self._assessment


def make_assessment(verdict: Verdict, *, score: int = 0) -> SiteAssessment:
    return SiteAssessment(
        domain="fake.example",
        verdict=verdict,
        score=score,
        risk_level=RiskLevel.HIGH if verdict is Verdict.DANGEROUS else RiskLevel.UNKNOWN,
        intent=Intent.PHISHING if verdict is Verdict.DANGEROUS else Intent.UNKNOWN,
        reasons=("脚本化结论",),
    )


def make_service(
    *,
    level: int = 2,
    snapshot: ListSnapshot | None = None,
    assessor: object | None = None,
    settings_overrides: dict[str, object] | None = None,
) -> GotoService:
    overrides: dict[str, object] = {"protection_level": level, "secret_key": "unit-test-key"}
    overrides.update(settings_overrides or {})
    settings = Settings(_env_file=None, **overrides)  # type: ignore[arg-type]
    security = SecurityServices.from_settings(settings)
    return GotoService(
        settings=settings,
        security=security,
        lists=StaticListRepository(snapshot),
        assessor=assessor or ScriptedAssessor(make_assessment(Verdict.SAFE)),  # type: ignore[arg-type]
        # 注入假解析器：本测试不允许任何真实网络访问。
        ssrf_guard=SsrfGuard.from_settings(settings, resolver=fake_resolver),
    )


# ---------------------------------------------------------------------------
# 开关与输入
# ---------------------------------------------------------------------------


async def test_disabled_feature_is_rejected() -> None:
    service = make_service(settings_overrides={"features": {"goto_enabled": False}})
    with pytest.raises(FeatureDisabledError):
        await service.decide(to_raw="https://example.com/")


async def test_rate_limit_is_enforced_at_service_level() -> None:
    service = make_service(settings_overrides={"abuse": {"rate_per_minute": 1, "burst": 1}})
    await service.decide(to_raw="https://example.com/", client_key="client-a")
    with pytest.raises(RateLimitedError):
        await service.decide(to_raw="https://example.com/", client_key="client-a")
    # 不同客户端互不影响
    await service.decide(to_raw="https://example.com/", client_key="client-b")


async def test_ssrf_blocked_target_is_rejected() -> None:
    service = make_service()
    with pytest.raises(SsrfBlockedError):
        await service.decide(to_raw="http://127.0.0.1/admin")


async def test_malformed_target_is_rejected() -> None:
    service = make_service()
    with pytest.raises(InputError):
        await service.decide(to_raw="javascript:alert(1)")


async def test_invalid_from_is_ignored_not_fatal() -> None:
    service = make_service()
    decision = await service.decide(to_raw="https://example.com/", from_raw=":::not a url:::")
    assert decision.action is GotoAction.ALLOW
    assert decision.source_host == ""


# ---------------------------------------------------------------------------
# 保护等级 0：完全不处理
# ---------------------------------------------------------------------------


async def test_level_zero_skips_everything() -> None:
    assessor = ScriptedAssessor(make_assessment(Verdict.DANGEROUS, score=99))
    service = make_service(level=0, assessor=assessor)

    decision = await service.decide(to_raw="https://evil.example/")

    assert decision.action is GotoAction.ALLOW
    assert decision.reason_code == "level_disabled"
    assert assessor.calls == []


# ---------------------------------------------------------------------------
# 白名单快路径 / 黑名单短路
# ---------------------------------------------------------------------------


async def test_whitelisted_target_passes_without_assessment() -> None:
    assessor = ScriptedAssessor(make_assessment(Verdict.DANGEROUS, score=99))
    service = make_service(
        level=3,
        snapshot=ListSnapshot(whitelist_domains=frozenset({"trusted.example"})),
        assessor=assessor,
    )

    decision = await service.decide(to_raw="https://sub.trusted.example/page")

    assert decision.action is GotoAction.ALLOW
    assert decision.reason_code == "whitelisted"
    assert assessor.calls == []


async def test_protected_asset_is_whitelisted() -> None:
    service = make_service(
        level=3,
        snapshot=ListSnapshot(protected_domains=frozenset({"example.com"})),
    )
    decision = await service.decide(to_raw="https://www.example.com/login")
    assert decision.action is GotoAction.ALLOW
    assert decision.reason_code == "whitelisted"


async def test_blacklist_short_circuits_assessment() -> None:
    assessor = ScriptedAssessor(make_assessment(Verdict.SAFE))
    service = make_service(
        level=2,
        snapshot=ListSnapshot(blacklist_domains=frozenset({"evil.example"})),
        assessor=assessor,
    )

    decision = await service.decide(to_raw="https://evil.example/login")

    assert decision.action is GotoAction.CONFIRM
    assert decision.reason_code == "blacklist.risk_confirm"
    assert decision.assessment is not None
    assert decision.assessment.verdict is Verdict.DANGEROUS
    assert assessor.calls == []


# ---------------------------------------------------------------------------
# 决策矩阵：SAFE
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("level", [1, 2, 3, 5])
async def test_safe_verdict_always_allows(level: int) -> None:
    service = make_service(level=level, assessor=ScriptedAssessor(make_assessment(Verdict.SAFE)))
    decision = await service.decide(to_raw="https://legit.example/")
    assert decision.action is GotoAction.ALLOW
    assert decision.ticket is None
    assert decision.passed is True
    assert decision.needs_gate is False


# ---------------------------------------------------------------------------
# 决策矩阵：可疑 / 高危
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("level", "expected"),
    [
        (1, GotoAction.ALLOW),
        (2, GotoAction.CONFIRM),
        (3, GotoAction.CONFIRM),
        (4, GotoAction.CONFIRM),
        (5, GotoAction.BLOCK),
    ],
)
async def test_medium_risk_scope_by_level(level: int, expected: GotoAction) -> None:
    """中等风险：1 级放行；2–4 级确认（次数递增）；5 级拦截。"""
    assessor = ScriptedAssessor(make_assessment(Verdict.SUSPICIOUS, score=45))
    service = make_service(level=level, assessor=assessor)

    decision = await service.decide(to_raw="https://fake.example/login")

    assert decision.action is expected
    assert assessor.calls == [("fake.example", level)]
    if expected is GotoAction.ALLOW:
        assert decision.needs_gate is False
        assert decision.ticket is None
    else:
        assert decision.needs_gate is True
        assert decision.ticket is not None


async def test_high_and_critical_risk_warns_at_level_one() -> None:
    """高危/极高：1 级只提示，不拦截；中低风险的放行不适用于这一档。"""
    assessor = ScriptedAssessor(make_assessment(Verdict.DANGEROUS, score=80))
    service = make_service(level=1, assessor=assessor)

    decision = await service.decide(to_raw="https://fake.example/login")

    assert decision.action is GotoAction.WARN
    assert decision.needs_gate is True
    assert decision.ticket is not None


async def test_confirmations_increase_with_level() -> None:
    """2/3/4 级分别需要 1/2/3 次确认；5 级不可继续。"""
    assessor = ScriptedAssessor(make_assessment(Verdict.DANGEROUS, score=80))
    expected = {2: 1, 3: 2, 4: 3, 5: 0}
    for level, count in expected.items():
        decision = await make_service(level=level, assessor=assessor).decide(
            to_raw="https://fake.example/login"
        )
        assert decision.confirmations_required == count


# ---------------------------------------------------------------------------
# 决策矩阵：评估不可用（降级）
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("level", "expected", "code_suffix"),
    [
        (1, GotoAction.WARN, "degraded_warn"),
        (2, GotoAction.CONFIRM, "degraded_confirm"),
        (3, GotoAction.BLOCK, "degraded_block"),
    ],
)
async def test_assessor_exception_degrades_by_level(
    level: int, expected: GotoAction, code_suffix: str
) -> None:
    assessor = ScriptedAssessor(error=RuntimeError("engine exploded"))
    service = make_service(level=level, assessor=assessor)

    decision = await service.decide(to_raw="https://unknown.example/")

    assert decision.action is expected
    assert decision.reason_code == f"assessment.{code_suffix}"
    assert decision.assessment is not None
    assert decision.assessment.verdict is Verdict.INDETERMINATE
    assert decision.degradable_verdict is True


async def test_assessor_timeout_degrades_by_level() -> None:
    assessor = ScriptedAssessor(make_assessment(Verdict.SAFE), delay=0.5)
    service = make_service(
        level=3,
        assessor=assessor,
        settings_overrides={
            "goto": {
                "decision_timeout_ms": 50,
                "max_redirect_hops": 3,
                "ticket_ttl_seconds": 300,
                "human_verify_from_level": 2,
            }
        },
    )

    decision = await service.decide(to_raw="https://slow.example/")

    assert decision.action is GotoAction.BLOCK
    assert decision.reason_code == "assessment.degraded_block"
    assert decision.assessment is not None
    assert decision.assessment.verdict is Verdict.INDETERMINATE
    # 降级文案必须如实说是「超时」，而不是笼统的「服务不可用」
    assert "超时" in decision.reason
    assert "超时" in decision.assessment.reasons[0]


async def test_assessor_exception_reason_names_the_cause() -> None:
    """内部异常导致的降级，文案要与「超时」「能力不可用」区分开。"""
    assessor = ScriptedAssessor(error=RuntimeError("engine exploded"))
    service = make_service(level=2, assessor=assessor)

    decision = await service.decide(to_raw="https://unknown.example/")

    assert "内部错误" in decision.reason
    assert decision.assessment is not None
    assert decision.assessment.factors["error_code"] == "internal_error"


def test_indeterminate_reason_distinguishes_the_three_causes() -> None:
    """三种归因各有专门文案：超时值得重试、能力不可用要补配置、内部错误要查日志。"""
    assert "超时" in _indeterminate("a.test", TIMEOUT_MARKER).reasons[0]
    assert "不可用" in _indeterminate("a.test", ErrorCode.CAPABILITY_UNAVAILABLE.value).reasons[0]
    assert "内部错误" in _indeterminate("a.test", ErrorCode.STORAGE_ERROR.value).reasons[0]


@pytest.mark.parametrize(
    ("level", "expected_action", "expected_suffix"),
    [
        (0, GotoAction.WARN, "降级放行"),
        (1, GotoAction.WARN, "降级放行"),
        (2, GotoAction.CONFIRM, "请确认后继续"),
        (3, GotoAction.BLOCK, "从严策略拦截"),
    ],
)
def test_map_action_carries_the_cause_and_the_level_policy(
    level: int, expected_action: GotoAction, expected_suffix: str
) -> None:
    """降级文案 = 事实（为什么没判定出来） + 策略（按等级怎么处置），两者缺一不可。"""
    cause = "判定超时：未能在时间预算内完成检测，本次未做判定。"

    action, code, reason = _map_action(Verdict.INDETERMINATE, level, cause=cause)

    assert action is expected_action
    assert code.startswith("degraded_")
    assert reason.startswith(cause)
    assert expected_suffix in reason


@pytest.mark.parametrize("level", [0, 1, 2, 3])
def test_map_action_falls_back_when_no_cause_is_given(level: int) -> None:
    """没有原因说明时也必须给出一句通顺的话，不能出现空文案或半句话。"""
    _, _, reason = _map_action(Verdict.INDETERMINATE, level)

    assert reason
    assert not reason.startswith(" ")
    assert "本次未做判定" in reason


# ---------------------------------------------------------------------------
# 票据与续行
# ---------------------------------------------------------------------------


async def test_ticket_resume_allows_after_confirmation() -> None:
    service = make_service(
        level=2,
        assessor=ScriptedAssessor(make_assessment(Verdict.DANGEROUS, score=88)),
        settings_overrides={
            "goto": {
                "decision_timeout_ms": 1200,
                "max_redirect_hops": 3,
                "ticket_ttl_seconds": 300,
                "human_verify_from_level": 3,
            }
        },
    )
    decision = await service.decide(to_raw="https://fake.example/login?x=1")
    assert decision.ticket is not None

    resumed = service.resume(ticket=decision.ticket, verified_human=False)

    assert resumed.action is GotoAction.ALLOW
    assert resumed.reason_code == "user_confirmed"
    assert resumed.target == "https://fake.example/login?x=1"


async def test_resume_requires_multiple_confirmations_at_level_three() -> None:
    """3 级必须完成 2 次确认；少一次直接拒绝。"""
    service = make_service(
        level=3,
        assessor=ScriptedAssessor(make_assessment(Verdict.DANGEROUS, score=88)),
        settings_overrides={
            "goto": {
                "decision_timeout_ms": 1200,
                "max_redirect_hops": 3,
                "ticket_ttl_seconds": 300,
                "human_verify_from_level": 3,
            }
        },
    )
    decision = await service.decide(to_raw="https://fake.example/login")
    assert decision.action is GotoAction.CONFIRM
    assert decision.confirmations_required == 2

    with pytest.raises(HumanVerifyRequiredError):
        service.resume(ticket=decision.ticket or "", verified_human=True, confirmations=1)

    resumed = service.resume(ticket=decision.ticket or "", verified_human=True, confirmations=2)
    assert resumed.action is GotoAction.ALLOW


async def test_inspect_ticket_exposes_risk_details() -> None:
    """确认页可从票据读取风险等级、分数、依据与确认次数。"""
    service = make_service(
        level=3,
        assessor=ScriptedAssessor(make_assessment(Verdict.DANGEROUS, score=88)),
    )
    decision = await service.decide(to_raw="https://fake.example/login")
    info = service.inspect_ticket(decision.ticket or "")

    assert info["risk_level"] == "high"
    assert info["score"] == 88
    assert info["reasons"] == ["脚本化结论"]
    assert info["confirmations_required"] == 2


async def test_resume_requires_human_verification_at_high_level() -> None:
    service = make_service(
        level=2,
        assessor=ScriptedAssessor(make_assessment(Verdict.DANGEROUS, score=88)),
        settings_overrides={
            "goto": {
                "decision_timeout_ms": 1200,
                "max_redirect_hops": 3,
                "ticket_ttl_seconds": 300,
                "human_verify_from_level": 2,
            }
        },
    )
    decision = await service.decide(to_raw="https://fake.example/login")
    assert decision.ticket is not None

    with pytest.raises(HumanVerifyRequiredError):
        service.resume(ticket=decision.ticket, verified_human=False)

    assert service.resume(ticket=decision.ticket, verified_human=True).action is GotoAction.ALLOW


async def test_resume_with_forged_ticket_is_rejected() -> None:
    service = make_service(level=2)
    with pytest.raises(TicketInvalidError):
        service.resume(ticket="forged.abc", verified_human=True)


async def test_blocked_decision_stays_blocked_on_resume() -> None:
    service = make_service(
        level=5,
        assessor=ScriptedAssessor(make_assessment(Verdict.DANGEROUS, score=95)),
    )
    decision = await service.decide(to_raw="https://fake.example/login")
    assert decision.action is GotoAction.BLOCK
    assert decision.ticket is not None

    resumed = service.resume(ticket=decision.ticket, verified_human=True, confirmations=5)

    assert resumed.action is GotoAction.BLOCK
    assert resumed.reason_code == "blocked"


def test_human_required_reflects_level() -> None:
    service = make_service(
        level=2,
        settings_overrides={
            "goto": {
                "decision_timeout_ms": 1200,
                "max_redirect_hops": 3,
                "ticket_ttl_seconds": 300,
                "human_verify_from_level": 2,
            }
        },
    )
    assert service.human_required() is True
    assert service.human_required(1) is False
    assert service.human_required(3) is True


async def test_human_challenge_round_trip() -> None:
    service = make_service(level=2)
    token = service.issue_human_challenge("client-abc")
    assert service.security.human.verify(token, "client-abc") is True


async def test_decision_summary_is_safe_to_expose() -> None:
    service = make_service(
        level=2, assessor=ScriptedAssessor(make_assessment(Verdict.DANGEROUS, score=88))
    )
    decision = await service.decide(to_raw="https://fake.example/login?token=secret")
    payload = decision.summary()

    assert payload["action"] == "confirm"
    assert payload["target_host"] == "fake.example"
    assert "secret" not in str(payload)
    assert payload["assessment"]["verdict"] == "dangerous"
