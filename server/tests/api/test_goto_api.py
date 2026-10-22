"""``/api/v1/goto`` 的接口层测试。

关注点：HTTP 语义（302 / JSON / 400 / 403 / 429）、票据流程、以及
「判定结果与保护等级一致」这一端到端契约。
"""

from __future__ import annotations

from collections.abc import Callable

from app.core.config import Settings
from app.core.security import SecurityServices
from app.engine.contracts import Verdict
from fastapi.testclient import TestClient
from tests.api.conftest import ScriptedAssessor


def _gate_ticket(location: str) -> str:
    assert "/gate?ticket=" in location
    return location.split("/gate?ticket=", 1)[1]


# ---------------------------------------------------------------------------
# 输入校验
# ---------------------------------------------------------------------------


def test_missing_to_returns_machine_readable_error(seeded_client: TestClient) -> None:
    response = seeded_client.get("/api/v1/goto?format=json")
    assert response.status_code == 400
    body = response.json()["error"]
    assert body["code"] == "missing_parameter"


def test_ssrf_target_is_rejected(seeded_client: TestClient) -> None:
    response = seeded_client.get("/api/v1/goto?format=json&to=http://127.0.0.1/admin")
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "blocked_ssrf"
    # 公网文案不得回显内网地址
    assert "127.0.0.1" not in response.json()["error"]["message"]


def test_malformed_target_is_rejected(seeded_client: TestClient) -> None:
    response = seeded_client.get("/api/v1/goto?format=json&to=javascript:alert(1)")
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_input"


# ---------------------------------------------------------------------------
# 放行路径
# ---------------------------------------------------------------------------


def test_allowed_target_redirects_with_302(seeded_client: TestClient) -> None:
    response = seeded_client.get("/api/v1/goto?to=https://legit.test/page", follow_redirects=False)
    assert response.status_code == 302
    assert response.headers["location"] == "https://legit.test/page"


def test_allowed_target_json_form(seeded_client: TestClient) -> None:
    response = seeded_client.get("/api/v1/goto?format=json&to=https://legit.test/page")
    assert response.status_code == 200
    payload = response.json()
    assert payload["action"] == "allow"
    assert payload["needs_gate"] is False
    assert payload["ticket"] is None


def test_whitelisted_target_passes_without_assessment(
    build_client: Callable[..., TestClient],
) -> None:
    assessor = ScriptedAssessor(Verdict.DANGEROUS, score=99)
    with build_client(assessor=assessor, seed=True) as client:
        response = client.get("/api/v1/goto?format=json&to=https://sub.trusted.test/x")
    assert response.json()["action"] == "allow"
    assert response.json()["reason_code"] == "whitelisted"
    assert assessor.calls == []


# ---------------------------------------------------------------------------
# 风险路径与保护等级
# ---------------------------------------------------------------------------


def test_blacklisted_target_requires_confirmation_at_level_two(
    seeded_client: TestClient,
) -> None:
    response = seeded_client.get("/api/v1/goto?format=json&to=https://evil.test/login")
    payload = response.json()
    assert payload["action"] == "confirm"
    assert payload["needs_gate"] is True
    assert payload["ticket"]
    assert payload["reason_code"] == "blacklist.risk_confirm"


def test_blacklisted_target_requires_multiple_confirmations_at_level_three(
    build_client: Callable[..., TestClient], settings: Settings
) -> None:
    strict = settings.model_copy(update={"protection_level": 3})
    with build_client(seed=True, settings_override=strict) as client:
        response = client.get("/api/v1/goto?format=json&to=https://evil.test/login")
    payload = response.json()
    assert payload["action"] == "confirm"
    assert payload["risk_level"] == "critical"
    assert payload["confirmations_required"] == 2


def test_blacklisted_target_is_blocked_at_level_five(
    build_client: Callable[..., TestClient], settings: Settings
) -> None:
    strict = settings.model_copy(update={"protection_level": 5})
    with build_client(seed=True, settings_override=strict) as client:
        response = client.get("/api/v1/goto?format=json&to=https://evil.test/login")
    assert response.json()["action"] == "block"
    assert response.json()["confirmations_required"] == 0


def test_high_risk_warns_at_level_one(
    build_client: Callable[..., TestClient], settings: Settings
) -> None:
    relaxed = settings.model_copy(update={"protection_level": 1})
    assessor = ScriptedAssessor(Verdict.DANGEROUS, score=70)
    with build_client(assessor=assessor, settings_override=relaxed, seed=True) as client:
        response = client.get("/api/v1/goto?format=json&to=https://maybe.test/")
    assert response.json()["action"] == "warn"


def test_medium_risk_is_allowed_at_level_one(
    build_client: Callable[..., TestClient], settings: Settings
) -> None:
    """1 级只处理高危及以上；中等风险直接放行。"""
    relaxed = settings.model_copy(update={"protection_level": 1})
    assessor = ScriptedAssessor(Verdict.SUSPICIOUS, score=45)
    with build_client(assessor=assessor, settings_override=relaxed, seed=True) as client:
        response = client.get("/api/v1/goto?format=json&to=https://medium.test/")
    payload = response.json()
    assert payload["action"] == "allow"
    assert payload["reason_code"] == "assessment.risk_below_threshold"


def test_gate_redirect_carries_ticket(seeded_client: TestClient) -> None:
    response = seeded_client.get("/api/v1/goto?to=https://evil.test/login", follow_redirects=False)
    assert response.status_code == 302
    location = response.headers["location"]
    assert location.startswith("http://127.0.0.1:8000/gate?ticket=")
    assert _gate_ticket(location)


def test_assessor_failure_degrades_instead_of_failing(
    build_client: Callable[..., TestClient],
    settings: Settings,
) -> None:
    class BrokenAssessor:
        name = "broken"

        async def assess(
            self, url: object, *, protection_level: int, allow_llm: bool = False
        ) -> object:
            raise RuntimeError("engine down")

    relaxed = settings.model_copy(update={"protection_level": 1})
    with build_client(assessor=BrokenAssessor(), settings_override=relaxed, seed=True) as client:
        response = client.get("/api/v1/goto?format=json&to=https://unknown.test/")
    payload = response.json()
    assert response.status_code == 200
    assert payload["action"] == "warn"
    assert payload["reason_code"] == "assessment.degraded_warn"


# ---------------------------------------------------------------------------
# 确认续行
# ---------------------------------------------------------------------------


def test_confirm_flow_allows_after_user_confirmation(seeded_client: TestClient) -> None:
    decision = seeded_client.get("/api/v1/goto?format=json&to=https://evil.test/login").json()
    ticket = decision["ticket"]

    confirmed = seeded_client.post("/api/v1/goto/confirm", json={"ticket": ticket})
    assert confirmed.status_code == 200
    payload = confirmed.json()
    assert payload["allowed"] is True
    assert payload["target"] == "https://evil.test/login"


def test_confirm_accepts_human_challenge(seeded_client: TestClient) -> None:
    challenge = seeded_client.get("/api/v1/goto/challenge").json()["challenge"]
    decision = seeded_client.get("/api/v1/goto?format=json&to=https://evil.test/login").json()

    confirmed = seeded_client.post(
        "/api/v1/goto/confirm",
        json={"ticket": decision["ticket"], "human_token": challenge},
    )
    assert confirmed.status_code == 200
    assert confirmed.json()["allowed"] is True


def test_confirm_rejects_human_challenge_from_another_subject(
    build_client: Callable[..., TestClient], settings: Settings
) -> None:
    """把人工验证阈值调到 2，验证「他人挑战票据不可复用」。"""
    strict = settings.model_copy(
        update={
            "protection_level": 2,
            "goto": settings.goto.model_copy(update={"human_verify_from_level": 2}),
        }
    )
    with build_client(seed=True, settings_override=strict) as client:
        context = client.app.state.context  # type: ignore[attr-defined]
        foreign = context.security.human.issue("someone-else")
        decision = client.get("/api/v1/goto?format=json&to=https://evil.test/login").json()
        assert decision["action"] == "confirm"

        response = client.post(
            "/api/v1/goto/confirm",
            json={"ticket": decision["ticket"], "human_token": foreign},
        )
    # 未通过人机验证 → 该保护等级要求人工验证 → 403
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "human_verify_required"


def test_level_three_requires_two_confirmations(
    build_client: Callable[..., TestClient], settings: Settings
) -> None:
    strict = settings.model_copy(update={"protection_level": 3})
    with build_client(seed=True, settings_override=strict) as client:
        challenge = client.get("/api/v1/goto/challenge").json()["challenge"]
        decision = client.get("/api/v1/goto?format=json&to=https://evil.test/login").json()
        assert decision["action"] == "confirm"
        assert decision["confirmations_required"] == 2

        too_few = client.post(
            "/api/v1/goto/confirm",
            json={
                "ticket": decision["ticket"],
                "human_token": challenge,
                "confirmations": 1,
            },
        )
        enough = client.post(
            "/api/v1/goto/confirm",
            json={
                "ticket": decision["ticket"],
                "human_token": challenge,
                "confirmations": 2,
            },
        )
    assert too_few.status_code == 403
    assert too_few.json()["error"]["code"] == "human_verify_required"
    assert enough.status_code == 200
    assert enough.json()["allowed"] is True


def test_level_five_block_cannot_be_bypassed(
    build_client: Callable[..., TestClient], settings: Settings
) -> None:
    strict = settings.model_copy(update={"protection_level": 5})
    with build_client(seed=True, settings_override=strict) as client:
        challenge = client.get("/api/v1/goto/challenge").json()["challenge"]
        decision = client.get("/api/v1/goto?format=json&to=https://evil.test/login").json()
        assert decision["action"] == "block"
        response = client.post(
            "/api/v1/goto/confirm",
            json={
                "ticket": decision["ticket"],
                "human_token": challenge,
                "confirmations": 5,
            },
        )
    assert response.status_code == 200
    assert response.json()["allowed"] is False


def test_inspect_ticket_returns_risk_details(
    build_client: Callable[..., TestClient], settings: Settings
) -> None:
    """确认页只凭票据即可拿到风险等级、分数、依据与确认次数。"""
    strict = settings.model_copy(update={"protection_level": 3})
    assessor = ScriptedAssessor(Verdict.DANGEROUS, score=88)
    with build_client(assessor=assessor, seed=True, settings_override=strict) as client:
        decision = client.get("/api/v1/goto?format=json&to=https://fake.test/").json()
        response = client.get("/api/v1/goto/inspect", params={"ticket": decision["ticket"]})
    assert response.status_code == 200
    payload = response.json()
    assert payload["risk_level"] == "high"
    assert payload["score"] == 88
    assert payload["reasons"]
    assert payload["confirmations_required"] == 2


def test_inspect_rejects_forged_ticket(seeded_client: TestClient) -> None:
    response = seeded_client.get("/api/v1/goto/inspect", params={"ticket": "forged.sig"})
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "ticket_invalid"


def test_confirm_rejects_forged_ticket(seeded_client: TestClient) -> None:
    response = seeded_client.post("/api/v1/goto/confirm", json={"ticket": "forged.sig"})
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "ticket_invalid"


def test_confirm_rejects_missing_ticket_field(seeded_client: TestClient) -> None:
    response = seeded_client.post("/api/v1/goto/confirm", json={})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_input"


# ---------------------------------------------------------------------------
# 开关与限流
# ---------------------------------------------------------------------------


def test_disabled_goto_returns_feature_disabled(
    build_client: Callable[..., TestClient], settings: Settings
) -> None:
    disabled = settings.model_copy(
        update={"features": settings.features.model_copy(update={"goto_enabled": False})}
    )
    with build_client(settings_override=disabled) as client:
        response = client.get("/api/v1/goto?format=json&to=https://legit.test/")
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "feature_disabled"


def test_rate_limit_returns_429_with_retry_after(
    build_client: Callable[..., TestClient], settings: Settings
) -> None:
    from app.core.config import AbuseSettings

    tight = settings.model_copy(update={"abuse": AbuseSettings(rate_per_minute=1, burst=1)})
    with build_client(seed=True, settings_override=tight) as client:
        first = client.get("/api/v1/goto?format=json&to=https://evil.test/a")
        second = client.get("/api/v1/goto?format=json&to=https://evil.test/b")

    assert first.status_code in (200, 302)
    assert second.status_code == 429
    assert second.json()["error"]["code"] == "rate_limited"
    assert "Retry-After" in second.headers


def test_client_key_never_contains_raw_ip(seeded_client: TestClient) -> None:
    context = seeded_client.app.state.context  # type: ignore[attr-defined]
    security: SecurityServices = context.security
    key = security.client_key("203.0.113.9", "ua", "/api/v1/goto")
    assert "203.0.113.9" not in key
