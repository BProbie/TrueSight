"""``/api/v1/report`` 与 ``/api/v1/dashboard`` 的接口层测试。"""

from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta

from app.core.config import AbuseSettings, Settings
from app.db.base import utcnow
from app.db.enums import FindingSource, FindingStatus, Intent, RiskLevel
from app.db.models import DashboardEvent, Finding, ReportSubmission
from app.engine.contracts import Verdict
from fastapi.testclient import TestClient
from sqlalchemy import select
from tests.api.conftest import ScriptedAssessor

# ---------------------------------------------------------------------------
# 举报接口
# ---------------------------------------------------------------------------


def test_report_without_target_redirects_to_report_page(seeded_client: TestClient) -> None:
    response = seeded_client.get("/api/v1/report", follow_redirects=False)
    assert response.status_code == 302
    assert response.headers["location"] == "http://127.0.0.1:8000/report"


def test_report_confirmable_target_goes_to_manual_review(seeded_client: TestClient) -> None:
    response = seeded_client.get("/api/v1/report?format=json&target=https://suspect.test/login")
    assert response.status_code == 200
    payload = response.json()

    assert payload["status"] == "pending_review"
    assert payload["target_domain"] == "suspect.test"
    assert payload["finding_id"] is None
    assert payload["description"]


def test_report_dangerous_target_is_auto_verified_and_records_finding(
    build_client: Callable[..., TestClient],
) -> None:
    assessor = ScriptedAssessor(Verdict.DANGEROUS, score=92)
    with build_client(assessor=assessor, seed=True) as client:
        response = client.get("/api/v1/report?format=json&target=https://fake.test/login")
        assert response.status_code == 200
        payload = response.json()

        assert payload["status"] == "auto_verified"
        assert payload["finding_id"] is not None

        context = client.app.state.context  # type: ignore[attr-defined]
        with context.database.session_scope() as session:
            finding = session.execute(select(Finding)).scalar_one()
            assert finding.source is FindingSource.REPORT
            assert finding.score == 92
            assert finding.status is FindingStatus.PENDING_REVIEW


def test_report_of_protected_asset_is_rejected(seeded_client: TestClient) -> None:
    response = seeded_client.get("/api/v1/report?format=json&target=https://www.example.com/login")
    payload = response.json()
    assert payload["status"] == "rejected"
    assert "白名单" in payload["reason"] or "受保护" in payload["reason"]


def test_duplicate_report_is_deduplicated(seeded_client: TestClient) -> None:
    first = seeded_client.get("/api/v1/report?format=json&target=https://dup.test/x").json()
    second = seeded_client.get("/api/v1/report?format=json&target=https://dup.test/y").json()

    assert first["status"] == "pending_review"
    assert second["status"] == "duplicate"
    assert second["duplicate_of"] == first["submission_id"]


def test_report_submission_stores_no_plaintext_submitter(seeded_client: TestClient) -> None:
    seeded_client.get("/api/v1/report?format=json&target=https://privacy.test/x")

    context = seeded_client.app.state.context  # type: ignore[attr-defined]
    with context.database.session_scope() as session:
        submission = session.execute(select(ReportSubmission)).scalar_one()
        assert len(submission.submitter_hash) == 64
        assert "testclient" not in submission.submitter_hash


def test_report_rejects_ssrf_target(seeded_client: TestClient) -> None:
    response = seeded_client.get("/api/v1/report?format=json&target=http://169.254.169.254/")
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "blocked_ssrf"


def test_report_requires_human_token_at_high_protection(
    build_client: Callable[..., TestClient], settings: Settings
) -> None:
    strict = settings.model_copy(update={"protection_level": 3})
    with build_client(settings_override=strict, seed=True) as client:
        response = client.get("/api/v1/report?format=json&target=https://strict.test/login")

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "human_verify_required"


def test_standing_ticket_bypasses_report_human_verification(
    build_client: Callable[..., TestClient], settings: Settings
) -> None:
    """常驻票据必须启用且完全一致才生效；错误票据仍被拒绝。"""
    strict = settings.model_copy(
        update={
            "protection_level": 3,
            "report": settings.report.model_copy(
                update={
                    "standing_ticket_enabled": True,
                    "standing_ticket": "unit-standing-ticket",
                }
            ),
        }
    )
    with build_client(settings_override=strict, seed=True) as client:
        accepted = client.get(
            "/api/v1/report?format=json"
            "&target=https://standing.test/login&human=unit-standing-ticket"
        )
        rejected = client.get(
            "/api/v1/report?format=json&target=https://wrong.test/login&human=wrong-ticket"
        )

    assert accepted.status_code == 200
    assert accepted.json()["status"] == "pending_review"
    assert rejected.status_code == 403


def test_standing_ticket_is_ignored_when_disabled(
    build_client: Callable[..., TestClient], settings: Settings
) -> None:
    strict = settings.model_copy(
        update={
            "protection_level": 3,
            "report": settings.report.model_copy(
                update={
                    "standing_ticket_enabled": False,
                    "standing_ticket": "unit-standing-ticket",
                }
            ),
        }
    )
    with build_client(settings_override=strict, seed=True) as client:
        response = client.get(
            "/api/v1/report?format=json"
            "&target=https://disabled.test/login&human=unit-standing-ticket"
        )

    assert response.status_code == 403


def test_report_disabled_returns_feature_disabled(
    build_client: Callable[..., TestClient], settings: Settings
) -> None:
    disabled = settings.model_copy(
        update={"features": settings.features.model_copy(update={"report_enabled": False})}
    )
    with build_client(settings_override=disabled) as client:
        response = client.get("/api/v1/report?format=json&target=https://x.test/")
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "feature_disabled"


def test_report_rate_limited(build_client: Callable[..., TestClient], settings: Settings) -> None:
    tight = settings.model_copy(update={"abuse": AbuseSettings(rate_per_minute=1, burst=1)})
    with build_client(seed=True, settings_override=tight) as client:
        client.get("/api/v1/report?format=json&target=https://a.test/x")
        second = client.get("/api/v1/report?format=json&target=https://b.test/x")
    assert second.status_code == 429


def test_report_requires_human_verification_at_high_level(
    build_client: Callable[..., TestClient], settings: Settings
) -> None:
    strict = settings.model_copy(update={"protection_level": 3})
    with build_client(seed=True, settings_override=strict) as client:
        response = client.get("/api/v1/report?format=json&target=https://x.test/")
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "human_verify_required"


# ---------------------------------------------------------------------------
# 看板接口
# ---------------------------------------------------------------------------


def _seed_events(context: object, count: int = 3) -> None:
    with context.database.session_scope() as session:  # type: ignore[attr-defined]
        for index in range(count):
            session.add(
                DashboardEvent(
                    domain_masked=f"fake-{index}.test",
                    intent=Intent.PHISHING if index % 2 == 0 else Intent.INVESTMENT_FRAUD,
                    risk_level=RiskLevel.HIGH if index % 2 == 0 else RiskLevel.CRITICAL,
                    score=70 + index,
                    status=FindingStatus.CONFIRMED,
                    country_code="SG" if index == 0 else "GB",
                    occurred_at=utcnow() - timedelta(days=index),
                )
            )


def test_dashboard_is_empty_without_projection_data(seeded_client: TestClient) -> None:
    response = seeded_client.get("/api/v1/dashboard")
    assert response.status_code == 200
    payload = response.json()
    assert payload["total"] == 0
    assert payload["by_risk"] == []
    assert payload["meta"]["desensitized"] is True


def test_dashboard_aggregates_projection_rows(
    build_client: Callable[..., TestClient],
) -> None:
    with build_client(seed=True) as client:
        _seed_events(client.app.state.context)  # type: ignore[attr-defined]
        response = client.get("/api/v1/dashboard?days=30")

    assert response.status_code == 200
    payload = response.json()

    assert payload["total"] == 3
    assert payload["average_score"] > 0

    risk_counts = {item["key"]: item["count"] for item in payload["by_risk"]}
    # key 使用枚举的稳定机器值（小写）
    assert risk_counts.get("high") == 2
    assert risk_counts.get("critical") == 1

    intent_labels = {item["label"] for item in payload["by_intent"]}
    assert intent_labels == {"钓鱼诈骗型", "投资诈骗型"}

    country_counts = {item["key"]: item["count"] for item in payload["by_country"]}
    assert country_counts == {"SG": 1, "GB": 2}

    assert len(payload["trend"]) == 3


def test_dashboard_excludes_rows_outside_window(
    build_client: Callable[..., TestClient],
) -> None:
    with build_client(seed=True) as client:
        context = client.app.state.context  # type: ignore[attr-defined]
        _seed_events(context, count=1)
        with context.database.session_scope() as session:
            session.add(
                DashboardEvent(
                    domain_masked="old.test",
                    occurred_at=utcnow() - timedelta(days=200),
                    score=50,
                )
            )
        response = client.get("/api/v1/dashboard?days=30")

    assert response.json()["total"] == 1


def test_dashboard_rejects_out_of_range_window(seeded_client: TestClient) -> None:
    assert seeded_client.get("/api/v1/dashboard?days=0").status_code == 422
    assert seeded_client.get("/api/v1/dashboard?days=400").status_code == 422


def test_dashboard_payload_contains_no_urls_or_raw_evidence(
    build_client: Callable[..., TestClient],
) -> None:
    with build_client(seed=True) as client:
        _seed_events(client.app.state.context)  # type: ignore[attr-defined]
        body = client.get("/api/v1/dashboard").text

    for forbidden in ("http://", "https://", "registrant", "whois", "evidence"):
        assert forbidden not in body


# ---------------------------------------------------------------------------
# 健康检查
# ---------------------------------------------------------------------------


def test_healthz_reports_mode_and_level(seeded_client: TestClient) -> None:
    response = seeded_client.get("/healthz")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["mode"] == "local"
    assert payload["protection_level"] == 2
    assert payload["version"] == "1.1.1"
