"""``app.services.findings`` 的单元测试。

核心契约：**同一仿冒域名无论被多少条路径发现，都汇聚成同一条记录**，
且结论 **只升不降**（低分发现不得覆盖已有的高分结论）。
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from app.core.errors import InputError
from app.db.base import utcnow
from app.db.enums import FindingSource, FindingStatus, Intent, RiskLevel
from app.db.models import DashboardEvent, Finding
from app.db.session import Database
from app.engine.contracts import SiteAssessment, Verdict
from app.services.findings import (
    REVIEW_THRESHOLD,
    FindingRecorder,
    backfill_dashboard_projection,
    default_status_for,
    fingerprint_for,
    intent_is_actionable,
    verdict_to_risk_level,
)
from sqlalchemy import delete, select


def assessment(
    verdict: Verdict = Verdict.DANGEROUS,
    *,
    score: int = 88,
    domain: str = "fake.example",
    reasons: tuple[str, ...] = ("脚本化结论",),
) -> SiteAssessment:
    return SiteAssessment(
        domain=domain,
        verdict=verdict,
        score=score,
        risk_level=RiskLevel.HIGH if verdict is Verdict.DANGEROUS else RiskLevel.MEDIUM,
        intent=Intent.PHISHING if verdict is Verdict.DANGEROUS else Intent.UNKNOWN,
        reasons=reasons,
        factors={"scripted": 1},
    )


@pytest.fixture()
def recorder(database: Database) -> FindingRecorder:
    return FindingRecorder(database)


def _rows(database: Database) -> list[Finding]:
    with database.session_scope() as session:
        rows = list(session.execute(select(Finding)).scalars())
        for row in rows:
            session.expunge(row)
        return rows


# ---------------------------------------------------------------------------
# 去重键
# ---------------------------------------------------------------------------


def test_fingerprint_is_deterministic_and_normalised() -> None:
    first = fingerprint_for("Fake.Example.")
    assert first == fingerprint_for("fake.example")
    assert first == fingerprint_for("  fake.example  ")
    assert len(first) == 64
    assert all(char in "0123456789abcdef" for char in first)


def test_fingerprint_differs_between_domains() -> None:
    assert fingerprint_for("a.example") != fingerprint_for("b.example")


def test_fingerprint_rejects_empty() -> None:
    with pytest.raises(ValueError):
        fingerprint_for("")


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0, FindingStatus.NEW),
        (59, FindingStatus.NEW),
        (60, FindingStatus.PENDING_REVIEW),
        (100, FindingStatus.PENDING_REVIEW),
    ],
)
def test_default_status_for(score: int, expected: FindingStatus) -> None:
    assert default_status_for(score) is expected
    # 阈值本身就是契约的一部分，显式钉住
    assert default_status_for(REVIEW_THRESHOLD) is FindingStatus.PENDING_REVIEW
    assert default_status_for(REVIEW_THRESHOLD - 1) is FindingStatus.NEW


# ---------------------------------------------------------------------------
# 落库
# ---------------------------------------------------------------------------


def test_upsert_creates_a_new_finding(recorder: FindingRecorder, database: Database) -> None:
    finding = recorder.upsert(
        domain="fake.example",
        url="https://fake.example/login",
        source=FindingSource.DGA,
        assessment=assessment(),
        protected_asset="example.com",
    )

    assert finding.id is not None
    assert finding.status is FindingStatus.PENDING_REVIEW
    assert finding.score == 88
    assert finding.rationale == ["脚本化结论"]
    assert finding.first_seen_at == finding.last_seen_at

    rows = _rows(database)
    assert len(rows) == 1


def test_upsert_syncs_dashboard_projection(recorder: FindingRecorder, database: Database) -> None:
    """命中写入时同步脱敏投影；重扫更新同一条投影而不是追加。"""
    first = recorder.upsert(
        domain="deep.fake.example",
        url="https://deep.fake.example/login",
        source=FindingSource.DGA,
        assessment=assessment(score=70),
    )
    with database.session_scope() as session:
        events = list(session.execute(select(DashboardEvent)).scalars())
        assert len(events) == 1
        event = events[0]
        assert event.fingerprint == first.fingerprint
        assert event.domain_masked == "fake.example"
        assert event.score == 70
        assert event.status is first.status
        assert event.occurred_at == first.first_seen_at

    recorder.upsert(
        domain="deep.fake.example",
        url="https://deep.fake.example/login",
        source=None,
        assessment=assessment(score=95),
    )
    with database.session_scope() as session:
        events = list(session.execute(select(DashboardEvent)).scalars())
        assert len(events) == 1
        assert events[0].score == 95
        # 趋势按首次发现时间，而不是最近一次重扫时间。
        assert events[0].occurred_at == first.first_seen_at


def test_backfill_dashboard_projection_is_idempotent(
    recorder: FindingRecorder, database: Database
) -> None:
    """升级前的历史命中在启动时补投影，重复执行不会追加。"""
    recorder.upsert(
        domain="legacy.example",
        url="https://legacy.example/",
        source=FindingSource.DGA,
        assessment=assessment(score=80),
    )
    with database.session_scope() as session:
        session.execute(delete(DashboardEvent))

    assert backfill_dashboard_projection(database) == 1
    assert backfill_dashboard_projection(database) == 0
    with database.session_scope() as session:
        assert len(list(session.execute(select(DashboardEvent)).scalars())) == 1


def test_upsert_merges_multiple_sources_into_one_row(
    recorder: FindingRecorder, database: Database
) -> None:
    recorder.upsert(
        domain="fake.example",
        url="https://fake.example/a",
        source=FindingSource.DGA,
        assessment=assessment(score=70),
    )
    recorder.upsert(
        domain="fake.example",
        url="https://fake.example/b",
        source=FindingSource.REPORT,
        assessment=assessment(score=75),
    )

    rows = _rows(database)
    assert len(rows) == 1
    assert rows[0].score == 75
    assert rows[0].url == "https://fake.example/b"


def test_upsert_never_downgrades_the_score(recorder: FindingRecorder, database: Database) -> None:
    """低分发现不得覆盖已有的高分结论。"""
    recorder.upsert(
        domain="fake.example",
        url="https://fake.example/a",
        source=FindingSource.DGA,
        assessment=assessment(score=95),
    )
    recorder.upsert(
        domain="fake.example",
        url="https://fake.example/b",
        source=FindingSource.REPORT,
        assessment=assessment(score=20, reasons=("弱信号",)),
    )

    row = _rows(database)[0]
    assert row.score == 95
    assert row.rationale == ["脚本化结论"]


def test_upsert_updates_last_seen_without_touching_first_seen(
    recorder: FindingRecorder, database: Database
) -> None:
    base = utcnow()
    first = recorder.upsert(
        domain="fake.example",
        url="https://fake.example/a",
        source=FindingSource.DGA,
        assessment=assessment(),
        now=base,
    )
    later = recorder.upsert(
        domain="fake.example",
        url="https://fake.example/b",
        source=FindingSource.REPORT,
        assessment=assessment(),
        now=base + timedelta(hours=3),
    )

    assert first.first_seen_at == later.first_seen_at == base
    assert later.last_seen_at == base + timedelta(hours=3)


def test_upsert_promotes_dismissed_finding_back_to_review(
    recorder: FindingRecorder, database: Database
) -> None:
    recorder.upsert(
        domain="fake.example",
        url="https://fake.example/a",
        source=FindingSource.DGA,
        assessment=assessment(score=10),
    )
    with recorder._database.session_scope() as session:
        row = session.execute(select(Finding)).scalar_one()
        row.status = FindingStatus.DISMISSED

    recorder.upsert(
        domain="fake.example",
        url="https://fake.example/b",
        source=FindingSource.REPORT,
        assessment=assessment(score=90),
    )

    assert _rows(database)[0].status is FindingStatus.PENDING_REVIEW


def test_upsert_does_not_downgrade_confirmed_status(
    recorder: FindingRecorder, database: Database
) -> None:
    recorder.upsert(
        domain="fake.example",
        url="https://fake.example/a",
        source=FindingSource.DGA,
        assessment=assessment(score=90),
    )
    with recorder._database.session_scope() as session:
        row = session.execute(select(Finding)).scalar_one()
        row.status = FindingStatus.CONFIRMED

    recorder.upsert(
        domain="fake.example",
        url="https://fake.example/b",
        source=FindingSource.REPORT,
        assessment=assessment(score=95),
    )

    assert _rows(database)[0].status is FindingStatus.CONFIRMED


def test_upsert_keeps_existing_url_when_new_one_is_empty(
    recorder: FindingRecorder, database: Database
) -> None:
    recorder.upsert(
        domain="fake.example",
        url="https://fake.example/a",
        source=FindingSource.DGA,
        assessment=assessment(),
    )
    recorder.upsert(
        domain="fake.example",
        url="",
        source=FindingSource.INTEL,
        assessment=assessment(score=90),
    )
    assert _rows(database)[0].url == "https://fake.example/a"


def test_upsert_fills_protected_asset_when_provided_later(
    recorder: FindingRecorder, database: Database
) -> None:
    recorder.upsert(
        domain="fake.example",
        url="https://fake.example/a",
        source=FindingSource.GOTO,
        assessment=assessment(),
    )
    recorder.upsert(
        domain="fake.example",
        url="https://fake.example/a",
        source=FindingSource.DGA,
        assessment=assessment(),
        protected_asset="example.com",
    )
    assert _rows(database)[0].protected_asset == "example.com"


def test_upsert_requires_a_source_for_new_findings(
    recorder: FindingRecorder, database: Database
) -> None:
    """来源只在新建时生效；新建却不说来源属于调用方错误，必须显式报错。"""
    with pytest.raises(InputError):
        recorder.upsert(
            domain="fake.example",
            url="https://fake.example/login",
            source=None,
            assessment=assessment(),
        )
    assert _rows(database) == []


def test_upsert_keeps_the_original_source_when_none_is_given(
    recorder: FindingRecorder, database: Database
) -> None:
    """后台重扫沿用首次来源，避免「谁先发现」被永久改写。"""
    recorder.upsert(
        domain="fake.example",
        url="https://fake.example/a",
        source=FindingSource.REPORT,
        assessment=assessment(),
    )
    recorder.upsert(
        domain="fake.example",
        url="https://fake.example/b",
        source=None,
        assessment=assessment(score=90),
    )

    row = _rows(database)[0]
    assert row.source is FindingSource.REPORT
    assert row.score == 90


def test_list_recent_returns_newest_first(recorder: FindingRecorder) -> None:
    base = utcnow()
    for index, domain in enumerate(["old.example", "mid.example", "new.example"]):
        recorder.upsert(
            domain=domain,
            url=f"https://{domain}/",
            source=FindingSource.DGA,
            assessment=assessment(domain=domain),
            now=base + timedelta(hours=index),
        )

    recent = recorder.list_recent(limit=2)
    assert [item.domain for item in recent] == ["new.example", "mid.example"]


def test_list_recent_respects_limit(recorder: FindingRecorder) -> None:
    for index in range(5):
        recorder.upsert(
            domain=f"fake{index}.example",
            url=f"https://fake{index}.example/",
            source=FindingSource.DGA,
            assessment=assessment(domain=f"fake{index}.example"),
        )
    assert len(recorder.list_recent(limit=3)) == 3


# ---------------------------------------------------------------------------
# 映射辅助
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("verdict", "expected"),
    [
        (Verdict.DANGEROUS, RiskLevel.HIGH),
        (Verdict.SUSPICIOUS, RiskLevel.MEDIUM),
        (Verdict.SAFE, RiskLevel.UNKNOWN),
        (Verdict.INDETERMINATE, RiskLevel.UNKNOWN),
    ],
)
def test_verdict_to_risk_level(verdict: Verdict, expected: RiskLevel) -> None:
    assert verdict_to_risk_level(verdict) is expected


@pytest.mark.parametrize(
    ("intent", "expected"),
    [
        (Intent.PHISHING, True),
        (Intent.INVESTMENT_FRAUD, True),
        (Intent.BRAND_INFRINGEMENT, True),
        (Intent.UNKNOWN, False),
    ],
)
def test_intent_is_actionable(intent: Intent, expected: bool) -> None:
    assert intent_is_actionable(intent) is expected
