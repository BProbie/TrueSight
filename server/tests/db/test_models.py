"""``app.db.models`` 的单元测试。

目标：验证表结构约束（唯一性、外键级联）、枚举往返、JSON 默认值、
以及隐私字段的存储形态。
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from app.db.enums import (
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
)
from app.db.models import (
    AbuseReportRecord,
    AuditLogRecord,
    DashboardEvent,
    Finding,
    FindingEvidence,
    ListEntry,
    LlmProviderRecord,
    ProtectedAsset,
    ReportSubmission,
    SettingRecord,
    TaskRecord,
)
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session


def _make_finding(**overrides: object) -> Finding:
    defaults: dict[str, object] = {
        "fingerprint": "fp-1",
        "domain": "fake-example.com",
        "protected_asset": "example.com",
        "source": FindingSource.DGA,
    }
    defaults.update(overrides)
    return Finding(**defaults)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 配置类表
# ---------------------------------------------------------------------------


def test_protected_asset_defaults_and_enum(session: Session) -> None:
    asset = ProtectedAsset(value="example.com", registrable_domain="example.com")
    session.add(asset)
    session.flush()

    assert asset.kind is AssetKind.DOMAIN
    assert asset.enabled is True
    assert asset.locked is True
    assert asset.brand_keywords == []
    assert asset.created_at is not None
    assert isinstance(asset.created_at, datetime)


def test_protected_asset_value_is_unique(session: Session) -> None:
    session.add(ProtectedAsset(value="dup.example"))
    session.flush()
    session.add(ProtectedAsset(value="dup.example"))
    with pytest.raises(IntegrityError):
        session.flush()


def test_list_entry_unique_per_type_kind_value(session: Session) -> None:
    session.add(
        ListEntry(list_type=ListType.BLACKLIST, kind=ListEntryKind.DOMAIN, value="evil.test")
    )
    session.flush()

    # 同 type+kind+value 重复 → 冲突
    session.add(
        ListEntry(list_type=ListType.BLACKLIST, kind=ListEntryKind.DOMAIN, value="evil.test")
    )
    with pytest.raises(IntegrityError):
        session.flush()
    session.rollback()

    # 换到白名单则允许
    session.add(
        ListEntry(list_type=ListType.WHITELIST, kind=ListEntryKind.DOMAIN, value="evil.test")
    )
    session.flush()


def test_setting_record_stores_arbitrary_json(session: Session) -> None:
    session.add(SettingRecord(key="scan.interval_seconds", value={"seconds": 3600}))
    session.add(SettingRecord(key="ui.theme", value="dark"))
    session.flush()

    row = session.get(SettingRecord, "scan.interval_seconds")
    assert row is not None
    assert row.value == {"seconds": 3600}
    assert row.scope == "basic"


def test_llm_provider_model_for_purpose_with_fallback(session: Session) -> None:
    provider = LlmProviderRecord(
        name="siliconflow",
        base_url="https://api.siliconflow.cn/v1",
        api_key_encrypted="gAAAAA-fake",
        purpose_models={
            "VISION": "Qwen/Qwen2.5-VL-7B-Instruct",
            "GENERAL": "Qwen/Qwen2.5-7B-Instruct",
        },
    )
    session.add(provider)
    session.flush()

    assert provider.model_for(LlmPurpose.VISION) == "Qwen/Qwen2.5-VL-7B-Instruct"
    # 未配置的分工回退到 GENERAL
    assert provider.model_for(LlmPurpose.SOURCE) == "Qwen/Qwen2.5-7B-Instruct"
    # 完全未配置时返回空串而不是抛错
    empty = LlmProviderRecord(name="other", base_url="http://x", purpose_models={})
    assert empty.model_for(LlmPurpose.TEXT) == ""


def test_llm_provider_name_is_unique(session: Session) -> None:
    session.add(LlmProviderRecord(name="dup", base_url="http://a"))
    session.flush()
    session.add(LlmProviderRecord(name="dup", base_url="http://b"))
    with pytest.raises(IntegrityError):
        session.flush()


# ---------------------------------------------------------------------------
# 检测类表
# ---------------------------------------------------------------------------


def test_finding_enum_round_trip(session: Session) -> None:
    finding = _make_finding(
        status=FindingStatus.PENDING_REVIEW,
        risk_level=RiskLevel.HIGH,
        intent=Intent.PHISHING,
        score=88,
    )
    session.add(finding)
    session.commit()
    session.expunge_all()

    loaded = session.execute(select(Finding)).scalar_one()
    assert loaded.status is FindingStatus.PENDING_REVIEW
    assert loaded.risk_level is RiskLevel.HIGH
    assert loaded.intent is Intent.PHISHING
    assert loaded.source is FindingSource.DGA
    assert loaded.score == 88


def test_finding_json_defaults_are_containers_not_none(session: Session) -> None:
    session.add(_make_finding())
    session.flush()
    loaded = session.execute(select(Finding)).scalar_one()
    assert loaded.score_factors == {}
    assert loaded.rationale == []
    assert loaded.whois_summary == {}
    assert loaded.dns_summary == {}
    assert loaded.report_markdown == ""


def test_finding_fingerprint_is_unique(session: Session) -> None:
    session.add(_make_finding(fingerprint="same"))
    session.flush()
    session.add(_make_finding(fingerprint="same", domain="other.com"))
    with pytest.raises(IntegrityError):
        session.flush()


def test_finding_evidence_cascade_delete(session: Session) -> None:
    finding = _make_finding()
    finding.evidences.append(
        FindingEvidence(kind=EvidenceKind.SCREENSHOT, relative_path="a/b.png", sha256="x" * 64)
    )
    finding.evidences.append(FindingEvidence(kind=EvidenceKind.WHOIS, relative_path="a/b.json"))
    session.add(finding)
    session.commit()

    finding_id = finding.id
    session.delete(finding)
    session.commit()

    remaining = (
        session.execute(select(FindingEvidence).where(FindingEvidence.finding_id == finding_id))
        .scalars()
        .all()
    )
    assert remaining == []


def test_finding_evidence_defaults(session: Session) -> None:
    finding = _make_finding()
    finding.evidences.append(FindingEvidence(kind=EvidenceKind.HTML))
    session.add(finding)
    session.flush()

    evidence = finding.evidences[0]
    assert evidence.size_bytes == 0
    assert evidence.context == {}
    assert evidence.captured_at is not None


def test_task_record_defaults_and_enum(session: Session) -> None:
    task = TaskRecord(kind=TaskKind.TYPOSQUAT_SCAN, target_value="example.com")
    session.add(task)
    session.flush()

    assert task.status is TaskStatus.PENDING
    assert task.attempts == 0
    assert task.protection_level == 2
    assert task.executed_capabilities == []
    assert task.skipped_capabilities == []
    assert task.payload == {}
    assert task.started_at is None
    assert task.error_code == ""


def test_task_can_record_degradation(session: Session) -> None:
    task = TaskRecord(
        kind=TaskKind.CONTENT_CHECK,
        status=TaskStatus.SKIPPED,
        executed_capabilities=["crawler", "text_semantic"],
        skipped_capabilities=["visual_similarity", "llm_judgement"],
        error_code="capability_unavailable",
        error_message="视觉模型未配置",
    )
    session.add(task)
    session.commit()

    loaded = session.execute(select(TaskRecord)).scalar_one()
    assert loaded.status is TaskStatus.SKIPPED
    assert loaded.skipped_capabilities == ["visual_similarity", "llm_judgement"]


# ---------------------------------------------------------------------------
# 交互类表与隐私
# ---------------------------------------------------------------------------


def test_report_submission_stores_hashed_submitter_only(session: Session) -> None:
    submission = ReportSubmission(
        target_domain="fake.example",
        target_url="https://fake.example/login",
        submitter_hash="a" * 64,
        status=SubmissionStatus.PENDING_REVIEW,
    )
    session.add(submission)
    session.commit()

    loaded = session.execute(select(ReportSubmission)).scalar_one()
    assert loaded.status is SubmissionStatus.PENDING_REVIEW
    assert loaded.submitter_hash == "a" * 64
    # 表结构中不存在任何明文 IP/邮箱列
    columns = {column.name for column in ReportSubmission.__table__.columns}
    assert "submitter_ip" not in columns
    assert "submitter_email" not in columns


def test_report_submission_finding_link_is_optional(session: Session) -> None:
    session.add(ReportSubmission(target_domain="no-finding.example"))
    session.flush()
    assert session.execute(select(ReportSubmission)).scalar_one().finding_id is None


def test_abuse_report_defaults_to_dry_run(session: Session) -> None:
    record = AbuseReportRecord(channel="cert_12377", request_body={"domain": "x.test"})
    session.add(record)
    session.flush()
    assert record.status == "dry_run"
    assert record.submitted_at is None


def test_audit_log_records_action(session: Session) -> None:
    session.add(
        AuditLogRecord(action="settings.update", target="protection_level", detail={"to": 3})
    )
    session.flush()
    row = session.execute(select(AuditLogRecord)).scalar_one()
    assert row.action == "settings.update"
    assert row.detail == {"to": 3}
    assert row.actor == "local-admin"


# ---------------------------------------------------------------------------
# 公网投影表（脱敏）
# ---------------------------------------------------------------------------


def test_dashboard_event_has_no_raw_evidence_columns(session: Session) -> None:
    session.add(
        DashboardEvent(
            domain_masked="fake-example.com",
            intent=Intent.INVESTMENT_FRAUD,
            risk_level=RiskLevel.CRITICAL,
            score=95,
            status=FindingStatus.CONFIRMED,
            country_code="SG",
        )
    )
    session.flush()
    row = session.execute(select(DashboardEvent)).scalar_one()
    assert row.risk_level is RiskLevel.CRITICAL
    assert row.metrics == {}

    # 脱敏表必须不包含原始证据/注册人字段
    lowered = {column.name.lower() for column in DashboardEvent.__table__.columns}
    for forbidden in ("registrant", "holder_email", "ip", "url", "evidence", "whois"):
        assert not any(forbidden in name for name in lowered), forbidden


# ---------------------------------------------------------------------------
# 时间戳行为
# ---------------------------------------------------------------------------


def test_timestamps_are_set_and_updated(session: Session) -> None:
    asset = ProtectedAsset(value="ts.example")
    session.add(asset)
    session.commit()

    created = asset.created_at
    assert created is not None
    assert abs(datetime.now(UTC).replace(tzinfo=None) - created) < timedelta(minutes=1)

    asset.label = "被修改"
    session.commit()
    assert asset.updated_at >= created
    assert asset.created_at == created
