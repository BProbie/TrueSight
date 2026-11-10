"""对外开放情报服务（``app.services.intel``）的单元测试。

核心契约
--------
1. **密钥只出现一次**：创建客户端时返回明文，之后任何查询都只有前缀与哈希。
2. **作用域隔离**：只有被授予 ``intel.confirmed`` / ``intel.processed`` 的客户端能取对应 feed。
3. **分页稳定**：游标基于 ``(last_seen_at, id)``，翻页不重不漏。
4. **最小披露**：不返回租户、举报人、备注、证据路径或内部自增 id。
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from app.core.config import Settings
from app.core.errors import InputError, RateLimitedError, ScopeDeniedError, SecurityError
from app.db.base import utcnow
from app.db.enums import FindingSource, FindingStatus, Intent, RiskLevel
from app.db.models import Finding, FindingEvidence
from app.db.session import Database
from app.engine.contracts import SiteAssessment, Verdict
from app.services.findings import FindingRecorder
from app.services.intel import INTEL_SCOPES, IntelService
from sqlalchemy import select


def make_settings() -> Settings:
    return Settings(_env_file=None, secret_key="unit-test-intel-key")  # type: ignore[arg-type]


def make_service(database: Database) -> IntelService:
    return IntelService(database=database, settings=make_settings())


def add_finding(
    database: Database,
    *,
    domain: str,
    status: FindingStatus = FindingStatus.CONFIRMED,
    processed: bool = False,
    seen_at: object | None = None,
) -> int:
    finding = FindingRecorder(database).upsert(
        domain=domain,
        url=f"https://{domain}/login",
        source=FindingSource.REPORT,
        assessment=SiteAssessment(
            domain=domain,
            verdict=Verdict.DANGEROUS,
            score=88,
            risk_level=RiskLevel.HIGH,
            intent=Intent.PHISHING,
            reasons=("页面存在仿冒登录表单",),
        ),
        protected_asset="example.com",
    )
    with database.session_scope() as session:
        row = session.get(Finding, finding.id)
        assert row is not None
        row.status = status
        row.reviewed_at = utcnow()
        if seen_at is not None:
            row.last_seen_at = seen_at  # type: ignore[assignment]
        if processed:
            row.processed_at = utcnow()
            row.processed_by = "operator"
            row.processing_state = "processed"
            row.processing_trace = {
                "finding_id": finding.id,
                "degraded": False,
                "skipped": [],
                "notes": [],
                "abuse": {"status": "dry_run"},
            }
    return finding.id


def create_client(service: IntelService, **overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "name": "监管机构 A",
        "scopes": list(INTEL_SCOPES),
        "rate_limit_per_minute": 60,
    }
    payload.update(overrides)
    return service.create_client(**payload)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 客户端与密钥
# ---------------------------------------------------------------------------


def test_create_client_returns_the_key_only_once(database: Database) -> None:
    service = make_service(database)

    created = create_client(service)

    raw = str(created["api_key"])
    assert raw.startswith("ts_")
    assert created["key_prefix"] == raw[:10]
    assert "key_hash" not in created

    listed = service.list_clients()
    assert len(listed) == 1
    assert listed[0]["name"] == "监管机构 A"
    assert listed[0]["key_prefix"] == raw[:10]
    assert "api_key" not in listed[0]
    assert "key_hash" not in listed[0]

    with database.session_scope() as session:
        from app.db.models import ApiClient

        row = session.execute(select(ApiClient)).scalar_one()
        assert row.key_hash != raw
        assert raw not in row.key_hash


def test_client_name_must_be_unique(database: Database) -> None:
    service = make_service(database)
    create_client(service)

    with pytest.raises(InputError):
        create_client(service)


def test_create_client_validates_scope_and_rate(database: Database) -> None:
    service = make_service(database)

    with pytest.raises(InputError):
        create_client(service, scopes=["intel.nope"])
    with pytest.raises(InputError):
        create_client(service, scopes=[])
    with pytest.raises(InputError):
        create_client(service, rate_limit_per_minute=0)


def test_authenticate_rejects_unknown_and_disabled_clients(database: Database) -> None:
    service = make_service(database)
    created = create_client(service)
    raw = str(created["api_key"])
    client_id = int(created["id"])

    with pytest.raises(SecurityError):
        service.authenticate("ts_not-a-real-key", "intel.confirmed")
    with pytest.raises(SecurityError):
        service.authenticate("", "intel.confirmed")

    service.disable_client(client_id)
    with pytest.raises(SecurityError):
        service.authenticate(raw, "intel.confirmed")


def test_authenticate_enforces_scope(database: Database) -> None:
    service = make_service(database)
    created = create_client(service, scopes=["intel.confirmed"])
    raw = str(created["api_key"])

    principal = service.authenticate(raw, "intel.confirmed")
    assert principal.scopes == ("intel.confirmed",)

    with pytest.raises(ScopeDeniedError):
        service.authenticate(raw, "intel.processed")


def test_authenticate_enforces_rate_limit(database: Database) -> None:
    service = make_service(database)
    created = create_client(service, rate_limit_per_minute=1)
    raw = str(created["api_key"])

    service.authenticate(raw, "intel.confirmed")
    with pytest.raises(RateLimitedError):
        service.authenticate(raw, "intel.confirmed")


# ---------------------------------------------------------------------------
# feed
# ---------------------------------------------------------------------------


def test_confirmed_and_processed_feeds_are_disjoint(database: Database) -> None:
    service = make_service(database)
    created = create_client(service)
    raw = str(created["api_key"])
    principal = service.authenticate(raw, "intel.confirmed")

    add_finding(database, domain="confirmed.example")
    add_finding(database, domain="processed.example", processed=True)
    add_finding(database, domain="pending.example", status=FindingStatus.PENDING_REVIEW)

    confirmed = service.fetch("confirmed", limit=10, cursor=None, since=None, principal=principal)
    processed = service.fetch("processed", limit=10, cursor=None, since=None, principal=principal)

    assert [item["domain"] for item in confirmed["items"]] == ["confirmed.example"]
    assert [item["domain"] for item in processed["items"]] == ["processed.example"]
    assert confirmed["schema_version"] == "1.0"
    assert confirmed["feed"] == "confirmed"
    assert processed["feed"] == "processed"


def test_confirmed_feed_can_include_processed(database: Database) -> None:
    service = make_service(database)
    principal = service.authenticate(str(create_client(service)["api_key"]), "intel.confirmed")
    add_finding(database, domain="confirmed.example")
    add_finding(database, domain="processed.example", processed=True)

    page = service.fetch(
        "confirmed",
        limit=10,
        cursor=None,
        since=None,
        principal=principal,
        include_processed=True,
    )

    assert {item["domain"] for item in page["items"]} == {
        "confirmed.example",
        "processed.example",
    }


def test_feed_pagination_does_not_repeat_or_skip(database: Database) -> None:
    service = make_service(database)
    principal = service.authenticate(str(create_client(service)["api_key"]), "intel.confirmed")
    base = utcnow()
    for index in range(5):
        add_finding(
            database,
            domain=f"case{index}.example",
            seen_at=base - timedelta(minutes=index),
        )

    first = service.fetch("confirmed", limit=2, cursor=None, since=None, principal=principal)
    second = service.fetch(
        "confirmed",
        limit=2,
        cursor=str(first["pagination"]["next_cursor"]),
        since=None,
        principal=principal,
    )
    third = service.fetch(
        "confirmed",
        limit=2,
        cursor=str(second["pagination"]["next_cursor"]),
        since=None,
        principal=principal,
    )

    domains = [item["domain"] for page in (first, second, third) for item in page["items"]]
    assert len(domains) == len(set(domains)) == 5
    assert domains == [f"case{index}.example" for index in range(5)]
    assert third["pagination"]["next_cursor"] is None


def test_feed_since_filter(database: Database) -> None:
    service = make_service(database)
    principal = service.authenticate(str(create_client(service)["api_key"]), "intel.confirmed")
    now = utcnow()
    add_finding(database, domain="old.example", seen_at=now - timedelta(days=2))
    add_finding(database, domain="new.example", seen_at=now)

    page = service.fetch(
        "confirmed",
        limit=10,
        cursor=None,
        since=(now - timedelta(days=1)).isoformat() + "Z",
        principal=principal,
    )

    assert [item["domain"] for item in page["items"]] == ["new.example"]


def test_feed_item_is_minimal_and_has_a_stable_public_id(database: Database) -> None:
    service = make_service(database)
    principal = service.authenticate(str(create_client(service)["api_key"]), "intel.confirmed")
    finding_id = add_finding(database, domain="stable.example")
    with database.session_scope() as session:
        session.add(
            FindingEvidence(
                finding_id=finding_id,
                kind="html",
                relative_path="stable/page.html",
                sha256="a" * 64,
                size_bytes=10,
            )
        )

    first = service.fetch("confirmed", limit=1, cursor=None, since=None, principal=principal)
    second = service.fetch("confirmed", limit=1, cursor=None, since=None, principal=principal)

    item = first["items"][0]
    assert item["public_id"] == second["items"][0]["public_id"]
    assert item["public_id"].startswith("f_")
    assert item["evidence_digest"].startswith("sha256:")
    forbidden = {
        "id",
        "fingerprint",
        "tenant_id",
        "submitter_hash",
        "note",
        "processing_trace",
        "report_markdown",
        "evidence_path",
    }
    assert forbidden.isdisjoint(item)


def test_feed_rejects_unknown_feed(database: Database) -> None:
    service = make_service(database)
    principal = service.authenticate(str(create_client(service)["api_key"]), "intel.confirmed")

    with pytest.raises(InputError):
        service.fetch("nope", limit=10, cursor=None, since=None, principal=principal)


def test_list_and_disable_clients(database: Database) -> None:
    service = make_service(database)
    created = create_client(service)

    service.disable_client(int(created["id"]))

    listed = service.list_clients()
    assert listed[0]["enabled"] is False
