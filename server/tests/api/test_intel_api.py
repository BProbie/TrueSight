"""对外开放情报 API 的端到端测试。

覆盖：API Key 鉴权、作用域、分页、ETag/304、审计，以及管理后台的客户端管理。
所有测试离线运行，不访问真实网络。
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from app.core.config import Settings
from app.db.enums import FindingSource, Intent, RiskLevel
from app.engine.contracts import SiteAssessment, Verdict
from app.services.intel import INTEL_SCOPES
from fastapi.testclient import TestClient


def local_settings(tmp_path: Path) -> Settings:
    return Settings(
        _env_file=None,
        secret_key="unit-test-master-key",
        data_dir=tmp_path,
        frontend_dir=tmp_path,
        database_url="sqlite+pysqlite:///:memory:",
    )


@pytest.fixture()
def intel_client(tmp_path: Path, build_client: Callable[..., TestClient]) -> Iterator[TestClient]:
    with build_client(settings_override=local_settings(tmp_path)) as client:
        yield client


def _context(client: TestClient) -> Any:
    return client.app.state.context


def _seed_confirmed(client: TestClient, *, domain: str = "phish.example") -> int:
    finding = _context(client).findings.upsert(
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
    return finding.id


def _create_key(client: TestClient, *, scopes: list[str] | None = None) -> str:
    created = _context(client).intel.create_client(
        name="监管机构 A",
        scopes=scopes or list(INTEL_SCOPES),
        rate_limit_per_minute=60,
    )
    return str(created["api_key"])


def _confirm(client: TestClient, finding_id: int) -> None:
    response = client.post(
        f"/api/v1/admin/findings/{finding_id}/review", json={"decision": "confirmed"}
    )
    assert response.status_code == 200


def test_open_feed_requires_a_valid_api_key(intel_client: TestClient) -> None:
    missing = intel_client.get("/api/v1/open/findings/confirmed")
    assert missing.status_code == 401
    assert missing.json()["error"]["code"] == "invalid_api_key"

    invalid = intel_client.get("/api/v1/open/findings/confirmed", headers={"X-API-Key": "ts_nope"})
    assert invalid.status_code == 401


def test_open_feed_returns_standard_json(intel_client: TestClient) -> None:
    finding_id = _seed_confirmed(intel_client)
    _confirm(intel_client, finding_id)
    key = _create_key(intel_client)

    response = intel_client.get("/api/v1/open/findings/confirmed", headers={"X-API-Key": key})

    assert response.status_code == 200
    payload = response.json()
    assert payload["schema_version"] == "1.0"
    assert payload["feed"] == "confirmed"
    assert payload["pagination"]["limit"] == 100
    assert payload["pagination"]["next_cursor"] is None
    item = payload["items"][0]
    assert item["domain"] == "phish.example"
    assert item["status"] == "confirmed"
    assert item["public_id"].startswith("f_")
    assert "tenant_id" not in item


def test_open_feed_enforces_scope(intel_client: TestClient) -> None:
    key = _create_key(intel_client, scopes=["intel.confirmed"])

    response = intel_client.get("/api/v1/open/findings/processed", headers={"X-API-Key": key})

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "insufficient_scope"


def test_open_feed_supports_pagination_and_etag(intel_client: TestClient) -> None:
    for index in range(3):
        finding_id = _seed_confirmed(intel_client, domain=f"case{index}.example")
        _confirm(intel_client, finding_id)
    key = _create_key(intel_client)

    first = intel_client.get(
        "/api/v1/open/findings/confirmed",
        params={"limit": 2},
        headers={"X-API-Key": key},
    )
    assert first.status_code == 200
    assert len(first.json()["items"]) == 2
    cursor = first.json()["pagination"]["next_cursor"]
    assert cursor

    second = intel_client.get(
        "/api/v1/open/findings/confirmed",
        params={"limit": 2, "cursor": cursor},
        headers={"X-API-Key": key},
    )
    assert second.status_code == 200
    assert len(second.json()["items"]) == 1

    etag = first.headers["etag"]
    not_modified = intel_client.get(
        "/api/v1/open/findings/confirmed",
        params={"limit": 2},
        headers={"X-API-Key": key, "If-None-Match": etag},
    )
    assert not_modified.status_code == 304
    assert "intel.fetch" in [
        item["action"] for item in intel_client.get("/api/v1/admin/logs/audit").json()["items"]
    ]


def test_admin_can_manage_intel_clients(intel_client: TestClient) -> None:
    created = intel_client.post(
        "/api/v1/admin/intel/clients",
        json={"name": "政企 B", "scopes": ["intel.confirmed"], "rate_limit_per_minute": 30},
    )
    assert created.status_code == 200
    payload = created.json()
    assert payload["api_key"].startswith("ts_")
    assert payload["name"] == "政企 B"

    listed = intel_client.get("/api/v1/admin/intel/clients")
    assert listed.status_code == 200
    assert "api_key" not in listed.json()["items"][0]

    disabled = intel_client.delete(
        f"/api/v1/admin/intel/clients/{payload['id']}", params={"confirm": "true"}
    )
    assert disabled.status_code == 200
    assert disabled.json()["enabled"] is False

    after = intel_client.get(
        "/api/v1/open/findings/confirmed", headers={"X-API-Key": payload["api_key"]}
    )
    assert after.status_code == 401


def test_admin_client_requires_explicit_disable_confirmation(intel_client: TestClient) -> None:
    created = intel_client.post(
        "/api/v1/admin/intel/clients",
        json={"name": "政企 C", "scopes": ["intel.confirmed"]},
    ).json()

    response = intel_client.delete(f"/api/v1/admin/intel/clients/{created['id']}")

    assert response.status_code == 400
