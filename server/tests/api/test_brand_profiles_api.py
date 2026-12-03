"""品牌基线管理接口的端到端测试。"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from app.core.config import Settings
from app.db.models import ProtectedAsset
from app.engine.crawler.fetcher import FetchResult
from app.services.brand_profiles import BrandProfileService
from fastapi.testclient import TestClient

HTML = """
<html><head>
  <title>示例银行 - 登录</title>
  <link rel="icon" href="/static/favicon-32.png">
</head><body>
  <form method="post" action="/login">
    <input name="username" type="text">
    <input name="password" type="password">
    <button>登录</button>
  </form>
  <footer>© 2026 示例银行</footer>
</body></html>
"""


class FakeFetcher:
    name = "fake"

    async def fetch(self, url: str, *, respect_robots: bool | None = None) -> FetchResult:
        return FetchResult(
            requested_url=url,
            final_url=url,
            status_code=200,
            content_type="text/html",
            text=HTML,
            headers={"content-type": "text/html"},
            hops=0,
            elapsed_ms=3.0,
            truncated=False,
        )

    async def fetch_asset(self, url: str, *, max_bytes: int = 262_144) -> tuple[bytes, str]:
        return b"fake-icon", "image/png"


def local_settings(tmp_path: Path) -> Settings:
    return Settings(
        _env_file=None,
        secret_key="unit-test-master-key",
        data_dir=tmp_path,
        frontend_dir=tmp_path,
        database_url="sqlite+pysqlite:///:memory:",
    )


@pytest.fixture()
def client(tmp_path: Path, build_client: Callable[..., TestClient]) -> Iterator[TestClient]:
    with build_client(settings_override=local_settings(tmp_path)) as client:
        context = client.app.state.context
        with context.database.session_scope() as session:
            session.add(
                ProtectedAsset(
                    value="example-bank.com",
                    label="示例银行",
                    brand_keywords=["示例银行", "example-bank"],
                )
            )
        # 用假抓取器替换采集服务，避免测试访问真实网络。
        context.brands = BrandProfileService(
            database=context.database,
            repository=context.brands.repository,
            fetcher=FakeFetcher(),
        )
        yield client


def test_capture_list_and_delete_baseline(client: TestClient) -> None:
    captured = client.post(
        "/api/v1/admin/brand-profiles",
        json={"domain": "example-bank.com", "aliases": ["示例银行"]},
    )
    assert captured.status_code == 200, captured.text
    payload = captured.json()
    assert payload["has_features"] is True

    listed = client.get("/api/v1/admin/brand-profiles")
    assert listed.status_code == 200
    items = listed.json()["items"]
    assert [item["domain"] for item in items] == ["example-bank.com"]
    assert items[0]["template_tokens"] > 0

    rejected = client.delete("/api/v1/admin/brand-profiles/example-bank.com")
    assert rejected.status_code == 400

    deleted = client.delete("/api/v1/admin/brand-profiles/example-bank.com?confirm=true")
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True
    assert client.get("/api/v1/admin/brand-profiles").json()["items"] == []


def test_capture_unknown_asset_returns_business_error(client: TestClient) -> None:
    response = client.post(
        "/api/v1/admin/brand-profiles",
        json={"domain": "unknown-brand.com"},
    )

    assert response.status_code == 400
    assert response.json()["error"]["code"]
