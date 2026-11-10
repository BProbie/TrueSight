"""前端静态产物挂载的单元测试。

核心契约
--------
1. **产物缺失不致命**：没构建前端时后端照常提供接口（只记一条说明）。
2. **SPA 固定路径可达**：``/gate`` 与 ``/report`` 返回前端页面（后端会 302 到这里）。
3. **管理后台只在 local 挂载**：公网模式下 ``/admin`` 不存在。
4. **只挂产物目录**：``data/`` 之类的敏感目录绝不会因为根路径挂载而暴露。
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from app.core.config import Settings
from app.main import create_app
from app.web import admin_console_dist, mount_frontends, root_console_dist, web_client_dist
from fastapi import FastAPI
from fastapi.testclient import TestClient

WEB_INDEX = "<!doctype html><title>web-client</title><p>公网侧</p>"
ADMIN_INDEX = "<!doctype html><title>admin-console</title><p>管理后台</p>"


def make_settings(frontend_dir: Path, *, mode: str = "local") -> Settings:
    return Settings(
        _env_file=None,
        mode=mode,
        secret_key="unit-test-key",
        frontend_dir=frontend_dir,
        database_url="sqlite+pysqlite:///:memory:",
    )


def build_dist(frontend_dir: Path, app_name: str, index: str) -> Path:
    """在临时目录里造一份「构建产物」。"""
    dist = frontend_dir / "apps" / app_name / "dist"
    dist.mkdir(parents=True, exist_ok=True)
    (dist / "index.html").write_text(index, encoding="utf-8")
    assets = dist / "assets"
    assets.mkdir(exist_ok=True)
    (assets / "app.js").write_text("console.log('truesight');", encoding="utf-8")
    return dist


@pytest.fixture()
def bare_app() -> Iterator[FastAPI]:
    """没有任何前端产物的最小应用（用于验证「缺失即不挂」）。"""
    app = FastAPI()
    yield app


def test_dist_paths_follow_the_repository_layout(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)

    assert web_client_dist(settings) == tmp_path / "apps" / "web-client" / "dist"
    assert admin_console_dist(settings) == tmp_path / "apps" / "admin-console" / "dist"


def test_missing_frontends_are_skipped(bare_app: FastAPI, tmp_path: Path) -> None:
    mounted = mount_frontends(bare_app, make_settings(tmp_path))

    assert mounted == {"web_client": False, "admin_console": False, "root_console": False}
    # 没挂任何东西：路由表里不应出现静态文件挂载
    assert not any(getattr(route, "name", "") == "web-client" for route in bare_app.routes)


def test_web_client_is_mounted_at_the_root(bare_app: FastAPI, tmp_path: Path) -> None:
    build_dist(tmp_path, "web-client", WEB_INDEX)

    mounted = mount_frontends(bare_app, make_settings(tmp_path))

    assert mounted["web_client"] is True
    with TestClient(bare_app) as client:
        assert "公网侧" in client.get("/").text
        # SPA 固定路径（后端 302 会指向它们）
        assert "公网侧" in client.get("/gate").text
        assert "公网侧" in client.get("/report").text
        # 静态资源
        assert client.get("/assets/app.js").status_code == 200


def test_frontend_html_is_no_cache_and_assets_are_immutable(
    bare_app: FastAPI, tmp_path: Path
) -> None:
    """升级后浏览器不得继续吃旧入口；带指纹的资源才允许长缓存。"""
    build_dist(tmp_path, "web-client", WEB_INDEX)
    mount_frontends(bare_app, make_settings(tmp_path))

    with TestClient(bare_app) as client:
        for path in ("/", "/gate", "/report"):
            assert client.get(path).headers["cache-control"] == "no-cache", path
        asset = client.get("/assets/app.js")
        assert "immutable" in asset.headers["cache-control"]


def test_admin_console_is_mounted_only_in_local_mode(tmp_path: Path) -> None:
    build_dist(tmp_path, "admin-console", ADMIN_INDEX)

    local_app = FastAPI()
    assert (
        mount_frontends(local_app, make_settings(tmp_path, mode="local"))["admin_console"] is True
    )
    with TestClient(local_app) as client:
        assert "管理后台" in client.get("/admin/").text
        redirect = client.get("/admin", follow_redirects=False)
        assert redirect.status_code == 307
        assert redirect.headers["location"] == "/admin/"

    public_app = FastAPI()
    mounted = mount_frontends(public_app, make_settings(tmp_path, mode="public"))
    assert mounted["admin_console"] is False


def test_root_console_is_mounted_only_in_internal_edition(tmp_path: Path) -> None:
    """A 端产物只在 B+A 构建挂载；企业构建即使目录存在也不会暴露。"""
    build_dist(tmp_path, "root-console", ADMIN_INDEX)

    internal_app = FastAPI()
    mounted = mount_frontends(internal_app, make_settings(tmp_path))
    assert mounted["root_console"] is True
    with TestClient(internal_app) as client:
        assert "管理后台" in client.get("/root/").text
        assert client.get("/root", follow_redirects=False).status_code == 307

    business_settings = make_settings(tmp_path).model_copy(update={"edition": "business"})
    business_app = FastAPI()
    business = mount_frontends(business_app, business_settings)
    assert business["root_console"] is False
    assert root_console_dist(business_settings).name == "dist"


def test_api_routes_win_over_the_root_mount(tmp_path: Path) -> None:
    """根路径挂载不得吞掉接口：``/healthz`` 必须仍然可用。"""
    build_dist(tmp_path, "web-client", WEB_INDEX)
    app = create_app(make_settings(tmp_path))

    with TestClient(app) as client:
        response = client.get("/healthz")
        assert response.status_code == 200
        assert response.json()["status"] == "ok"


def test_local_app_serves_both_frontends(tmp_path: Path) -> None:
    build_dist(tmp_path, "web-client", WEB_INDEX)
    build_dist(tmp_path, "admin-console", ADMIN_INDEX)
    app = create_app(make_settings(tmp_path))

    with TestClient(app) as client:
        assert "公网侧" in client.get("/").text
        assert "管理后台" in client.get("/admin/").text


def test_data_directory_is_never_exposed(tmp_path: Path) -> None:
    """只挂构建产物目录，绝不把仓库根目录暴露出去。"""
    build_dist(tmp_path, "web-client", WEB_INDEX)
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "truesight.db").write_text("not-a-real-database", encoding="utf-8")
    app = create_app(make_settings(tmp_path))

    with TestClient(app) as client:
        assert client.get("/data/truesight.db").status_code == 404
        assert client.get("/../data/truesight.db").status_code in (404, 400)
