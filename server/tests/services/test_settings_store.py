"""``app.services.settings_store`` 的单元测试。

核心契约
--------
1. **白名单**：只有显式列出的键可改，其余一律拒绝（安全性不能交给手滑）。
2. **原子性**：批量更新里任何一项非法，整批拒绝、一个字节都不落库。
3. **立即生效**：写库的同时写回进程设置对象，读取方下一次读取即看到新值。
4. **坏行不致命**：库里的非法覆盖值只跳过并告警，绝不让服务起不来。
"""

from __future__ import annotations

from typing import Any

import pytest
from app.core.config import Settings
from app.core.errors import InputError
from app.db.models import SettingRecord
from app.db.session import Database
from app.services.settings_store import MUTABLE_SETTINGS, SettingsStore
from sqlalchemy import select


def make_settings() -> Settings:
    return Settings(_env_file=None, secret_key="unit-test-key")  # type: ignore[arg-type]


@pytest.fixture()
def store(database: Database) -> SettingsStore:
    return SettingsStore(settings=make_settings(), database=database)


def _setting_rows(database: Database) -> list[SettingRecord]:
    with database.session_scope() as session:
        rows = list(session.execute(select(SettingRecord)).scalars())
        for row in rows:
            session.expunge(row)
        return rows


# ---------------------------------------------------------------------------
# 白名单
# ---------------------------------------------------------------------------


def test_whitelist_covers_the_documented_switches() -> None:
    keys = {spec.key for spec in MUTABLE_SETTINGS}
    assert {
        "protection_level",
        "features.goto_enabled",
        "features.report_enabled",
        "features.dashboard_enabled",
        "features.abuse_channel_enabled",
        "goto.decision_timeout_ms",
        "goto.human_verify_from_level",
        "crawler.respect_robots",
        "schedule.enabled",
    } <= keys
    # 每个键的路径必须真的能在设置对象上解析出来
    settings = make_settings()
    for spec in MUTABLE_SETTINGS:
        assert spec.read(settings) is not None or spec.key == "llm.default_provider"


def test_unknown_keys_are_rejected(store: SettingsStore, database: Database) -> None:
    with pytest.raises(InputError):
        store.apply({"secret_key": "hacked"})
    # 部署期关键参数同样不可改
    for key in ("database_url", "ssrf.block_private_networks", "mode"):
        with pytest.raises(InputError):
            store.apply({key: True})
    assert _setting_rows(database) == []


# ---------------------------------------------------------------------------
# 校验
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", [-1, 6, "abc", True])
def test_protection_level_range_is_enforced(store: SettingsStore, value: Any) -> None:
    with pytest.raises(InputError):
        store.apply({"protection_level": value})


def test_bool_coercion_accepts_common_forms(store: SettingsStore) -> None:
    assert store.apply({"features.goto_enabled": "false"})[0].value is False
    assert store.apply({"features.goto_enabled": "TRUE"})[0].value is True
    assert store.apply({"features.goto_enabled": 0})[0].value is False
    assert store.apply({"features.goto_enabled": 1})[0].value is True


def test_int_field_rejects_bool(store: SettingsStore) -> None:
    with pytest.raises(InputError):
        store.apply({"goto.decision_timeout_ms": True})


def test_timeout_bounds_are_enforced(store: SettingsStore) -> None:
    assert store.apply({"goto.decision_timeout_ms": 5000})[0].value == 5000
    with pytest.raises(InputError):
        store.apply({"goto.decision_timeout_ms": 10})
    with pytest.raises(InputError):
        store.apply({"goto.decision_timeout_ms": 60_000})


def test_empty_payload_is_rejected(store: SettingsStore) -> None:
    with pytest.raises(InputError):
        store.apply({})


# ---------------------------------------------------------------------------
# 原子性
# ---------------------------------------------------------------------------


def test_batch_is_rejected_entirely_when_one_item_is_invalid(
    store: SettingsStore, database: Database
) -> None:
    with pytest.raises(InputError):
        store.apply({"features.goto_enabled": False, "protection_level": 99})

    # 合法的那一项也必须一并没有落库、没有生效
    assert store.settings.features.goto_enabled is True
    assert _setting_rows(database) == []


# ---------------------------------------------------------------------------
# 持久化与生效
# ---------------------------------------------------------------------------


def test_apply_writes_through_and_takes_effect(store: SettingsStore, database: Database) -> None:
    views = store.apply({"protection_level": 3, "crawler.respect_robots": False})

    assert {view.key for view in views} == {"protection_level", "crawler.respect_robots"}
    assert all(view.source == "override" for view in views)
    # 立即生效
    assert store.settings.protection_level == 3
    assert store.settings.crawler.respect_robots is False
    # 落库
    rows = {row.key: row.value for row in _setting_rows(database)}
    assert rows == {"protection_level": 3, "crawler.respect_robots": False}

    # 再次读取时来源标记为覆盖值
    current = {view.key: view for view in store.current()}
    assert current["protection_level"].value == 3
    assert current["protection_level"].source == "override"
    assert current["goto.decision_timeout_ms"].source == "default"


def test_apply_updates_an_existing_row_without_duplicating(
    store: SettingsStore, database: Database
) -> None:
    store.apply({"protection_level": 2})
    store.apply({"protection_level": 4})

    rows = _setting_rows(database)
    assert len(rows) == 1
    assert rows[0].value == 4


def test_load_applies_saved_overrides(database: Database) -> None:
    written = SettingsStore(settings=make_settings(), database=database)
    written.apply({"protection_level": 5, "features.dashboard_enabled": False})

    fresh_settings = make_settings()
    assert fresh_settings.protection_level == 2  # 默认值

    applied = SettingsStore(settings=fresh_settings, database=database).load()

    assert sorted(applied) == ["features.dashboard_enabled", "protection_level"]
    assert fresh_settings.protection_level == 5
    assert fresh_settings.features.dashboard_enabled is False


def test_load_skips_unknown_and_invalid_rows(database: Database) -> None:
    with database.session_scope() as session:
        session.add(SettingRecord(key="not.whitelisted", value=1, scope="basic"))
        session.add(SettingRecord(key="protection_level", value=99, scope="basic"))

    settings = make_settings()
    applied = SettingsStore(settings=settings, database=database).load()

    assert applied == []
    assert settings.protection_level == 2


def test_view_rejects_unknown_key(store: SettingsStore) -> None:
    with pytest.raises(InputError):
        store.view("nope")


def test_current_lists_every_mutable_key(store: SettingsStore) -> None:
    views = store.current()
    assert {view.key for view in views} == {spec.key for spec in MUTABLE_SETTINGS}


def test_view_payload_is_serialisable(store: SettingsStore) -> None:
    import json

    payload = [view.as_dict() for view in store.current()]
    assert json.loads(json.dumps(payload, ensure_ascii=False)) == payload
    entry = next(item for item in payload if item["key"] == "protection_level")
    assert set(entry) == {
        "key",
        "label",
        "value",
        "kind",
        "scope",
        "source",
        "note",
        "minimum",
        "maximum",
    }
