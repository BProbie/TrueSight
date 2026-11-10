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
        "crawler.timeout_seconds",
        "schedule.enabled",
        "schedule.typosquat_scan_seconds",
        "schedule.new_domain_watch_seconds",
        "schedule.content_check_seconds",
        "schedule.forensics_seconds",
        "schedule.abuse_report_seconds",
        "schedule.task_timeout_seconds",
        "schedule.max_probe_per_scan",
        "schedule.max_findings_per_run",
        "schedule.max_assessments_per_run",
        "abuse.rate_per_minute",
        "abuse.burst",
        "abuse.suspicious_delay_ms_min",
        "abuse.suspicious_delay_ms_max",
        "report.human_verify_ttl_seconds",
        "report.standing_ticket_enabled",
        "report.standing_ticket",
        "ui.findings_page_size",
        "ui.log_page_size",
        "ai.detection_enabled",
        "ai.judgement_timeout_seconds",
        "ai.max_text_chars",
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


def test_float_setting_accepts_decimal_and_rounds(store: SettingsStore) -> None:
    view = store.apply({"crawler.timeout_seconds": "12.346"})[0]

    assert view.kind == "float"
    assert view.value == 12.35  # 两位小数，避免浮点噪声写进库
    assert store.settings.crawler.timeout_seconds == 12.35
    # 重启生效的参数必须在视图里明确标注
    assert view.restart_required is True

    with pytest.raises(InputError):
        store.apply({"crawler.timeout_seconds": "abc"})
    with pytest.raises(InputError):
        store.apply({"crawler.timeout_seconds": 500})


def test_report_verification_ttl_is_configurable(store: SettingsStore) -> None:
    """举报人机验证票据有效期可调，且与跳转续行票据互不影响。"""
    view = store.apply({"report.human_verify_ttl_seconds": 600})[0]

    assert view.scope == "report"
    assert view.unit == "秒"
    assert view.value == 600
    assert store.settings.report.human_verify_ttl_seconds == 600
    assert store.settings.goto.ticket_ttl_seconds == 300  # 跳转续行票据不受影响

    with pytest.raises(InputError):
        store.apply({"report.human_verify_ttl_seconds": 10})
    with pytest.raises(InputError):
        store.apply({"report.human_verify_ttl_seconds": 7200})


def test_ui_page_sizes_are_configurable(store: SettingsStore) -> None:
    """列表每页条数可调：默认 10，范围 5–200，保存后立即写回进程设置。"""
    assert store.settings.ui.findings_page_size == 10
    assert store.settings.ui.log_page_size == 10

    views = store.apply({"ui.findings_page_size": 50, "ui.log_page_size": 25})
    assert {view.scope for view in views} == {"ui"}
    assert {view.value for view in views} == {50, 25}
    assert store.settings.ui.findings_page_size == 50
    assert store.settings.ui.log_page_size == 25

    for key in ("ui.findings_page_size", "ui.log_page_size"):
        with pytest.raises(InputError):
            store.apply({key: 4})
        with pytest.raises(InputError):
            store.apply({key: 201})


def test_standing_ticket_is_configurable_and_validated(store: SettingsStore) -> None:
    """常驻票据可人工修改；长度/类型/控制字符都必须在保存时拦住。"""
    views = store.apply(
        {
            "report.standing_ticket_enabled": True,
            "report.standing_ticket": "  unit-standing-ticket  ",
        }
    )

    assert {view.scope for view in views} == {"report"}
    assert store.settings.report.standing_ticket_enabled is True
    assert store.settings.report.standing_ticket == "unit-standing-ticket"

    # 空串用于清空票据，必须允许。
    assert store.apply({"report.standing_ticket": "  "})[0].value == ""

    with pytest.raises(InputError):
        store.apply({"report.standing_ticket": "short"})  # 少于 8 个字符
    with pytest.raises(InputError):
        store.apply({"report.standing_ticket": 123})  # 必须是文本
    with pytest.raises(InputError):
        store.apply({"report.standing_ticket": "bad\nline-value"})


def test_ai_detection_settings_are_hot_switches(store: SettingsStore) -> None:
    """AI 研判开关、超时与文本上限都可调，保存后立即写回进程设置。"""
    views = store.apply(
        {
            "ai.detection_enabled": False,
            "ai.judgement_timeout_seconds": 6.5,
            "ai.max_text_chars": 1200,
        }
    )

    assert {view.scope for view in views} == {"ai"}
    assert store.settings.ai.detection_enabled is False
    assert store.settings.ai.judgement_timeout_seconds == 6.5
    assert store.settings.ai.max_text_chars == 1200

    with pytest.raises(InputError):
        store.apply({"ai.judgement_timeout_seconds": 0.5})
    with pytest.raises(InputError):
        store.apply({"ai.max_text_chars": 100})


def test_delay_range_is_validated_across_fields(store: SettingsStore) -> None:
    """只改一项时也要和另一项的当前值比较，否则分两步操作能绕过约束。"""
    with pytest.raises(InputError):
        store.apply({"abuse.suspicious_delay_ms_min": 900})  # 当前 max 为 600

    store.apply({"abuse.suspicious_delay_ms_min": 200, "abuse.suspicious_delay_ms_max": 400})
    assert store.settings.abuse.suspicious_delay_ms_max == 400

    with pytest.raises(InputError):
        store.apply({"abuse.suspicious_delay_ms_max": 100})  # 小于当前 min=200
    assert store.settings.abuse.suspicious_delay_ms_max == 400


def test_restart_required_is_marked_only_for_construction_time_settings(
    store: SettingsStore,
) -> None:
    views = {view.key: view for view in store.current()}

    assert views["crawler.timeout_seconds"].restart_required is True
    assert views["abuse.rate_per_minute"].restart_required is True
    assert views["abuse.burst"].restart_required is True
    # 调度间隔是热重建的，不该被标成需重启
    assert views["schedule.forensics_seconds"].restart_required is False
    assert views["goto.decision_timeout_ms"].restart_required is False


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


def test_reset_restores_the_deployment_baseline(database: Database) -> None:
    """重置要回到「启动时的 .env / 代码默认值」，而不是硬编码常量。"""
    settings = Settings(
        _env_file=None,
        secret_key="unit-test-key",
        protection_level=4,  # type: ignore[arg-type]
    )
    store = SettingsStore(settings=settings, database=database)
    store.apply(
        {
            "protection_level": 2,
            "schedule.forensics_seconds": 900,
            "features.goto_enabled": False,
        }
    )
    with database.session_scope() as session:
        session.add(SettingRecord(key="not.whitelisted", value=1, scope="basic"))

    # 返回值改为 (视图, 实际重置项数)，供接口回报分组重置的真实条数。
    views, reset_count = store.reset()

    assert settings.protection_level == 4  # 回到部署基线，而不是代码默认的 2
    assert settings.schedule.forensics_seconds == 3600
    assert settings.features.goto_enabled is True
    assert all(view.source == "default" for view in views)
    assert reset_count == len(views)
    # 白名单键的覆盖被删除；未知键原样保留，避免误删无法识别的数据
    assert {row.key for row in _setting_rows(database)} == {"not.whitelisted"}
    assert store.overrides() == {}


def test_load_migrates_legacy_minute_overrides(database: Database) -> None:
    """旧版按分钟保存的覆盖值要迁移成秒，而不是被静默丢弃。"""
    settings = make_settings()
    with database.session_scope() as session:
        session.add_all(
            [
                SettingRecord(key="schedule.forensics_minutes", value=15, scope="schedule"),
                SettingRecord(key="schedule.typosquat_scan_minutes", value=720, scope="schedule"),
            ]
        )

    applied = SettingsStore(settings=settings, database=database).load()

    assert "schedule.forensics_seconds" in applied
    assert "schedule.typosquat_scan_seconds" in applied
    assert settings.schedule.forensics_seconds == 900
    assert settings.schedule.typosquat_scan_seconds == 43200
    rows = {row.key: row.value for row in _setting_rows(database)}
    assert "schedule.forensics_minutes" not in rows
    assert "schedule.typosquat_scan_minutes" not in rows
    assert rows["schedule.forensics_seconds"] == 900
    assert rows["schedule.typosquat_scan_seconds"] == 43200


def test_load_prefers_new_seconds_when_both_keys_exist(database: Database) -> None:
    """新旧键同时存在时以新键为准，旧键只做清理。"""
    settings = make_settings()
    with database.session_scope() as session:
        session.add_all(
            [
                SettingRecord(key="schedule.forensics_minutes", value=15, scope="schedule"),
                SettingRecord(key="schedule.forensics_seconds", value=120, scope="schedule"),
            ]
        )

    SettingsStore(settings=settings, database=database).load()

    assert settings.schedule.forensics_seconds == 120
    rows = {row.key: row.value for row in _setting_rows(database)}
    assert "schedule.forensics_minutes" not in rows
    assert rows["schedule.forensics_seconds"] == 120


def test_load_ignores_illegal_legacy_minute_values(database: Database) -> None:
    """非法旧值只清理并告警，不能让服务起不来。"""
    settings = make_settings()
    with database.session_scope() as session:
        session.add(SettingRecord(key="schedule.forensics_minutes", value="abc", scope="schedule"))

    SettingsStore(settings=settings, database=database).load()

    assert settings.schedule.forensics_seconds == 3600
    rows = {row.key: row.value for row in _setting_rows(database)}
    assert "schedule.forensics_minutes" not in rows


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
        "scope_label",
        "source",
        "note",
        "minimum",
        "maximum",
        "unit",
        "restart_required",
        "secret",
    }
    assert entry["scope_label"] == "基础判定"
