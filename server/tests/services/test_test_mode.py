"""服务形态开关测试：默认值、显式值、持久化与非法输入。"""

from __future__ import annotations

import pytest
from app.core.errors import InputError
from app.db.models import SettingRecord
from app.db.session import Database
from app.services.test_mode import (
    DEFAULT_TEST_MODE,
    TEST_MODE_DEFAULT_KEY,
    TEST_MODE_KEY,
    ServiceModeService,
)


def test_defaults_to_test_service(database: Database) -> None:
    service = ServiceModeService(database=database)
    state = service.load()

    assert DEFAULT_TEST_MODE is True
    assert state.enabled is True
    assert state.default_enabled is True
    assert state.source == "default"


def test_explicit_switch_persists_across_restart(database: Database) -> None:
    service = ServiceModeService(database=database)
    service.load()

    state = service.update(enabled=False, actor="root")
    assert state.enabled is False
    assert state.source == "explicit"
    assert service.is_enabled() is False

    reloaded = ServiceModeService(database=database)
    assert reloaded.load().enabled is False


def test_default_change_does_not_override_explicit_choice(database: Database) -> None:
    service = ServiceModeService(database=database)
    service.load()
    service.update(enabled=False)

    state = service.update(default_enabled=True)
    assert state.default_enabled is True
    # 显式选择优先：改默认值不应把正式服务悄悄变回测试服务。
    assert state.enabled is False
    assert state.source == "explicit"


def test_default_change_applies_before_any_explicit_choice(database: Database) -> None:
    service = ServiceModeService(database=database)
    service.load()

    state = service.update(default_enabled=False)
    assert state.default_enabled is False
    assert state.enabled is False
    assert state.source == "default"


def test_update_requires_a_field_and_boolean_values(database: Database) -> None:
    service = ServiceModeService(database=database)
    service.load()

    with pytest.raises(InputError):
        service.update()
    with pytest.raises(InputError):
        service.update(enabled=1)  # 只接受真正的布尔值，避免 "1"/"true" 混淆


def test_invalid_stored_value_falls_back_to_default(database: Database) -> None:
    with database.session_scope() as session:
        session.add(SettingRecord(key=TEST_MODE_KEY, value="yes", scope="platform"))
        session.add(SettingRecord(key=TEST_MODE_DEFAULT_KEY, value=True, scope="platform"))

    state = ServiceModeService(database=database).load()

    assert state.enabled is True
    assert state.source == "default"
