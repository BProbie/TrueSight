"""测试模式与正式服务的切换开关（A 端平台控制台维护）。

为什么需要这一层
----------------
演示与交付共用同一套代码：演示环境需要「免费开通套餐、任意验证码通过、
注册即送测试权益」等便利；正式服务则必须拒绝未付款的开通与降级，并强制
校验验证码。如果只靠环境变量区分，部署时很容易忘记切换，而且切换过程
不可见。这里把服务形态做成**库内持久化、A 端可见、重启仍生效**的开关。

两个设置的区别
--------------
* ``default_enabled``（默认开启测试模式）：只在「当前模式尚未被显式设置」
  时作为初始值；它表达的是部署默认形态，不会覆盖运营人员的手工决定。
* ``enabled``（开启测试模式）：当前实际生效的形态。一旦 A 端显式切换，
  就以它为准，直到再次修改。

状态缓存在进程内（与 :class:`~app.services.settings_store.SettingsStore`
的「写回进程设置」保持一致）：``is_enabled`` 会被验证码校验等路径频繁调用，
不应每次读库；本项目按单进程部署，A 端切换后调用 :meth:`update` 立即刷新。
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select

from app.core.errors import InputError
from app.core.logging import get_logger, log_event
from app.db.models import SettingRecord
from app.db.session import Database

logger = get_logger(__name__)

#: 当前模式的显式值（存在即优先）。
TEST_MODE_KEY = "platform.test_mode"
#: 未显式设置时采用的默认形态。
TEST_MODE_DEFAULT_KEY = "platform.test_mode_default"
#: 设置分组（仅用于库内分类，不进入 B 端可调设置白名单）。
TEST_MODE_SCOPE = "platform"

#: 默认开启测试模式：新库/演示部署开箱即用，正式部署由 A 端显式关闭。
DEFAULT_TEST_MODE = True


@dataclass(frozen=True, slots=True)
class TestModeState:
    """某一时刻的服务形态。"""

    enabled: bool
    default_enabled: bool
    source: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "default_enabled": self.default_enabled,
            "source": self.source,
        }


class ServiceModeService:
    """服务形态的读写与运行时缓存。"""

    def __init__(self, *, database: Database, default_enabled: bool = DEFAULT_TEST_MODE) -> None:
        self._database = database
        self._default_enabled = bool(default_enabled)
        # 未调用 load 前按部署默认值工作：验证码等服务在启动早期也能取到确定值。
        self._explicit: bool | None = None
        self._default = self._default_enabled

    # -- 读取 -------------------------------------------------------------

    def state(self) -> TestModeState:
        """当前形态（含来源，便于界面解释「为什么是这个值」）。"""
        enabled = self._default if self._explicit is None else self._explicit
        return TestModeState(
            enabled=enabled,
            default_enabled=self._default,
            source="explicit" if self._explicit is not None else "default",
        )

    def is_enabled(self) -> bool:
        """当前是否为测试服务。"""
        return self.state().enabled

    # -- 生命周期 ---------------------------------------------------------

    def load(self) -> TestModeState:
        """从库里恢复开关（启动期调用，需在建表之后）。

        坏值只跳过并告警，不让一行坏配置阻塞服务启动。
        """
        with self._database.session_scope() as session:
            rows = {
                row.key: row.value
                for row in session.scalars(
                    select(SettingRecord).where(
                        SettingRecord.key.in_((TEST_MODE_KEY, TEST_MODE_DEFAULT_KEY))
                    )
                )
            }

        explicit = rows.get(TEST_MODE_KEY)
        if explicit is not None and not isinstance(explicit, bool):
            log_event(logger, logging.WARNING, "忽略非法的测试模式设置", key=TEST_MODE_KEY)
            explicit = None
        default = rows.get(TEST_MODE_DEFAULT_KEY)
        if default is not None and not isinstance(default, bool):
            log_event(
                logger,
                logging.WARNING,
                "忽略非法的测试模式默认值",
                key=TEST_MODE_DEFAULT_KEY,
            )
            default = None

        self._explicit = explicit
        self._default = self._default_enabled if default is None else default
        state = self.state()
        log_event(
            logger,
            logging.INFO,
            "服务形态已恢复",
            test_mode=state.enabled,
            default_test_mode=state.default_enabled,
            source=state.source,
        )
        return state

    # -- 写入 -------------------------------------------------------------

    def update(
        self,
        *,
        enabled: bool | None = None,
        default_enabled: bool | None = None,
        actor: str = "platform",
    ) -> TestModeState:
        """更新服务形态。

        :raises InputError: 两项都未提供，或值不是布尔。
        """
        if enabled is None and default_enabled is None:
            raise InputError("未提供任何设置项")
        for label, value in (("开启测试模式", enabled), ("默认开启测试模式", default_enabled)):
            if value is not None and not isinstance(value, bool):
                raise InputError(f"{label}必须是布尔值")

        with self._database.session_scope() as session:
            if enabled is not None:
                self._upsert(session, TEST_MODE_KEY, enabled)
            if default_enabled is not None:
                self._upsert(session, TEST_MODE_DEFAULT_KEY, default_enabled)

        if enabled is not None:
            self._explicit = enabled
        if default_enabled is not None:
            self._default = default_enabled

        state = self.state()
        log_event(
            logger,
            logging.WARNING,
            "服务形态已切换",
            test_mode=state.enabled,
            default_test_mode=state.default_enabled,
            actor=actor,
        )
        return state

    @staticmethod
    def _upsert(session: Any, key: str, value: bool) -> None:
        row = session.get(SettingRecord, key)
        if row is None:
            session.add(SettingRecord(key=key, value=value, scope=TEST_MODE_SCOPE))
        else:
            row.value = value
            row.scope = TEST_MODE_SCOPE


__all__ = [
    "DEFAULT_TEST_MODE",
    "TEST_MODE_DEFAULT_KEY",
    "TEST_MODE_KEY",
    "ServiceModeService",
    "TestModeState",
]
