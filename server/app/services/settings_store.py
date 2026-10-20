"""可调设置的持久化与运行时生效（管理后台「设置」页）。

为什么不能把设置直接写在环境变量里
----------------------------------
方案里的「设置」页要求管理员**在界面上改参数并立即生效**。环境变量只适合部署期
固定值，因此这里做一层「白名单覆盖」：

* 只有 :data:`MUTABLE_SETTINGS` 里显式列出的键可以改 —— 其余参数（数据库地址、
  密钥、SSRF 策略等）属部署期决策，界面改不了，避免把安全性交给手滑；
* 覆盖值存进 ``settings`` 表（键 + 作用域），进程重启后由 :meth:`SettingsStore.load`
  重新应用，因此「改了并且真的还在」；
* 生效是立即的：直接写回进程内的 :class:`~app.core.config.Settings` 对象，
  所有读取方（``goto`` / 引擎 / 调度器）下一次读取就会看到新值。

原子性
------
:meth:`SettingsStore.apply` 先全量校验、再统一落库与应用：任何一项不合法就整批
拒绝，避免出现「一半改了、一半没改」的中间态。
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select

from app.core.config import Settings
from app.core.errors import InputError
from app.core.logging import get_logger, log_event
from app.db.models import SettingRecord
from app.db.session import Database

logger = get_logger(__name__)


@dataclass(frozen=True, slots=True)
class SettingSpec:
    """一条可调设置的定义。"""

    key: str
    #: 在 :class:`~app.core.config.Settings` 上的字段路径。
    path: tuple[str, ...]
    label: str
    kind: str  # "bool" | "int"
    scope: str = "basic"
    minimum: int | None = None
    maximum: int | None = None
    note: str = ""

    def read(self, settings: Settings) -> Any:
        """读取当前生效值。"""
        target: Any = settings
        for name in self.path:
            target = getattr(target, name)
        return target

    def coerce(self, raw: Any) -> Any:
        """把输入值转成目标类型。

        :raises InputError: 类型或范围不合法。
        """
        if self.kind == "bool":
            if isinstance(raw, bool):
                return raw
            if isinstance(raw, int) and raw in (0, 1):
                return bool(raw)
            if isinstance(raw, str) and raw.strip().lower() in {"true", "false", "1", "0"}:
                return raw.strip().lower() in {"true", "1"}
            raise InputError("该设置只能是布尔值", detail={"key": self.key})

        if isinstance(raw, bool):
            raise InputError("该设置必须是整数", detail={"key": self.key})
        try:
            value = int(raw)
        except (TypeError, ValueError) as exc:
            raise InputError("该设置必须是整数", detail={"key": self.key}, cause=exc) from exc
        if self.minimum is not None and value < self.minimum:
            raise InputError(f"{self.label}不能小于 {self.minimum}", detail={"key": self.key})
        if self.maximum is not None and value > self.maximum:
            raise InputError(f"{self.label}不能大于 {self.maximum}", detail={"key": self.key})
        return value


#: 允许在管理后台调整的设置白名单。
MUTABLE_SETTINGS: tuple[SettingSpec, ...] = (
    SettingSpec(
        key="protection_level",
        path=("protection_level",),
        label="保护等级",
        kind="int",
        scope="basic",
        minimum=0,
        maximum=5,
        note="决定 ``goto`` 的动作力度与投入的检测能力。",
    ),
    SettingSpec(
        key="features.goto_enabled",
        path=("features", "goto_enabled"),
        label="启用中转判定",
        kind="bool",
        scope="service",
        note="关闭后 ``/api/v1/goto`` 返回明确的「功能未启用」（403）。",
    ),
    SettingSpec(
        key="features.report_enabled",
        path=("features", "report_enabled"),
        label="启用人工举报",
        kind="bool",
        scope="service",
    ),
    SettingSpec(
        key="features.dashboard_enabled",
        path=("features", "dashboard_enabled"),
        label="启用态势看板",
        kind="bool",
        scope="service",
    ),
    SettingSpec(
        key="features.abuse_channel_enabled",
        path=("features", "abuse_channel_enabled"),
        label="启用对外举报通道",
        kind="bool",
        scope="service",
        note="开启后仍默认只做演练留痕，需人工确认才真正发送。",
    ),
    SettingSpec(
        key="goto.decision_timeout_ms",
        path=("goto", "decision_timeout_ms"),
        label="判定时间预算（毫秒）",
        kind="int",
        scope="basic",
        minimum=50,
        maximum=30_000,
    ),
    SettingSpec(
        key="goto.human_verify_from_level",
        path=("goto", "human_verify_from_level"),
        label="从该等级起要求人机验证",
        kind="int",
        scope="basic",
        minimum=0,
        maximum=5,
    ),
    SettingSpec(
        key="crawler.respect_robots",
        path=("crawler", "respect_robots"),
        label="遵从 robots.txt",
        kind="bool",
        scope="crawler",
        note="关闭即停止遵守爬虫规范，仅应在本方自有资产上临时使用。",
    ),
    SettingSpec(
        key="schedule.enabled",
        path=("schedule", "enabled"),
        label="启用周期任务",
        kind="bool",
        scope="service",
        note="开启后需启动调度器（管理后台「服务」页可立即启停）。",
    ),
)

SPECS_BY_KEY: dict[str, SettingSpec] = {spec.key: spec for spec in MUTABLE_SETTINGS}


@dataclass(frozen=True, slots=True)
class SettingView:
    """一条设置的当前状态（含来源，便于排查「到底哪个值在生效」）。"""

    key: str
    label: str
    value: Any
    kind: str
    scope: str
    source: str  # "default"（进程默认值） | "override"（库内覆盖值）
    note: str = ""
    minimum: int | None = None
    maximum: int | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "label": self.label,
            "value": self.value,
            "kind": self.kind,
            "scope": self.scope,
            "source": self.source,
            "note": self.note,
            "minimum": self.minimum,
            "maximum": self.maximum,
        }


class SettingsStore:
    """设置白名单的读写与运行时生效。"""

    def __init__(self, *, settings: Settings, database: Database) -> None:
        self._settings = settings
        self._database = database

    @property
    def settings(self) -> Settings:
        """被本存储覆盖的进程设置对象。"""
        return self._settings

    # -- 读取 -------------------------------------------------------------

    def overrides(self) -> dict[str, Any]:
        """库内已有的覆盖值（键 → 值）。"""
        with self._database.session_scope() as session:
            rows = list(
                session.execute(
                    select(SettingRecord).where(
                        SettingRecord.key.in_([spec.key for spec in MUTABLE_SETTINGS])
                    )
                ).scalars()
            )
        return {row.key: row.value for row in rows}

    def current(self) -> list[SettingView]:
        """当前生效值清单。"""
        overrides = self.overrides()
        return [self._view(spec, overrides.get(spec.key, None)) for spec in MUTABLE_SETTINGS]

    def view(self, key: str) -> SettingView:
        """单条设置。

        :raises InputError: 不在白名单内。
        """
        spec = self._spec(key)
        return self._view(spec, self.overrides().get(spec.key, None))

    # -- 写入 -------------------------------------------------------------

    def apply(self, values: Mapping[str, Any]) -> list[SettingView]:
        """批量更新设置：先全量校验，再统一落库与生效。

        :raises InputError: 存在不在白名单的键或非法值（整批拒绝）。
        """
        if not values:
            raise InputError("未提供任何设置项")

        pending: list[tuple[SettingSpec, Any]] = []
        for key, raw in values.items():
            spec = self._spec(key)
            pending.append((spec, spec.coerce(raw)))

        with self._database.session_scope() as session:
            for spec, value in pending:
                row = session.get(SettingRecord, spec.key)
                if row is None:
                    session.add(SettingRecord(key=spec.key, value=value, scope=spec.scope))
                else:
                    row.value = value
                    row.scope = spec.scope

        for spec, value in pending:
            self._write_back(spec, value)
            log_event(
                logger,
                logging.INFO,
                "设置已更新",
                key=spec.key,
                value=value,
                scope=spec.scope,
            )

        overrides = self.overrides()
        return [self._view(spec, overrides.get(spec.key, None)) for spec, _ in pending]

    def load(self) -> list[str]:
        """把库内覆盖值应用到进程设置（启动期调用）。

        坏行（键不在白名单、值不合法、字段缺失）只跳过并留下告警 —— 一份坏配置
        不该让服务起不来。
        """
        applied: list[str] = []
        for key, raw in self.overrides().items():
            spec = SPECS_BY_KEY.get(key)
            if spec is None:
                log_event(logger, logging.WARNING, "忽略未知的设置覆盖项", key=key)
                continue
            try:
                value = spec.coerce(raw)
            except InputError:
                log_event(logger, logging.WARNING, "忽略非法的设置覆盖项", key=key)
                continue
            self._write_back(spec, value)
            applied.append(key)

        if applied:
            log_event(logger, logging.INFO, "已应用库内设置覆盖", keys=applied)
        return applied

    # -- 内部 -------------------------------------------------------------

    def _spec(self, key: str) -> SettingSpec:
        spec = SPECS_BY_KEY.get(key)
        if spec is None:
            raise InputError("该设置项不可修改", detail={"key": key})
        return spec

    def _view(self, spec: SettingSpec, override: Any) -> SettingView:
        return SettingView(
            key=spec.key,
            label=spec.label,
            value=spec.read(self._settings),
            kind=spec.kind,
            scope=spec.scope,
            source="override" if override is not None else "default",
            note=spec.note,
            minimum=spec.minimum,
            maximum=spec.maximum,
        )

    def _write_back(self, spec: SettingSpec, value: Any) -> None:
        """按字段路径写回进程设置（父级是 pydantic 子模型，直接赋值即生效）。"""
        parent: Any = self._settings
        for name in spec.path[:-1]:
            parent = getattr(parent, name)
        setattr(parent, spec.path[-1], value)


__all__ = [
    "MUTABLE_SETTINGS",
    "SPECS_BY_KEY",
    "SettingSpec",
    "SettingView",
    "SettingsStore",
]
