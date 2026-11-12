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

from sqlalchemy import delete, select

from app.core.config import Settings
from app.core.errors import InputError
from app.core.logging import get_logger, log_event
from app.db.models import SettingRecord
from app.db.session import Database

logger = get_logger(__name__)

#: 默认租户 ID（一期单机部署的唯一租户；新库由账号服务启动时创建）。
DEFAULT_TENANT_ID = 1


@dataclass(frozen=True, slots=True)
class SettingSpec:
    """一条可调设置的定义。"""

    key: str
    #: 在 :class:`~app.core.config.Settings` 上的字段路径。
    path: tuple[str, ...]
    label: str
    kind: str  # "bool" | "int" | "float" | "str"
    scope: str = "basic"
    minimum: float | None = None
    maximum: float | None = None
    unit: str = ""
    note: str = ""
    #: 是否需要重启服务才真正生效（例如底层 HTTP 客户端的超时在建连时固定）。
    #:
    #: 如实标注而不是假装「立即生效」：改完没效果却没人知道为什么，是最坏的体验。
    restart_required: bool = False
    #: 是否属于凭证类值：日志与审计里必须遮蔽，绝不写入明文。
    secret: bool = False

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

        if self.kind == "str":
            if not isinstance(raw, str):
                raise InputError("该设置必须是文本", detail={"key": self.key})
            value = raw.strip()
            # 空串表示「清空该设置」（例如停用常驻票据后不想留着旧值）。
            if not value:
                return ""
            if self.minimum is not None and len(value) < self.minimum:
                raise InputError(
                    f"{self.label}长度不能小于 {int(self.minimum)} 个字符",
                    detail={"key": self.key},
                )
            if self.maximum is not None and len(value) > self.maximum:
                raise InputError(
                    f"{self.label}长度不能大于 {int(self.maximum)} 个字符",
                    detail={"key": self.key},
                )
            if any(ord(char) < 32 or ord(char) == 127 for char in value):
                raise InputError("该设置不能包含控制字符", detail={"key": self.key})
            return value

        if isinstance(raw, bool):
            raise InputError("该设置必须是数字", detail={"key": self.key})

        if self.kind == "float":
            try:
                number = float(raw)
            except (TypeError, ValueError) as exc:
                raise InputError("该设置必须是数字", detail={"key": self.key}, cause=exc) from exc
            # 秒级参数保留一位小数即可，避免浮点噪声写进库与界面。
            value: Any = round(number, 2)
        else:
            try:
                value = int(raw)
            except (TypeError, ValueError) as exc:
                raise InputError("该设置必须是整数", detail={"key": self.key}, cause=exc) from exc

        if self.minimum is not None and value < self.minimum:
            raise InputError(f"{self.label}不能小于 {self.minimum:g}", detail={"key": self.key})
        if self.maximum is not None and value > self.maximum:
            raise InputError(f"{self.label}不能大于 {self.maximum:g}", detail={"key": self.key})
        return value


#: 设置分组标题（前端据此分节展示）。
SCOPE_LABELS: dict[str, str] = {
    "basic": "基础判定",
    "service": "服务开关",
    "report": "举报与验证",
    "crawler": "抓取与合规",
    "schedule": "周期任务",
    "abuse": "反滥用",
    "ai": "AI 研判",
    "ui": "界面显示",
}

#: 允许在管理后台调整的设置白名单。
#:
#: 取舍原则：只暴露**改了真的会有变化**的参数。底层客户端在构造时固定的参数
#: （例如 HTTP 连接超时）也允许改，但会标记 ``restart_required`` 并在界面提示；
#: 数据库地址、主密钥、SSRF 策略等安全边界**永不开放**。
MUTABLE_SETTINGS: tuple[SettingSpec, ...] = (
    # -- 基础判定 ---------------------------------------------------------
    SettingSpec(
        key="protection_level",
        path=("protection_level",),
        label="保护等级",
        kind="int",
        scope="basic",
        minimum=0,
        maximum=5,
        note=(
            "决定 goto 的动作力度与投入的检测能力：0 不处理 / 1 仅对高危及以上提示 / "
            "2–4 对中等及以上分别确认 1/2/3 次 / 5 直接拦截。"
        ),
    ),
    SettingSpec(
        key="goto.decision_timeout_ms",
        path=("goto", "decision_timeout_ms"),
        label="判定时间预算",
        kind="int",
        scope="basic",
        unit="毫秒",
        minimum=50,
        maximum=30_000,
        note="2 级判定含 robots + 抓页 + TLS 三次往返；预算太小会让判定频繁退化为「无法判定」。",
    ),
    SettingSpec(
        key="goto.max_redirect_hops",
        path=("goto", "max_redirect_hops"),
        label="最大跳转层数",
        kind="int",
        scope="basic",
        unit="跳",
        minimum=1,
        maximum=10,
        note="超过该层数即判为风险；每一跳都会重新做 SSRF 校验。",
    ),
    SettingSpec(
        key="goto.ticket_ttl_seconds",
        path=("goto", "ticket_ttl_seconds"),
        label="续行票据有效期",
        kind="int",
        scope="basic",
        unit="秒",
        minimum=30,
        maximum=3600,
        note="用户确认后用于继续访问的一次性票据；越短越安全，但过短会让用户来不及点击。",
    ),
    SettingSpec(
        key="goto.human_verify_from_level",
        path=("goto", "human_verify_from_level"),
        label="从该等级起要求人机验证",
        kind="int",
        scope="basic",
        minimum=0,
        maximum=5,
        note="默认 3；设为 2 会让所有可疑站点都要验证，显著影响正常体验。",
    ),
    # -- 服务开关 ---------------------------------------------------------
    SettingSpec(
        key="features.goto_enabled",
        path=("features", "goto_enabled"),
        label="启用中转判定",
        kind="bool",
        scope="service",
        note="关闭后 /api/v1/goto 返回明确的「功能未启用」（403）。",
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
        key="schedule.enabled",
        path=("schedule", "enabled"),
        label="启用周期任务",
        kind="bool",
        scope="service",
        note="开启后需启动调度器（本页保存或「服务」页开关均会联动）。",
    ),
    # -- 举报与验证 -------------------------------------------------------
    SettingSpec(
        key="report.human_verify_ttl_seconds",
        path=("report", "human_verify_ttl_seconds"),
        label="举报人机验证票据有效期",
        kind="int",
        scope="report",
        unit="秒",
        minimum=30,
        maximum=3600,
        note="举报提交时人机验证票据的有效期；与中转续行票据相互独立。",
    ),
    SettingSpec(
        key="report.standing_ticket_enabled",
        path=("report", "standing_ticket_enabled"),
        label="启用常驻验证票据",
        kind="bool",
        scope="report",
        note="关闭时只接受短时效挑战票据；开启后知道常驻票据的人都能跳过举报人机验证，请谨慎使用。",
    ),
    SettingSpec(
        key="report.standing_ticket",
        path=("report", "standing_ticket"),
        label="常驻验证票据",
        kind="str",
        scope="report",
        unit="字符",
        minimum=8,
        maximum=128,
        note="人工设置、长期有效的固定票据，适合受控渠道/内部联调；留空时不生效。",
        secret=True,
    ),
    # -- 抓取与合规 -------------------------------------------------------
    SettingSpec(
        key="crawler.respect_robots",
        path=("crawler", "respect_robots"),
        label="遵从 robots.txt",
        kind="bool",
        scope="crawler",
        note="关闭即停止遵守爬虫规范，仅应在本方自有资产上临时使用。",
    ),
    SettingSpec(
        key="crawler.max_body_bytes",
        path=("crawler", "max_body_bytes"),
        label="单页体积上限",
        kind="int",
        scope="crawler",
        unit="字节",
        minimum=1024,
        maximum=10 * 1024 * 1024,
        note="超出部分直接截断，防止超大响应打爆内存。默认 2 MiB。",
    ),
    SettingSpec(
        key="crawler.timeout_seconds",
        path=("crawler", "timeout_seconds"),
        label="抓取超时",
        kind="float",
        scope="crawler",
        unit="秒",
        minimum=1,
        maximum=120,
        note="HTTP 客户端的连接超时；修改后需重启服务才生效。",
        restart_required=True,
    ),
    # -- 周期任务 ---------------------------------------------------------
    SettingSpec(
        key="schedule.typosquat_scan_seconds",
        path=("schedule", "typosquat_scan_seconds"),
        label="形近域名扫描间隔",
        kind="int",
        scope="schedule",
        unit="秒",
        minimum=10,
        maximum=604_800,
        note="默认 60 秒（1 分钟）。保存后调度器会立即按新间隔重建任务。",
    ),
    SettingSpec(
        key="schedule.new_domain_watch_seconds",
        path=("schedule", "new_domain_watch_seconds"),
        label="新注册域名监控间隔",
        kind="int",
        scope="schedule",
        unit="秒",
        minimum=10,
        maximum=604_800,
        note="默认 60 秒（1 分钟）；需要配置情报源才会真正产出。",
    ),
    SettingSpec(
        key="schedule.content_check_seconds",
        path=("schedule", "content_check_seconds"),
        label="历史命中重扫间隔",
        kind="int",
        scope="schedule",
        unit="秒",
        minimum=10,
        maximum=604_800,
        note="默认 60 秒（1 分钟）。重扫只升不降，不会把已确认的结论改弱。",
    ),
    SettingSpec(
        key="schedule.forensics_seconds",
        path=("schedule", "forensics_seconds"),
        label="取证补齐间隔",
        kind="int",
        scope="schedule",
        unit="秒",
        minimum=10,
        maximum=604_800,
        note="默认 60 秒（1 分钟），只处理尚无证据的命中。",
    ),
    SettingSpec(
        key="schedule.abuse_report_seconds",
        path=("schedule", "abuse_report_seconds"),
        label="举报留痕间隔",
        kind="int",
        scope="schedule",
        unit="秒",
        minimum=10,
        maximum=604_800,
        note="默认 60 秒（1 分钟）；仅处理人工已确认的命中，且永远只演练。",
    ),
    SettingSpec(
        key="schedule.task_timeout_seconds",
        path=("schedule", "task_timeout_seconds"),
        label="单任务执行上限",
        kind="int",
        scope="schedule",
        unit="秒",
        minimum=5,
        maximum=7200,
        note="超时即中止并记为失败，避免某个任务卡死调度器。",
    ),
    SettingSpec(
        key="schedule.max_probe_per_scan",
        path=("schedule", "max_probe_per_scan"),
        label="单轮扫描候选上限",
        kind="int",
        scope="schedule",
        unit="个",
        minimum=1,
        maximum=1000,
        note="形近域名空间在百万量级，必须限流；调大意味着单轮更久、请求更多。",
    ),
    SettingSpec(
        key="schedule.max_findings_per_run",
        path=("schedule", "max_findings_per_run"),
        label="单轮落库命中上限",
        kind="int",
        scope="schedule",
        unit="条",
        minimum=1,
        maximum=500,
        note="超出部分下一轮继续；防止一次扫描把库与处置链压满。",
    ),
    SettingSpec(
        key="schedule.max_assessments_per_run",
        path=("schedule", "max_assessments_per_run"),
        label="单轮重扫上限",
        kind="int",
        scope="schedule",
        unit="条",
        minimum=1,
        maximum=1000,
        note="历史命中重扫一次最多处理多少条。",
    ),
    # -- 反滥用 -----------------------------------------------------------
    SettingSpec(
        key="abuse.rate_per_minute",
        path=("abuse", "rate_per_minute"),
        label="接口限流（每分钟）",
        kind="int",
        scope="abuse",
        unit="次",
        minimum=1,
        maximum=100_000,
        note="按「IP + UA + 路径」派生指纹计数，不落明文 IP；修改后需重启服务才生效。",
        restart_required=True,
    ),
    SettingSpec(
        key="abuse.burst",
        path=("abuse", "burst"),
        label="限流突发额度",
        kind="int",
        scope="abuse",
        unit="次",
        minimum=0,
        maximum=100_000,
        note="令牌桶容量；修改后需重启服务才生效。",
        restart_required=True,
    ),
    SettingSpec(
        key="abuse.suspicious_delay_ms_min",
        path=("abuse", "suspicious_delay_ms_min"),
        label="可疑流量最小延迟",
        kind="int",
        scope="abuse",
        unit="毫秒",
        minimum=0,
        maximum=10_000,
    ),
    SettingSpec(
        key="abuse.suspicious_delay_ms_max",
        path=("abuse", "suspicious_delay_ms_max"),
        label="可疑流量最大延迟",
        kind="int",
        scope="abuse",
        unit="毫秒",
        minimum=0,
        maximum=10_000,
        note="最小值不能大于最大值；保存时会整批校验。",
    ),
    # -- AI 研判 ----------------------------------------------------------
    SettingSpec(
        key="ai.detection_enabled",
        path=("ai", "detection_enabled"),
        label="启用 AI 研判",
        kind="bool",
        scope="ai",
        note="规则评分落在可疑灰区（35–59 分）时，用文本模型复核并最多加 20 分；关闭后不消耗任何模型额度。",
    ),
    SettingSpec(
        key="ai.judgement_timeout_seconds",
        path=("ai", "judgement_timeout_seconds"),
        label="单次 AI 研判超时",
        kind="float",
        scope="ai",
        unit="秒",
        minimum=1,
        maximum=60,
        note="超时按能力失败降级（记录「未做 AI 复核」），不会阻塞整体判定。",
    ),
    SettingSpec(
        key="ai.max_text_chars",
        path=("ai", "max_text_chars"),
        label="AI 研判文本上限",
        kind="int",
        scope="ai",
        unit="字符",
        minimum=500,
        maximum=8000,
        note="只把正文前 N 个字符发给模型；调小可显著降低 token 消耗。",
    ),
    # -- 界面显示 ---------------------------------------------------------
    SettingSpec(
        key="ui.findings_page_size",
        path=("ui", "findings_page_size"),
        label="命中记录每页条数",
        kind="int",
        scope="ui",
        unit="条",
        minimum=5,
        maximum=200,
        note="日志页命中列表的分页大小；保存后回到日志页点「刷新」即可生效。",
    ),
    SettingSpec(
        key="ui.log_page_size",
        path=("ui", "log_page_size"),
        label="日志每页条数",
        kind="int",
        scope="ui",
        unit="条",
        minimum=5,
        maximum=200,
        note="后台任务 / 审计 / 举报留痕 / 举报投稿四类日志各自独立分页的大小。",
    ),
)

SPECS_BY_KEY: dict[str, SettingSpec] = {spec.key: spec for spec in MUTABLE_SETTINGS}

#: 一期按分钟保存的周期任务键 → 二期按秒的新键。
#:
#: 只做一次性的键迁移，不改配置对象本身：旧值 ×60 后写入新键，旧键删除。
#: 这样升级后不会出现「用户以为还是 720 分钟、实际回到默认 12 小时」的静默回退。
LEGACY_SCHEDULE_KEYS: dict[str, str] = {
    "schedule.typosquat_scan_minutes": "schedule.typosquat_scan_seconds",
    "schedule.new_domain_watch_minutes": "schedule.new_domain_watch_seconds",
    "schedule.content_check_minutes": "schedule.content_check_seconds",
    "schedule.forensics_minutes": "schedule.forensics_seconds",
    "schedule.abuse_report_minutes": "schedule.abuse_report_seconds",
}


def is_secret_setting(key: str) -> bool:
    """该设置项是否属于凭证类（日志/审计必须遮蔽）。"""
    spec = SPECS_BY_KEY.get(key)
    return bool(spec and spec.secret)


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
    minimum: float | None = None
    maximum: float | None = None
    unit: str = ""
    restart_required: bool = False
    #: 凭证类设置：前端据此使用密码输入框；审计与日志中值始终遮蔽。
    secret: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "label": self.label,
            "value": self.value,
            "kind": self.kind,
            "scope": self.scope,
            "scope_label": SCOPE_LABELS.get(self.scope, self.scope),
            "source": self.source,
            "note": self.note,
            "minimum": self.minimum,
            "maximum": self.maximum,
            "unit": self.unit,
            "restart_required": self.restart_required,
            "secret": self.secret,
        }


def _validate_ranges(pending: list[tuple[SettingSpec, Any]], settings: Settings) -> None:
    """跨字段校验（单字段的范围检查已在 :meth:`SettingSpec.coerce` 里做过）。

    目前只有一对：``abuse.suspicious_delay_ms_min`` 不得大于 ``..._max``。
    只在用户**同时**改了一项时也要校验：拿另一项的当前值一起比较，
    否则「先把 min 调到 900、再单独把 max 调到 100」这种顺序操作能绕过约束。
    """
    updates = {spec.key: value for spec, value in pending}
    if not updates.keys() & {
        "abuse.suspicious_delay_ms_min",
        "abuse.suspicious_delay_ms_max",
    }:
        return

    minimum = updates.get("abuse.suspicious_delay_ms_min", settings.abuse.suspicious_delay_ms_min)
    maximum = updates.get("abuse.suspicious_delay_ms_max", settings.abuse.suspicious_delay_ms_max)
    if minimum > maximum:
        raise InputError(
            "可疑流量最小延迟不能大于最大延迟",
            detail={
                "min": minimum,
                "max": maximum,
            },
        )


class SettingsStore:
    """设置白名单的读写与运行时生效。

    租户隔离
    --------
    一期只有一个租户，键就是 ``settings`` 表的主键。二期允许多租户后，
    如果给表加复合主键，SQLite 需要重建整张表，升级风险高；这里改用
    **存储键命名空间**：默认租户继续用原键（旧数据零迁移），其他租户用
    ``t<id>:<key>``。对外 API（``overrides`` / ``apply`` / ``reset``）仍以
    逻辑键工作，调用方无感知。

    只有默认租户的覆盖会写回进程级 :class:`Settings`：检测参数是部署级资源，
    托管租户的差异化权益由套餐/配额层裁决（模块 8），不应各自改全局检测强度。
    """

    def __init__(
        self,
        *,
        settings: Settings,
        database: Database,
        tenant_id: int = DEFAULT_TENANT_ID,
    ) -> None:
        self._settings = settings
        self._database = database
        self._tenant_id = int(tenant_id)
        # 构造时保存一份「部署基线」：之后界面覆盖只改 self._settings，
        # 重置时从这里恢复，而不是硬编码默认值 —— .env 里显式配置的值也应被尊重。
        self._defaults = settings.model_copy(deep=True)

    @property
    def settings(self) -> Settings:
        """被本存储覆盖的进程设置对象。"""
        return self._settings

    @property
    def tenant_id(self) -> int:
        return self._tenant_id

    def for_tenant(self, tenant_id: int) -> SettingsStore:
        """同一数据库、同一部署基线下的另一个租户视图。"""
        return SettingsStore(
            settings=self._settings,
            database=self._database,
            tenant_id=tenant_id,
        )

    # -- 读取 -------------------------------------------------------------

    def overrides(self) -> dict[str, Any]:
        """库内已有的覆盖值（逻辑键 → 值）。"""
        stored = [self._storage_key(spec.key) for spec in MUTABLE_SETTINGS]
        with self._database.session_scope() as session:
            rows = list(
                session.execute(
                    select(SettingRecord).where(SettingRecord.key.in_(stored))
                ).scalars()
            )
        return {self._logical_key(row.key): row.value for row in rows}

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

        _validate_ranges(pending, self._settings)

        with self._database.session_scope() as session:
            for spec, value in pending:
                storage_key = self._storage_key(spec.key)
                row = session.get(SettingRecord, storage_key)
                if row is None:
                    session.add(SettingRecord(key=storage_key, value=value, scope=spec.scope))
                else:
                    row.value = value
                    row.scope = spec.scope

        for spec, value in pending:
            if self._is_default:
                self._write_back(spec, value)
            log_event(
                logger,
                logging.INFO,
                "设置已更新",
                key=spec.key,
                # 凭证类设置只记录「改过」，不把明文写进日志。
                value="***" if spec.secret else value,
                scope=spec.scope,
                tenant_id=self._tenant_id,
            )

        overrides = self.overrides()
        return [self._view(spec, overrides.get(spec.key, None)) for spec, _ in pending]

    def reset(self, *, scope: str = "") -> tuple[list[SettingView], int]:
        """把可调设置恢复为部署基线（启动时的 ``.env`` / 代码默认值）。

        ``scope`` 为空时重置全部；传分组键（如 ``schedule``）时只重置该卡片，
        这是设置页「每个分类各自重置」的后端落点。只清除
        :data:`MUTABLE_SETTINGS` 里键的库内覆盖，不触碰资产、名单、
        模型供应商等业务数据 —— 「重置参数」不应该变成「清空业务配置」。
        未知键（历史遗留或未来版本写入）原样保留，避免误删无法识别的数据。

        :raises InputError: 未知的设置分组。
        """
        target = (scope or "").strip()
        if target and target not in SCOPE_LABELS:
            raise InputError("未知的设置分组", detail={"scope": target})
        specs = [spec for spec in MUTABLE_SETTINGS if not target or spec.scope == target]
        keys = [self._storage_key(spec.key) for spec in specs]
        with self._database.session_scope() as session:
            session.execute(delete(SettingRecord).where(SettingRecord.key.in_(keys)))

        for spec in specs:
            if self._is_default:
                self._write_back(spec, spec.read(self._defaults))

        log_event(
            logger,
            logging.WARNING,
            "可调设置已恢复默认",
            scope=target or "all",
            count=len(keys),
            tenant_id=self._tenant_id,
        )
        # 返回「当前全部视图」与「本次实际重置条数」：分组重置时两者不同。
        return self.current(), len(keys)

    def load(self) -> list[str]:
        """把库内覆盖值应用到进程设置（启动期调用）。

        只有默认租户的覆盖会生效：进程级 :class:`Settings` 是部署基线，
        非默认租户的差异化参数由套餐/配额层解释。坏行（键不在白名单、值不合法、
        字段缺失）只跳过并留下告警 —— 一份坏配置不该让服务起不来。
        """
        if not self._is_default:
            log_event(
                logger,
                logging.WARNING,
                "非默认租户的设置覆盖不写回进程设置",
                tenant_id=self._tenant_id,
            )
            return []
        self._migrate_legacy_schedule_keys()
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

    def _migrate_legacy_schedule_keys(self) -> int:
        """把一期按分钟保存的周期任务覆盖值迁移为秒（幂等）。

        规则：
        * 新键不存在 → 旧值 ×60 写入新键；
        * 新键已存在 → **以新键为准**，只删除旧键（避免覆盖用户升级后调过的值）；
        * 旧值非法 → 只删除并告警，不让坏数据卡住启动；
        * 换算后越界 → 夹到 10..604800 秒，并在日志里说明。
        """
        migrated = 0
        with self._database.session_scope() as session:
            rows = list(
                session.execute(
                    select(SettingRecord).where(SettingRecord.key.in_(LEGACY_SCHEDULE_KEYS))
                ).scalars()
            )
            for row in rows:
                target_key = LEGACY_SCHEDULE_KEYS[row.key]
                raw = row.value
                if isinstance(raw, bool) or not isinstance(raw, int | float):
                    log_event(
                        logger,
                        logging.WARNING,
                        "忽略非法的旧版周期任务间隔，已清理",
                        key=row.key,
                    )
                    session.delete(row)
                    continue
                seconds = round(float(raw) * 60)
                clamped = max(10, min(604_800, seconds))
                if clamped != seconds:
                    log_event(
                        logger,
                        logging.WARNING,
                        "旧版周期任务间隔超出新范围，已夹到边界",
                        key=row.key,
                        seconds=clamped,
                    )
                existing = session.get(SettingRecord, target_key)
                if existing is None:
                    session.add(SettingRecord(key=target_key, value=clamped, scope="schedule"))
                    migrated += 1
                else:
                    log_event(
                        logger,
                        logging.INFO,
                        "新旧周期任务间隔同时存在，以新键为准",
                        legacy_key=row.key,
                        key=target_key,
                    )
                session.delete(row)
        if migrated:
            log_event(
                logger,
                logging.WARNING,
                "已把旧版分钟级周期任务间隔迁移为秒",
                count=migrated,
            )
        return migrated

    # -- 内部 -------------------------------------------------------------

    @property
    def _is_default(self) -> bool:
        return self._tenant_id == DEFAULT_TENANT_ID

    def _storage_key(self, logical_key: str) -> str:
        """逻辑键 → 存储键（默认租户沿用原键，旧数据零迁移）。"""
        if self._is_default:
            return logical_key
        return f"t{self._tenant_id}:{logical_key}"

    def _logical_key(self, storage_key: str) -> str:
        """存储键 → 逻辑键（只解析本租户前缀）。"""
        if self._is_default:
            return storage_key
        prefix = f"t{self._tenant_id}:"
        return storage_key[len(prefix) :] if storage_key.startswith(prefix) else storage_key

    def _spec(self, key: str) -> SettingSpec:
        spec = SPECS_BY_KEY.get(key)
        if spec is None:
            raise InputError("该设置项不可修改", detail={"key": key})
        return spec

    def _view(self, spec: SettingSpec, override: Any) -> SettingView:
        # 默认租户的覆盖已写回进程设置，直接读进程值最准确；非默认租户
        # 不写回全局，因此以库内覆盖值作为「当前生效值」。
        value = (
            override
            if (override is not None and not self._is_default)
            else spec.read(self._settings)
        )
        return SettingView(
            key=spec.key,
            label=spec.label,
            value=value,
            kind=spec.kind,
            scope=spec.scope,
            source="override" if override is not None else "default",
            note=spec.note,
            minimum=spec.minimum,
            maximum=spec.maximum,
            unit=spec.unit,
            restart_required=spec.restart_required,
            secret=spec.secret,
        )

    def _write_back(self, spec: SettingSpec, value: Any) -> None:
        """按字段路径写回进程设置（父级是 pydantic 子模型，直接赋值即生效）。"""
        parent: Any = self._settings
        for name in spec.path[:-1]:
            parent = getattr(parent, name)
        setattr(parent, spec.path[-1], value)


__all__ = [
    "DEFAULT_TENANT_ID",
    "MUTABLE_SETTINGS",
    "SCOPE_LABELS",
    "SPECS_BY_KEY",
    "SettingSpec",
    "SettingView",
    "SettingsStore",
    "is_secret_setting",
]
