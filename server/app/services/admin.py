"""本地管理后台的服务层（方案 §5「本地管理后台」）。

七个模块对应七个页面
--------------------
============  ============================  ==================================
页面          方法                          说明
============  ============================  ==================================
首页          :meth:`overview`             计数、风险分布、能力与调度状态
服务          :meth:`service_state`        功能开关 + 各能力健康 + 立即执行任务
模型          :meth:`providers`            供应商 CRUD（密钥只进不出）、路由视图
名单          :meth:`assets` 等            受保护资产与黑白名单维护
设置          :meth:`settings_view`        白名单设置项读写（立即生效）
日志          :meth:`logs`                命中 / 任务 / 审计 / 举报留痕查询
更新          :meth:`updates`             版本、数据占用、自检项
============  ============================  ==================================

三条不可越过的红线
------------------
1. **只在本机可用**：本服务只在 ``local`` 模式下被装配（路由层还有模式门控），
   公网模式既不挂路由也不启动调度器。
2. **密钥只进不出**：供应商 API 密钥只接受写入与「遮蔽展示」，任何返回体都不含
   明文或密文（见 :meth:`_provider_view`）。
3. **每个写操作都留审计**：:meth:`_audit` 落 ``audit_logs``，记录动作、目标、
   操作者与**带盐哈希后的客户端标识**（不落明文 IP）。
"""

from __future__ import annotations

import asyncio
import logging
import os
import shutil
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from contextlib import nullcontext
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import case, delete, func, or_, select, update

from app import RELEASE_STAGE, __version__
from app.core.config import Settings
from app.core.degradation import (
    CAPABILITY_LABELS,
    CAPABILITY_STATE_LABELS,
    CapabilityRegistry,
)
from app.core.errors import ConflictError, InputError, NotFoundError, TrueSightError
from app.core.logging import get_logger, log_event
from app.core.security import SecretBox, SecurityServices, hash_identifier, mask_secret
from app.db.base import utcnow
from app.db.enums import (
    AssetKind,
    FindingSource,
    FindingStatus,
    Intent,
    ListEntryKind,
    ListType,
    LlmPurpose,
    RiskLevel,
    SubmissionStatus,
    TaskKind,
    TaskStatus,
)
from app.db.models import (
    AbuseReportRecord,
    AuditLogRecord,
    DashboardEvent,
    Finding,
    FindingEvidence,
    ListEntry,
    LlmProviderRecord,
    ProtectedAsset,
    ReportSubmission,
    SettingRecord,
    TaskRecord,
)
from app.db.session import Database
from app.llm.assembly import (
    AI_FEATURES,
    AI_PURPOSE_DEGRADATION,
    CORE_AI_PURPOSES,
    DEFAULT_TIMEOUT_SECONDS,
    PURPOSE_GUIDE,
    assemble_registry,
    encrypt_api_key,
    purpose_coverage,
)
from app.scheduler.service import SchedulerService
from app.services.abuse import AbuseService
from app.services.disposition import DispositionService
from app.services.findings import FindingRecorder, fingerprint_for, sync_dashboard_event
from app.services.list_import import MAX_LINES, parse_list_file
from app.services.lists import ListRepository
from app.services.log_export import (
    DEFAULT_EXPORT_ROWS,
    clamp_export_limit,
    export_filename,
    media_type_for,
    project_rows,
    to_csv,
    to_json,
)
from app.services.plans import EntitlementService
from app.services.settings_store import DEFAULT_TENANT_ID, SettingsStore, is_secret_setting
from app.utils.urls import normalize_url

logger = get_logger(__name__)

#: 审计动作名（前端「日志」页按它筛选）。
ACTION_SETTINGS_UPDATE = "settings.update"
ACTION_SETTINGS_RESET = "settings.reset"
ACTION_SERVICE_TOGGLE = "service.toggle"
ACTION_PROVIDER_CREATE = "provider.create"
ACTION_PROVIDER_UPDATE = "provider.update"
ACTION_PROVIDER_DELETE = "provider.delete"
ACTION_ASSET_CREATE = "asset.create"
ACTION_ASSET_UPDATE = "asset.update"
ACTION_ASSET_DISABLE = "asset.disable"
ACTION_ASSET_DELETE = "asset.delete"
ACTION_LIST_CREATE = "list.create"
ACTION_LIST_UPDATE = "list.update"
ACTION_LIST_DELETE = "list.delete"
ACTION_LIST_BATCH_CREATE = "list.batch_create"
ACTION_LIST_BATCH_DELETE = "list.batch_delete"
ACTION_LIST_IMPORT = "list.import"
ACTION_BRAND_PROFILE_CAPTURE = "brand_profile.capture"
ACTION_BRAND_PROFILE_DELETE = "brand_profile.delete"
ACTION_LOG_EXPORT = "log.export"
ACTION_FINDING_REVIEW = "finding.review"
ACTION_FINDING_DISPOSE = "finding.dispose"
ACTION_FINDING_CLEAR = "finding.clear"
ACTION_FINDING_PROCESS = "finding.process"
ACTION_INTEL_CLIENT_CREATE = "intel.client_create"
ACTION_INTEL_CLIENT_DISABLE = "intel.client_disable"
ACTION_INTEL_FETCH = "intel.fetch"
ACTION_ABUSE_CONFIRM = "abuse.confirm"
ACTION_SUBMISSION_REVIEW = "submission.review"
ACTION_TASK_RUN = "task.run"
ACTION_STORAGE_OPEN = "storage.open"
ACTION_STORAGE_CLEAN = "storage.clean"

#: 存储页展示的目录（顺序即前端展示顺序）。
STORAGE_SCOPES: tuple[tuple[str, str, bool], ...] = (
    ("db", "数据库", False),
    ("evidence", "证据文件", False),
    ("logs", "运行日志", True),
    ("runtime", "运行时临时文件", True),
)
#: 允许打开的目录键。
STORAGE_TARGETS: frozenset[str] = frozenset(
    ["data", *(key for key, _label, _cleanable in STORAGE_SCOPES)]
)
#: 允许清理的目录键：证据与数据库一律不提供一键清理。
STORAGE_CLEANABLE: frozenset[str] = frozenset(
    key for key, _label, cleanable in STORAGE_SCOPES if cleanable
)

#: 默认查询条数。
DEFAULT_LIMIT = 50

#: 命中列表允许的排序字段（白名单，拒绝任意列名进入 SQL）。
FINDING_SORT_FIELDS: frozenset[str] = frozenset(
    {"last_seen_at", "first_seen_at", "score", "risk_level", "domain"}
)
#: 风险等级的业务排序权重（数字越大越危险）：升序 = 从「未判定」到「严重」，
#: 降序 = 严重优先。不能用字符串字典序（``high`` 会排在 ``critical`` 前面）。
RISK_SORT_ORDER = {
    RiskLevel.UNKNOWN: 0,
    RiskLevel.LOW: 1,
    RiskLevel.MEDIUM: 2,
    RiskLevel.HIGH: 3,
    RiskLevel.CRITICAL: 4,
}
MAX_LIMIT = 500

#: 合法的模型分工名（写入时校验，避免脏键进入路由）。
PURPOSE_NAMES: tuple[str, ...] = tuple(member.name for member in LlmPurpose)


class AdminService:
    """管理后台的读写编排。"""

    def __init__(
        self,
        *,
        settings: Settings,
        database: Database,
        security: SecurityServices,
        lists: ListRepository,
        recorder: FindingRecorder,
        capability_registry: CapabilityRegistry,
        settings_store: SettingsStore,
        scheduler: SchedulerService | None = None,
        abuse: AbuseService | None = None,
        disposition: DispositionService | None = None,
        secret_box: SecretBox | None = None,
        folder_opener: Callable[[Path], None] | None = None,
        entitlements: EntitlementService | None = None,
        tenant_id: int = DEFAULT_TENANT_ID,
    ) -> None:
        self._settings = settings
        self._database = database
        self._security = security
        self._lists = lists
        self._recorder = recorder
        self._registry = capability_registry
        self._store = settings_store
        self._scheduler = scheduler
        self._abuse = abuse
        self._disposition = disposition
        self._secret_box = secret_box or security.secret_box
        # 打开目录属于系统行为，测试注入假实现，生产用平台默认文件管理器。
        self._folder_opener = folder_opener or _open_folder
        # 套餐配额：单机部署为内部无限配额；托管部署由套餐/覆盖裁决。
        self._entitlements = entitlements
        self._tenant_id = tenant_id

    # -- 首页 -------------------------------------------------------------

    def overview(self) -> dict[str, Any]:
        """首页所需的全部聚合指标。"""
        now = utcnow()
        with self._database.session_scope() as session:
            counts = {
                "findings": _count(session, Finding),
                "pending_review": _count(
                    session, Finding, Finding.status == FindingStatus.PENDING_REVIEW
                ),
                "confirmed": _count(session, Finding, Finding.status == FindingStatus.CONFIRMED),
                "reported": _count(session, Finding, Finding.status == FindingStatus.REPORTED),
                "submissions": _count(session, ReportSubmission),
                "abuse_records": _count(session, AbuseReportRecord),
                "evidence_rows": _count(session, FindingEvidence),
                "protected_assets": _count(session, ProtectedAsset),
                "list_entries": _count(session, ListEntry),
            }
            by_risk = _group_counts(session, Finding.risk_level)
            by_status = _group_counts(session, Finding.status)
            by_intent = _group_counts(session, Finding.intent)
            tasks_24h = _count(
                session, TaskRecord, TaskRecord.created_at >= now - timedelta(hours=24)
            )
            tasks_failed = _count(
                session,
                TaskRecord,
                TaskRecord.status == TaskStatus.FAILED,
            )
            evidence_bytes = (
                session.execute(select(func.coalesce(func.sum(FindingEvidence.size_bytes), 0)))
            ).scalar_one()
            newest = session.execute(
                select(Finding.last_seen_at).order_by(Finding.last_seen_at.desc()).limit(1)
            ).scalar_one_or_none()

        return {
            "generated_at": now.isoformat() + "Z",
            "counts": counts,
            "by_risk": by_risk,
            "by_status": by_status,
            "by_intent": by_intent,
            "tasks": {"last_24h": int(tasks_24h), "failed": int(tasks_failed)},
            "evidence_bytes": int(evidence_bytes or 0),
            "last_finding_at": newest.isoformat() + "Z" if newest is not None else None,
            "protection_level": self._settings.protection_level,
            "mode": self._settings.mode.value,
        }

    # -- 服务 -------------------------------------------------------------

    def service_state(self) -> dict[str, Any]:
        """服务页：功能开关、能力健康、外部依赖与调度状态。"""
        return {
            "features": self._settings.features.model_dump(),
            "protection_level": self._settings.protection_level,
            "capabilities": self.capabilities(),
            "services": {
                "llm": self._llm_status(),
                "abuse": self._abuse.describe() if self._abuse is not None else {"enabled": False},
                "scheduler": (
                    self._scheduler.describe()
                    if self._scheduler is not None
                    else {"running": False}
                ),
                "disposition": (
                    self._disposition.capabilities
                    if self._disposition is not None
                    else {"evidence": False, "reporting": False, "abuse": False}
                ),
            },
            "warnings": [
                *self._settings.security_warnings(),
                *self._settings.compatibility_warnings(),
            ],
        }

    def capabilities(self) -> list[dict[str, Any]]:
        """每个检测能力的当前状态（可供前端展示「熔断/降级」）。"""
        snapshot = self._registry.snapshot()
        return [
            {
                "capability": capability.value,
                # 中文主文案 + 英文稳定标识：界面以中文为主，排查时仍能对上日志。
                "label": CAPABILITY_LABELS.get(capability, capability.value),
                "state": status.state.value,
                "state_label": CAPABILITY_STATE_LABELS.get(status.state, status.state.value),
                "reason": status.reason,
                "failures": status.failures,
                "manual": status.manual,
            }
            for capability, status in sorted(snapshot.items(), key=lambda item: item[0].value)
        ]

    def set_feature(
        self, key: str, enabled: bool, *, client_key: str = "", actor: str = "local-admin"
    ) -> dict[str, Any]:
        """切换功能开关（含周期任务的启停联动）。

        :raises InputError: ``key`` 不是受支持的服务开关。
        """
        allowed = {
            "goto_enabled": "features.goto_enabled",
            "report_enabled": "features.report_enabled",
            "dashboard_enabled": "features.dashboard_enabled",
            "abuse_channel_enabled": "features.abuse_channel_enabled",
            "schedule_enabled": "schedule.enabled",
        }
        setting_key = allowed.get(key)
        if setting_key is None:
            raise InputError("未知的服务开关", detail={"key": key})

        views = self._store.apply({setting_key: enabled})
        scheduler_note = ""
        if setting_key == "schedule.enabled" and self._scheduler is not None:
            scheduler_note = self._toggle_scheduler(enabled)

        self._audit(
            ACTION_SERVICE_TOGGLE,
            target=key,
            detail={"enabled": enabled, "scheduler": scheduler_note},
            client_key=client_key,
            actor=actor,
        )
        return {
            "key": key,
            "enabled": enabled,
            "setting": views[0].as_dict(),
            "scheduler_note": scheduler_note,
        }

    async def run_task(
        self,
        kind: TaskKind,
        *,
        payload: Mapping[str, Any] | None = None,
        target_value: str = "",
        client_key: str = "",
        actor: str = "local-admin",
    ) -> dict[str, Any]:
        """立即执行一次后台任务。

        与定时触发走同一条路径（:class:`~app.scheduler.runner.TaskRunner`），
        因此同样会落 ``TaskRecord``，也同样是「失败不抛错、只留痕」。
        """
        if self._scheduler is None:
            raise ConflictError("本部署未装配调度器，无法执行后台任务")
        outcome = await self._scheduler.run_now(
            kind, payload=dict(payload or {}), target_value=target_value
        )
        self._audit(
            ACTION_TASK_RUN,
            target=kind.value,
            detail={"status": outcome.status.value, "findings": outcome.findings},
            client_key=client_key,
            actor=actor,
        )
        return outcome.as_dict()

    # -- 模型 -------------------------------------------------------------

    async def providers(self) -> dict[str, Any]:
        """模型页：供应商清单（密钥遮蔽）+ 当前装配结果。"""
        assembly = assemble_registry(database=self._database, secret_box=self._secret_box)
        try:
            result = assembly.as_dict()
        finally:
            # 装配会为每个供应商建 HTTP 客户端；只读展示完必须立刻释放。
            await assembly.registry.aclose()

        with self._database.session_scope() as session:
            rows = list(
                session.execute(
                    select(LlmProviderRecord).order_by(
                        LlmProviderRecord.priority.desc(), LlmProviderRecord.id
                    )
                ).scalars()
            )
            models = [self._provider_view(row) for row in rows]

        # 只有**实际参与路由**的供应商才计入分工覆盖：停用、缺密钥、缺模型的记录
        # 不能因为「界面上填过」就被当成已就绪。
        covered = purpose_coverage([config.purpose_models for config in assembly.registry.configs])
        missing = [name for name in CORE_AI_PURPOSES if name not in covered]
        return {
            "providers": models,
            "assembly": result,
            "timeout_seconds": DEFAULT_TIMEOUT_SECONDS,
            "purposes": list(PURPOSE_NAMES),
            "purpose_guide": [item.as_dict() for item in PURPOSE_GUIDE],
            "guidance": _ai_guidance(
                configured=bool(models),
                available=bool(result["available"]),
                missing=missing,
            ),
        }

    def create_provider(
        self,
        *,
        name: str,
        base_url: str,
        api_key: str,
        purpose_models: Mapping[str, str] | None = None,
        enabled: bool = True,
        priority: int = 0,
        notes: str = "",
        client_key: str = "",
        actor: str = "local-admin",
    ) -> dict[str, Any]:
        """新增供应商（密钥本地加密后入库）。

        :raises ConflictError: 同名供应商已存在。
        """
        clean_name = (name or "").strip()
        if not clean_name:
            raise InputError("供应商名称不能为空")

        with self._database.session_scope() as session:
            existing = session.execute(
                select(LlmProviderRecord).where(LlmProviderRecord.name == clean_name)
            ).scalar_one_or_none()
            if existing is not None:
                raise ConflictError("同名供应商已存在", detail={"name": clean_name})

            record = LlmProviderRecord(
                name=clean_name,
                base_url=(base_url or "").strip(),
                api_key_encrypted=self._encrypt(api_key),
                purpose_models=_clean_models(purpose_models),
                enabled=bool(enabled),
                priority=int(priority),
                notes=notes[:2000],
            )
            session.add(record)
            session.flush()
            view = self._provider_view(record)

        self._audit(
            ACTION_PROVIDER_CREATE,
            target=clean_name,
            detail={"base_url": view["base_url"], "models": view["purpose_models"]},
            client_key=client_key,
            actor=actor,
        )
        return view

    def update_provider(
        self,
        name: str,
        *,
        base_url: str | None = None,
        api_key: str | None = None,
        purpose_models: Mapping[str, str] | None = None,
        enabled: bool | None = None,
        priority: int | None = None,
        notes: str | None = None,
        client_key: str = "",
        actor: str = "local-admin",
    ) -> dict[str, Any]:
        """更新供应商；``api_key`` 为空表示保持原密钥不变。"""
        with self._database.session_scope() as session:
            record = session.execute(
                select(LlmProviderRecord).where(LlmProviderRecord.name == name)
            ).scalar_one_or_none()
            if record is None:
                raise NotFoundError("供应商不存在", detail={"name": name})

            if base_url is not None:
                record.base_url = base_url.strip()
            if api_key:
                record.api_key_encrypted = self._encrypt(api_key)
            if purpose_models is not None:
                record.purpose_models = _clean_models(purpose_models)
            if enabled is not None:
                record.enabled = bool(enabled)
            if priority is not None:
                record.priority = int(priority)
            if notes is not None:
                record.notes = notes[:2000]
            session.flush()
            view = self._provider_view(record)

        self._audit(
            ACTION_PROVIDER_UPDATE,
            target=name,
            detail={"base_url": view["base_url"], "key_rotated": bool(api_key)},
            client_key=client_key,
            actor=actor,
        )
        return view

    def delete_provider(
        self, name: str, *, client_key: str = "", actor: str = "local-admin"
    ) -> dict[str, Any]:
        """删除供应商。"""
        with self._database.session_scope() as session:
            record = session.execute(
                select(LlmProviderRecord).where(LlmProviderRecord.name == name)
            ).scalar_one_or_none()
            if record is None:
                raise NotFoundError("供应商不存在", detail={"name": name})
            session.delete(record)

        self._audit(ACTION_PROVIDER_DELETE, target=name, client_key=client_key, actor=actor)
        return {"name": name, "deleted": True}

    def _encrypt(self, api_key: str) -> str:
        if not api_key or not api_key.strip():
            raise InputError("API 密钥不能为空")
        return encrypt_api_key(self._secret_box, api_key.strip())

    def _provider_view(self, record: LlmProviderRecord) -> dict[str, Any]:
        """供应商视图：密钥只以遮蔽形式出现，密文本身绝不外传。"""
        return {
            "name": record.name,
            "base_url": record.base_url,
            "purpose_models": dict(record.purpose_models or {}),
            "enabled": bool(record.enabled),
            "priority": int(record.priority or 0),
            "notes": record.notes,
            "api_key": self._masked_key(record.api_key_encrypted),
            "key_configured": bool((record.api_key_encrypted or "").strip()),
        }

    def _masked_key(self, ciphertext: str) -> str:
        """解密后遮蔽展示（``sk-***xxxx``）。

        解不开（主密钥变更、密文损坏）时只回一句固定文案 —— 既不影响列表展示，
        也不回显任何密文片段。
        """
        if not ciphertext:
            return ""
        try:
            return mask_secret(self._secret_box.decrypt(ciphertext))
        except TrueSightError:
            return "已配置（无法解密）"

    # -- 名单 -------------------------------------------------------------

    def assets(self) -> list[dict[str, Any]]:
        """受保护资产清单。"""
        with self._database.session_scope() as session:
            rows = list(
                session.execute(select(ProtectedAsset).order_by(ProtectedAsset.id)).scalars()
            )
            return [_asset_view(row) for row in rows]

    def add_asset(
        self,
        *,
        value: str,
        kind: AssetKind = AssetKind.DOMAIN,
        label: str = "",
        brand_keywords: Sequence[str] = (),
        notes: str = "",
        client_key: str = "",
        actor: str = "local-admin",
    ) -> dict[str, Any]:
        """新增受保护资产；**自动进入白名单**（由名单快照的语义保证）。

        :raises ConflictError: 该资产已存在。
        :raises InputError: 资产值不是合法域名。
        """
        normalized = _normalize_asset(value)
        # 配额临界区：统计与插入必须串行，否则并发请求可以一起越过上限。
        guard = self._entitlements.asset_guard() if self._entitlements else nullcontext()
        with guard, self._database.session_scope() as session:
            existing = session.execute(
                select(ProtectedAsset).where(ProtectedAsset.value == normalized)
            ).scalar_one_or_none()
            if existing is not None:
                raise ConflictError("该资产已存在", detail={"value": normalized})

            if self._entitlements is not None:
                used = int(session.scalar(select(func.count()).select_from(ProtectedAsset)) or 0)
                self._entitlements.assert_asset_quota_in_session(session, self._tenant_id, used)

            record = ProtectedAsset(
                kind=kind,
                value=normalized,
                registrable_domain=normalized,
                label=(label or "").strip(),
                brand_keywords=_clean_keywords(brand_keywords),
                enabled=True,
                locked=True,
                notes=notes[:2000],
            )
            session.add(record)
            session.flush()
            view = _asset_view(record)

        self._lists.invalidate()
        self._audit(ACTION_ASSET_CREATE, target=normalized, client_key=client_key, actor=actor)
        return view

    def update_asset(
        self,
        asset_id: int,
        *,
        value: str | None = None,
        label: str | None = None,
        brand_keywords: Sequence[str] | None = None,
        enabled: bool | None = None,
        notes: str | None = None,
        client_key: str = "",
        actor: str = "local-admin",
    ) -> dict[str, Any]:
        """更新资产（域名、品牌名、关键词、启停、备注）。

        域名是资产的主标识：修改会同步更新可注册域与白名单身份。资产本身可删除
        （见 :meth:`delete_asset`）；停用只是保留在册、便于恢复。
        """
        with self._database.session_scope() as session:
            record = session.get(ProtectedAsset, asset_id)
            if record is None:
                raise NotFoundError("资产不存在", detail={"asset_id": asset_id})
            previous_value = record.value
            if value is not None:
                normalized = _normalize_asset(value)
                if normalized != record.value:
                    clash = session.execute(
                        select(ProtectedAsset).where(ProtectedAsset.value == normalized)
                    ).scalar_one_or_none()
                    if clash is not None:
                        raise ConflictError("该资产已存在", detail={"value": normalized})
                    record.value = normalized
                    record.registrable_domain = normalized
            if label is not None:
                record.label = label.strip()
            if brand_keywords is not None:
                record.brand_keywords = _clean_keywords(brand_keywords)
            if enabled is not None:
                record.enabled = bool(enabled)
            if notes is not None:
                record.notes = notes[:2000]
            session.flush()
            view = _asset_view(record)

        self._lists.invalidate()
        self._audit(
            ACTION_ASSET_UPDATE,
            target=view["value"],
            detail=(
                {"previous_value": previous_value} if previous_value != view["value"] else None
            ),
            client_key=client_key,
            actor=actor,
        )
        return view

    def disable_asset(
        self, asset_id: int, *, client_key: str = "", actor: str = "local-admin"
    ) -> dict[str, Any]:
        """停用资产（保留在册，便于随时恢复）。

        这里刻意不复用 :meth:`update_asset`：那会写两条审计（一条 update、一条
        disable），审计日志应当一因一果。
        """
        with self._database.session_scope() as session:
            record = session.get(ProtectedAsset, asset_id)
            if record is None:
                raise NotFoundError("资产不存在", detail={"asset_id": asset_id})
            record.enabled = False
            session.flush()
            view = _asset_view(record)

        self._lists.invalidate()
        self._audit(ACTION_ASSET_DISABLE, target=view["value"], client_key=client_key, actor=actor)
        return view

    def delete_asset(
        self, asset_id: int, *, client_key: str = "", actor: str = "local-admin"
    ) -> dict[str, Any]:
        """删除受保护资产（连同它的白名单身份一起移除）。

        删除是**破坏性且会立刻改变判定**的动作：被删掉的域名不再被当作自家资产，
        接下来对它的访问会走完整检测，很可能被判为可疑。因此：

        * 接口层要求显式 ``confirm=true``（见 ``app/api/local/lists.py``）；
        * 审计里记录删除前的完整信息，便于误删后重建；
        * 删空最后一个资产不会报错，但扫描任务会以「未配置受保护资产」明确跳过 ——
          这是可诊断的降级，而不是静默失效。
        """
        with self._database.session_scope() as session:
            record = session.get(ProtectedAsset, asset_id)
            if record is None:
                raise NotFoundError("资产不存在", detail={"asset_id": asset_id})
            snapshot = {
                "kind": record.kind.value,
                "value": record.value,
                "label": record.label,
                "brand_keywords": list(record.brand_keywords or []),
            }
            session.delete(record)

        self._lists.invalidate()
        self._audit(
            ACTION_ASSET_DELETE,
            target=snapshot["value"],
            detail=snapshot,
            client_key=client_key,
            actor=actor,
        )
        log_event(logger, logging.WARNING, "受保护资产已删除", value=snapshot["value"], actor=actor)
        return {"id": asset_id, "value": snapshot["value"], "deleted": True}

    def list_entries(self, *, list_type: ListType | None = None) -> list[dict[str, Any]]:
        """黑白名单与词典集条目。

        白名单视图会**额外列出受保护资产**：它们由名单快照自动视为白名单成员
        （见 ``ListRepository._load``），但并没有对应的 ``ListEntry`` 行。若不在这里
        合成展示，用户「刚添加的资产」在白名单表里会看起来凭空消失。
        这些合成行带 ``source="protected_asset"`` 与 ``editable=False``，
        编辑/删除仍回到「受保护资产」区，避免两套数据互相覆盖。
        """
        with self._database.session_scope() as session:
            statement = select(ListEntry).order_by(ListEntry.id)
            if list_type is not None:
                statement = statement.where(ListEntry.list_type == list_type)
            rows = list(session.execute(statement).scalars())
            views = [_list_view(row) for row in rows]
            if list_type in (None, ListType.WHITELIST):
                assets = list(
                    session.execute(select(ProtectedAsset).order_by(ProtectedAsset.id)).scalars()
                )
                views = [
                    {
                        # 负数 id 不会与真实条目冲突，前端据此把它们当作只读行。
                        "id": -asset.id,
                        "list_type": ListType.WHITELIST.value,
                        "kind": AssetKind.DOMAIN.value,
                        "value": asset.value,
                        "reason": "受保护资产（自动加入白名单）",
                        "enabled": bool(asset.enabled),
                        "expires_at": None,
                        "source": "protected_asset",
                        "editable": False,
                        "asset_id": asset.id,
                    }
                    for asset in assets
                ] + views
        return views

    def add_list_entry(
        self,
        *,
        list_type: ListType,
        kind: ListEntryKind,
        value: str,
        reason: str = "",
        expires_at: datetime | None = None,
        client_key: str = "",
        actor: str = "local-admin",
    ) -> dict[str, Any]:
        """新增名单条目。

        :raises ConflictError: 同类别同值条目已存在。
        """
        normalized = (value or "").strip().lower()
        if not normalized:
            raise InputError("名单条目值不能为空")

        with self._database.session_scope() as session:
            existing = session.execute(
                select(ListEntry)
                .where(ListEntry.list_type == list_type)
                .where(ListEntry.kind == kind)
                .where(ListEntry.value == normalized)
            ).scalar_one_or_none()
            if existing is not None:
                raise ConflictError("该名单条目已存在", detail={"value": normalized})

            record = ListEntry(
                list_type=list_type,
                kind=kind,
                value=normalized,
                reason=reason[:255],
                expires_at=expires_at,
                enabled=True,
            )
            session.add(record)
            session.flush()
            view = _list_view(record)

        self._lists.invalidate()
        self._audit(
            ACTION_LIST_CREATE,
            target=f"{list_type.value}:{normalized}",
            client_key=client_key,
            actor=actor,
        )
        return view

    def add_list_entries_batch(
        self,
        *,
        list_type: ListType,
        kind: ListEntryKind,
        values: Sequence[str],
        reason: str = "",
        expires_at: datetime | None = None,
        client_key: str = "",
        actor: str = "local-admin",
        audit_action: str = ACTION_LIST_BATCH_CREATE,
    ) -> dict[str, Any]:
        """批量新增名单条目：一次事务、一次缓存失效、一份审计。

        与逐条调用 ``add_list_entry`` 的区别不只是快：批量导入 1000 条时，
        逐条会触发 1000 次缓存失效与 1000 条审计，既慢又难追溯。
        """
        cleaned, invalid = _normalize_batch_values(values)
        if not cleaned:
            raise InputError("没有可新增的有效条目", detail={"invalid": invalid})
        with self._database.session_scope() as session:
            existing = set(
                session.execute(
                    select(ListEntry.value).where(
                        ListEntry.list_type == list_type,
                        ListEntry.kind == kind,
                        ListEntry.value.in_(cleaned),
                    )
                ).scalars()
            )
            added_values = [value for value in cleaned if value not in existing]
            for value in added_values:
                session.add(
                    ListEntry(
                        list_type=list_type,
                        kind=kind,
                        value=value,
                        reason=reason[:255],
                        expires_at=expires_at,
                        enabled=True,
                    )
                )
        self._lists.invalidate()
        self._audit(
            audit_action,
            target=list_type.value,
            detail={
                "kind": kind.value,
                "added": len(added_values),
                "skipped": len(cleaned) - len(added_values),
                "invalid": invalid,
            },
            client_key=client_key,
            actor=actor,
        )
        return {
            "added": len(added_values),
            "skipped": len(cleaned) - len(added_values),
            "invalid": invalid,
            "total": len(cleaned),
        }

    def delete_list_entries_batch(
        self,
        *,
        ids: Sequence[int],
        client_key: str = "",
        actor: str = "local-admin",
    ) -> dict[str, Any]:
        """批量删除名单条目（只删除真实条目，不触碰受保护资产）。"""
        clean_ids = sorted({int(item) for item in ids if int(item) > 0})
        if not clean_ids:
            raise InputError("至少提供一个正整数条目 id")
        with self._database.session_scope() as session:
            rows = list(
                session.execute(select(ListEntry).where(ListEntry.id.in_(clean_ids))).scalars()
            )
            snapshot = [{"id": row.id, "value": row.value} for row in rows[:100]]
            for row in rows:
                session.delete(row)
        self._lists.invalidate()
        self._audit(
            ACTION_LIST_BATCH_DELETE,
            target="batch",
            detail={
                "requested": len(clean_ids),
                "deleted": len(rows),
                "missing": len(clean_ids) - len(rows),
                "sample": snapshot,
            },
            client_key=client_key,
            actor=actor,
        )
        return {"deleted": len(rows), "missing": len(clean_ids) - len(rows)}

    def import_list_entries(
        self,
        *,
        filename: str,
        content: bytes,
        list_type: ListType,
        kind: ListEntryKind,
        reason: str = "",
        dry_run: bool = False,
        client_key: str = "",
        actor: str = "local-admin",
    ) -> dict[str, Any]:
        """解析并导入名单文件；``dry_run`` 只预览不落库。"""
        values = parse_list_file(filename, content)
        if dry_run:
            with self._database.session_scope() as session:
                existing = set(
                    session.execute(
                        select(ListEntry.value).where(
                            ListEntry.list_type == list_type,
                            ListEntry.kind == kind,
                            ListEntry.value.in_(values),
                        )
                    ).scalars()
                )
            added = [value for value in values if value not in existing]
            return {
                "dry_run": True,
                "total": len(values),
                "added": len(added),
                "skipped": len(values) - len(added),
                "invalid": 0,
                "preview": values[:20],
            }
        result = self.add_list_entries_batch(
            list_type=list_type,
            kind=kind,
            values=values,
            reason=reason,
            client_key=client_key,
            actor=actor,
            audit_action=ACTION_LIST_IMPORT,
        )
        return {"dry_run": False, "filename": filename, **result, "preview": values[:20]}

    def update_list_entry(
        self,
        entry_id: int,
        *,
        value: str | None = None,
        enabled: bool | None = None,
        reason: str | None = None,
        expires_at: datetime | None = None,
        client_key: str = "",
        actor: str = "local-admin",
    ) -> dict[str, Any]:
        """更新名单条目（值、启停、理由、过期时间）。

        改值时会先做规范化并检查同类别唯一约束，避免把两条条目改成同一个值。
        """
        with self._database.session_scope() as session:
            record = session.get(ListEntry, entry_id)
            if record is None:
                raise NotFoundError("名单条目不存在", detail={"entry_id": entry_id})
            if value is not None:
                normalized = (value or "").strip().lower()
                if not normalized:
                    raise InputError("名单条目值不能为空")
                clash = session.execute(
                    select(ListEntry)
                    .where(ListEntry.list_type == record.list_type)
                    .where(ListEntry.kind == record.kind)
                    .where(ListEntry.value == normalized)
                    .where(ListEntry.id != entry_id)
                ).scalar_one_or_none()
                if clash is not None:
                    raise ConflictError("该名单条目已存在", detail={"value": normalized})
                record.value = normalized
            if enabled is not None:
                record.enabled = bool(enabled)
            if reason is not None:
                record.reason = reason[:255]
            if expires_at is not None:
                record.expires_at = expires_at
            session.flush()
            view = _list_view(record)

        self._lists.invalidate()
        self._audit(
            ACTION_LIST_UPDATE,
            target=f"{view['list_type']}:{view['value']}",
            client_key=client_key,
            actor=actor,
        )
        return view

    def delete_list_entry(
        self, entry_id: int, *, client_key: str = "", actor: str = "local-admin"
    ) -> dict[str, Any]:
        """删除名单条目。"""
        with self._database.session_scope() as session:
            record = session.get(ListEntry, entry_id)
            if record is None:
                raise NotFoundError("名单条目不存在", detail={"entry_id": entry_id})
            target = f"{record.list_type.value}:{record.value}"
            session.delete(record)

        self._lists.invalidate()
        self._audit(ACTION_LIST_DELETE, target=target, client_key=client_key, actor=actor)
        return {"id": entry_id, "deleted": True}

    # -- 设置 -------------------------------------------------------------

    def settings_view(self) -> list[dict[str, Any]]:
        """设置页：白名单设置项及来源。"""
        return [view.as_dict() for view in self._store.current()]

    def update_settings(
        self,
        values: Mapping[str, Any],
        *,
        client_key: str = "",
        actor: str = "local-admin",
    ) -> list[dict[str, Any]]:
        """批量更新设置（先校验后落库，整批原子）。

        周期任务相关键改完会立即联动调度器：``schedule.enabled`` 负责启停，
        其余 ``schedule.*``（间隔、超时、单轮上限）在调度器运行时立即重建任务。
        """
        views = self._store.apply(values)
        scheduler_note = ""
        schedule_keys = {key for key in values if key.startswith("schedule.")}
        interval_keys = schedule_keys - {"schedule.enabled"}
        if self._scheduler is not None and schedule_keys:
            if "schedule.enabled" in values:
                scheduler_note = self._toggle_scheduler(bool(values["schedule.enabled"]))
            if interval_keys:
                # 「保存全部」会连 schedule.enabled 一起提交；此时若调度器在运行，
                # 仍必须按新间隔重建，否则用户改了间隔却看不到任何变化。
                if getattr(self._scheduler, "running", False):
                    self._scheduler.reschedule()
                    scheduler_note = f"{scheduler_note} 周期任务已按新间隔重建。".strip()
                elif "schedule.enabled" not in values:
                    scheduler_note = "周期任务未启动，新间隔将在下次启动时生效。"
        # 审计只记录「改了哪些键」；凭证类值一律遮蔽，避免明文进入审计日志。
        audited = {
            key: ("***" if is_secret_setting(key) else value) for key, value in values.items()
        }
        self._audit(
            ACTION_SETTINGS_UPDATE,
            target=",".join(sorted(values)),
            detail={"values": audited, "scheduler": scheduler_note},
            client_key=client_key,
            actor=actor,
        )
        payload = [view.as_dict() for view in views]
        if scheduler_note:
            payload.append({"key": "schedule.note", "label": "调度器", "value": scheduler_note})
        return payload

    def reset_settings(
        self, *, scope: str = "", client_key: str = "", actor: str = "local-admin"
    ) -> dict[str, Any]:
        """把可调设置恢复为部署基线（可只重置一个分组）。

        只重置 :data:`~app.services.settings_store.MUTABLE_SETTINGS` 里的参数，
        **不触碰资产、名单、模型供应商、日志等业务数据**。重置
        ``service`` / ``schedule`` 或全部时，周期任务会按恢复后的
        ``schedule.enabled`` 联动启停，避免「设置显示已关闭、调度器却还在跑」。

        :raises InputError: 未知的设置分组。
        """
        target = (scope or "").strip()
        views, reset_count = self._store.reset(scope=target)
        scheduler_note = ""
        scheduler_affected = not target or target in {"service", "schedule"}
        if self._scheduler is not None and scheduler_affected:
            if bool(self._settings.schedule.enabled):
                scheduler_note = self._toggle_scheduler(True)
                if getattr(self._scheduler, "running", False):
                    self._scheduler.reschedule()
                    scheduler_note = f"{scheduler_note} 周期任务已按默认间隔重建。".strip()
            else:
                scheduler_note = self._toggle_scheduler(False)

        self._audit(
            ACTION_SETTINGS_RESET,
            target=target or "all",
            detail={"scope": target or "all", "count": reset_count, "scheduler": scheduler_note},
            client_key=client_key,
            actor=actor,
        )
        log_event(
            logger,
            logging.WARNING,
            "可调设置已重置",
            scope=target or "all",
            count=reset_count,
            actor=actor,
            scheduler=scheduler_note,
        )
        return {
            "items": [view.as_dict() for view in views],
            "total": len(views),
            "reset": reset_count,
            "scheduler_note": scheduler_note,
        }

    def _toggle_scheduler(self, enabled: bool) -> str:
        """按开关启停调度器，返回可读说明。"""
        scheduler = self._scheduler
        if scheduler is None:  # pragma: no cover - 调用方已判空
            return ""
        if enabled:
            return "调度器已启动。" if scheduler.start() else "调度器已在运行。"
        scheduler.shutdown()
        return "调度器已停止。"

    # -- 命中与处置 -------------------------------------------------------

    def findings(
        self,
        *,
        limit: int = DEFAULT_LIMIT,
        status: FindingStatus | None = None,
        offset: int = 0,
        risk_level: RiskLevel | None = None,
        source: FindingSource | None = None,
        keyword: str = "",
        window_days: int | None = None,
    ) -> list[dict[str, Any]]:
        """命中记录列表（兼容旧调用；分页请用 :meth:`findings_page`）。"""
        return self.findings_page(
            limit=limit,
            status=status,
            offset=offset,
            risk_level=risk_level,
            source=source,
            keyword=keyword,
            window_days=window_days,
        )["items"]

    def findings_page(
        self,
        *,
        limit: int = DEFAULT_LIMIT,
        status: FindingStatus | None = None,
        offset: int = 0,
        risk_level: RiskLevel | None = None,
        source: FindingSource | None = None,
        keyword: str = "",
        window_days: int | None = None,
        accessible: bool | None = None,
        sort_by: str = "last_seen_at",
        sort_order: str = "desc",
        ids: Sequence[int] | None = None,
        exclude_status: FindingStatus | None = None,
    ) -> dict[str, Any]:
        """命中记录分页查询（返回 ``items`` 与**过滤后的总数**）。

        :param accessible: ``True`` 只返回取得页面内容的记录，``False`` 只返回
            未取得内容的记录，``None`` 不过滤。
        :param sort_by: 排序字段，取值见 :data:`FINDING_SORT_FIELDS`。
        :param sort_order: ``asc`` / ``desc``，非法值按 ``desc`` 处理。
        :param ids: 只查询这些命中 id（「立即执行任务」展示本轮成果时使用）。
        :param exclude_status: 排除某个处置状态；主列表用它把「已确认仿冒」移出，
            避免同一条记录同时出现在命中列表与确认列表。
        """
        conditions = _finding_conditions(
            status=status,
            risk_level=risk_level,
            source=source,
            keyword=keyword,
            window_days=window_days,
            accessible=accessible,
            ids=ids,
            exclude_status=exclude_status,
        )
        size = _clamp(limit)
        start = max(0, offset)
        order_by = _finding_order_by(sort_by=sort_by, sort_order=sort_order)
        with self._database.session_scope() as session:
            total = int(
                session.execute(
                    select(func.count()).select_from(Finding).where(*conditions)
                ).scalar_one()
                or 0
            )
            rows = list(
                session.execute(
                    select(Finding).where(*conditions).order_by(*order_by).offset(start).limit(size)
                ).scalars()
            )
            items = [_finding_view(row, with_report=False) for row in rows]
        return {"items": items, "total": total, "limit": size, "offset": start}

    def export_findings(
        self,
        *,
        fmt: str = "csv",
        limit: int = DEFAULT_EXPORT_ROWS,
        status: FindingStatus | None = None,
        risk_level: RiskLevel | None = None,
        source: FindingSource | None = None,
        keyword: str = "",
        window_days: int | None = None,
        accessible: bool | None = None,
        sort_by: str = "last_seen_at",
        sort_order: str = "desc",
        exclude_status: FindingStatus | None = None,
        client_key: str = "",
        actor: str = "local-admin",
    ) -> dict[str, Any]:
        """导出命中记录（复用日志导出的白名单投影与注入防护）。"""
        if fmt not in {"csv", "json"}:
            raise InputError("导出格式只能是 csv 或 json", detail={"format": fmt})
        size = clamp_export_limit(limit)
        conditions = _finding_conditions(
            status=status,
            risk_level=risk_level,
            source=source,
            keyword=keyword,
            window_days=window_days,
            accessible=accessible,
            exclude_status=exclude_status,
        )
        order_by = _finding_order_by(sort_by=sort_by, sort_order=sort_order)
        with self._database.session_scope() as session:
            rows = list(
                session.execute(
                    select(Finding).where(*conditions).order_by(*order_by).limit(size)
                ).scalars()
            )
            projected = project_rows(
                "findings", [_finding_view(row, with_report=False) for row in rows]
            )

        content = to_csv("findings", projected) if fmt == "csv" else to_json(projected)
        filename = export_filename("findings", fmt)
        self._audit(
            ACTION_LOG_EXPORT,
            target="findings",
            detail={
                "format": fmt,
                "rows": len(projected),
                "limit": size,
                "filters": _filter_summary(
                    status=status,
                    risk_level=risk_level,
                    source=source,
                    accessible=accessible,
                    window_days=window_days,
                    keyword=keyword,
                ),
                "sort": {"by": sort_by, "order": sort_order},
            },
            client_key=client_key,
            actor=actor,
        )
        log_event(
            logger,
            logging.INFO,
            "命中记录已导出",
            fmt=fmt,
            rows=len(projected),
            actor=actor,
        )
        return {
            "kind": "findings",
            "format": fmt,
            "rows": len(projected),
            "filename": filename,
            "media_type": media_type_for(fmt),
            "content": content,
        }

    def clear_findings(self, *, client_key: str = "", actor: str = "local-admin") -> dict[str, Any]:
        """清空「命中记录」中的待处理条目，保留已确认/已上报/已解决。

        为什么不再删除全部：命中列表与「确认仿冒」是两个视图，用户点
        「清空命中」的语义是清理待处理线索，不是把人工确认过的结论也抹掉。
        已确认记录的证据索引与证据文件一并保留。

        破坏性且不可恢复：接口层要求 ``confirm=true``，审计记录删除数量。
        举报投稿与举报留痕保留，但会把它指向被删除命中的外键置空，
        避免「记录还在、指向一个不存在的命中」。
        """
        preserved = (
            FindingStatus.CONFIRMED,
            FindingStatus.REPORTED,
            FindingStatus.RESOLVED,
        )
        active_ids = select(Finding.id).where(Finding.status.not_in(preserved))
        with self._database.session_scope() as session:
            total = _count(session, Finding, Finding.status.not_in(preserved))
            # 只统计「确认仿冒」：界面提示「保留 N 条确认」时不能混入已上报/已解决。
            kept_confirmed = _count(session, Finding, Finding.status == FindingStatus.CONFIRMED)
            evidence_rows = _count(
                session,
                FindingEvidence,
                FindingEvidence.finding_id.in_(active_ids),
            )
            fingerprints = [
                str(value)
                for value in session.execute(
                    select(Finding.fingerprint).where(Finding.status.not_in(preserved))
                ).scalars()
                if value
            ]
            session.execute(
                update(ReportSubmission)
                .where(ReportSubmission.finding_id.in_(active_ids))
                .values(finding_id=None)
            )
            session.execute(
                update(AbuseReportRecord)
                .where(AbuseReportRecord.finding_id.in_(active_ids))
                .values(finding_id=None)
            )
            session.execute(
                delete(FindingEvidence).where(FindingEvidence.finding_id.in_(active_ids))
            )
            session.execute(delete(Finding).where(Finding.status.not_in(preserved)))
            # 投影表是命中的单向镜像：只删除被清理条目的投影，已确认条目继续展示。
            if fingerprints:
                session.execute(
                    delete(DashboardEvent).where(DashboardEvent.fingerprint.in_(fingerprints))
                )

        removed = 0
        failed = 0
        evidence_root = self._settings.data_path("evidence")
        for fingerprint in fingerprints:
            directory = evidence_root / fingerprint
            if not directory.exists():
                continue
            try:
                shutil.rmtree(directory)
                removed += 1
            except OSError as exc:
                failed += 1
                log_event(
                    logger,
                    logging.WARNING,
                    "证据目录清理失败",
                    fingerprint=fingerprint,
                    error_type=type(exc).__name__,
                )

        self._audit(
            ACTION_FINDING_CLEAR,
            target="active",
            detail={
                "deleted": total,
                "kept_confirmed": kept_confirmed,
                "evidence_rows": evidence_rows,
                "evidence_dirs_removed": removed,
                "evidence_dirs_failed": failed,
            },
            client_key=client_key,
            actor=actor,
        )
        log_event(
            logger,
            logging.WARNING,
            "命中记录已清空（保留已确认）",
            deleted=total,
            kept_confirmed=kept_confirmed,
            evidence_rows=evidence_rows,
            evidence_dirs_removed=removed,
            evidence_dirs_failed=failed,
            actor=actor,
        )
        return {
            "deleted": total,
            "kept_confirmed": kept_confirmed,
            "evidence_rows": evidence_rows,
            "evidence_dirs_removed": removed,
            "evidence_dirs_failed": failed,
        }

    def exclude_confirmed_findings(
        self, *, client_key: str = "", actor: str = "local-admin"
    ) -> dict[str, Any]:
        """把「确认仿冒」且**尚未处理**的记录退回「命中记录」。

        已确定处理的记录已经产生研判报告与举报留痕，属于已经发生的处置动作；
        批量撤回会制造「报过又退回」的语义矛盾，因此必须逐条显式撤销。
        """
        with self._database.session_scope() as session:
            rows = list(
                session.execute(
                    select(Finding).where(
                        Finding.status == FindingStatus.CONFIRMED,
                        Finding.processed_at.is_(None),
                    )
                ).scalars()
            )
            reviewed_at = utcnow()
            for row in rows:
                row.status = FindingStatus.DISMISSED
                row.reviewed_at = reviewed_at
                row.reviewed_by = actor
                sync_dashboard_event(session, row)
            session.flush()
            moved = len(rows)

        self._audit(
            ACTION_FINDING_REVIEW,
            target="confirmed:all",
            detail={"decision": FindingStatus.DISMISSED.value, "count": moved},
            client_key=client_key,
            actor=actor,
        )
        log_event(
            logger,
            logging.INFO,
            "已批量排除确认仿冒记录",
            moved=moved,
            actor=actor,
        )
        return {"moved": moved}

    def finding_detail(self, finding_id: int) -> dict[str, Any]:
        """单条命中详情（含研判报告正文与证据索引）。"""
        with self._database.session_scope() as session:
            finding = session.get(Finding, finding_id)
            if finding is None:
                raise NotFoundError("命中记录不存在", detail={"finding_id": finding_id})
            view = _finding_view(finding, with_report=True)
            evidences = list(
                session.execute(
                    select(FindingEvidence)
                    .where(FindingEvidence.finding_id == finding_id)
                    .order_by(FindingEvidence.captured_at.desc())
                ).scalars()
            )
            view["evidences"] = [_evidence_view(row) for row in evidences]
        return view

    def review_finding(
        self,
        finding_id: int,
        *,
        decision: str,
        actor: str = "local-admin",
        client_key: str = "",
    ) -> dict[str, Any]:
        """人工审核命中：``confirmed``（确认）或 ``dismissed``（排除）。

        :raises InputError: 未知的审核结论。
        """
        mapping = {
            "confirmed": FindingStatus.CONFIRMED,
            "dismissed": FindingStatus.DISMISSED,
        }
        target_status = mapping.get((decision or "").strip().lower())
        if target_status is None:
            raise InputError("审核结论只能是 confirmed 或 dismissed")

        with self._database.session_scope() as session:
            finding = session.get(Finding, finding_id)
            if finding is None:
                raise NotFoundError("命中记录不存在", detail={"finding_id": finding_id})
            finding.status = target_status
            finding.reviewed_at = utcnow()
            finding.reviewed_by = actor
            session.flush()
            sync_dashboard_event(session, finding)
            view = _finding_view(finding, with_report=False)

        self._audit(
            ACTION_FINDING_REVIEW,
            target=str(finding_id),
            detail={"decision": target_status.value},
            client_key=client_key,
            actor=actor,
        )
        return view

    async def confirm_finding(
        self,
        finding_id: int,
        *,
        generate_abuse_trace: bool = True,
        actor: str = "local-admin",
        client_key: str = "",
    ) -> dict[str, Any]:
        """确认仿冒，并默认同步生成一条举报留痕。

        为什么合并：原界面把「处置」和「生成举报留痕」做成一个按钮，
        用户既分不清两步各自的含义，也容易忘记留痕。现在「确认仿冒」=
        人工定性 + 留档，「处置」只负责取证与报告。

        处置能力未装配时，确认本身仍然成功，留痕以 ``skipped`` 明确降级，
        不会静默少做一步。
        """
        view = self.review_finding(
            finding_id, decision="confirmed", actor=actor, client_key=client_key
        )
        disposition: dict[str, Any] | None = None
        if generate_abuse_trace:
            if self._disposition is None:
                disposition = {
                    "finding_id": finding_id,
                    "degraded": True,
                    "skipped": ["abuse"],
                    "notes": ["本部署未装配命中处置能力，未生成举报留痕。"],
                    "report": None,
                    "evidence": None,
                    "abuse": None,
                }
            else:
                disposition = await self.dispose_finding(
                    finding_id,
                    collect_evidence=False,
                    create_report=False,
                    submit_abuse=True,
                    confirm_abuse=False,
                    actor=actor,
                    client_key=client_key,
                )
        return {**view, "disposition": disposition}

    async def dispose_finding(
        self,
        finding_id: int,
        *,
        collect_evidence: bool = True,
        create_report: bool = True,
        submit_abuse: bool = False,
        confirm_abuse: bool = False,
        actor: str = "local-admin",
        client_key: str = "",
    ) -> dict[str, Any]:
        """对一条命中重新执行处置（取证 / 报告 / 举报留痕）。"""
        service = self._disposition
        if service is None:
            raise ConflictError("本部署未装配命中处置能力")
        outcome = await service.process(
            finding_id,
            collect_evidence=collect_evidence,
            create_report=create_report,
            submit_abuse=submit_abuse,
            confirm_abuse=confirm_abuse,
            actor=actor,
        )
        self._audit(
            ACTION_FINDING_DISPOSE,
            target=str(finding_id),
            detail={"skipped": list(outcome.skipped), "degraded": outcome.degraded},
            client_key=client_key,
            actor=actor,
        )
        return outcome.as_dict()

    async def process_finding(
        self,
        finding_id: int,
        *,
        actor: str = "local-admin",
        client_key: str = "",
    ) -> dict[str, Any]:
        """确认仿冒后的「确定处理」：取证/报告/举报留痕一条链。

        语义边界
        --------
        * **只处理 confirmed**：未确认的命中先走人工审核，避免把误报直接对外处置；
        * **幂等**：已处理的记录再次点击直接返回上次结果，不会重复生成留痕；
        * **可重试**：处置过程中失败会把状态记为 ``failed`` 并保留错误类型
          （不写异常原文，避免把内部信息带进界面），下次点击可重新执行；
        * **不伪造对外动作**：举报留痕仍是 ``dry_run``，真实发送需要单独的
          ``abuse/{id}/confirm`` 人工确认。
        """
        if self._disposition is None:
            raise ConflictError("本部署未装配命中处置能力")

        with self._database.session_scope() as session:
            finding = session.get(Finding, finding_id)
            if finding is None:
                raise NotFoundError("命中记录不存在", detail={"finding_id": finding_id})
            if finding.status is not FindingStatus.CONFIRMED:
                raise InputError(
                    "只有「确认仿冒」的命中可以确定处理",
                    detail={"finding_id": finding_id, "status": finding.status.value},
                )
            if finding.processed_at is not None:
                view = _finding_view(finding, with_report=False)
                trace = dict(finding.processing_trace or {})
                return {**view, "processing": trace, "already_processed": True}
            finding.processing_state = "processing"
            finding.processing_trace = {
                "started_at": utcnow().isoformat() + "Z",
                "steps": [],
            }
            session.flush()

        started_at = utcnow()
        try:
            outcome = await self.dispose_finding(
                finding_id,
                # 取证会访问目标站点；「确定处理」默认只做报告与演练留痕，
                # 需要取证时仍可在命中详情里单独执行，避免一次点击触发外呼。
                collect_evidence=False,
                create_report=True,
                submit_abuse=True,
                confirm_abuse=False,
                actor=actor,
                client_key=client_key,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._mark_processing_failed(finding_id, started_at, exc)
            self._audit(
                ACTION_FINDING_PROCESS,
                target=str(finding_id),
                detail={"status": "failed", "error_type": type(exc).__name__},
                client_key=client_key,
                actor=actor,
            )
            log_event(
                logger,
                logging.WARNING,
                "命中确定处理失败",
                finding_id=finding_id,
                error_type=type(exc).__name__,
            )
            raise

        finished_at = utcnow()
        trace = {
            **outcome,
            "started_at": started_at.isoformat() + "Z",
            "finished_at": finished_at.isoformat() + "Z",
            "duration_ms": max(0, int((finished_at - started_at).total_seconds() * 1000)),
        }
        with self._database.session_scope() as session:
            finding = session.get(Finding, finding_id)
            if finding is None:
                raise NotFoundError("命中记录不存在", detail={"finding_id": finding_id})
            finding.processed_at = finished_at
            finding.processed_by = actor
            finding.processing_state = "processed"
            finding.processing_trace = trace
            session.flush()
            view = _finding_view(finding, with_report=False)

        self._audit(
            ACTION_FINDING_PROCESS,
            target=str(finding_id),
            detail={
                "degraded": bool(outcome.get("degraded")),
                "skipped": list(outcome.get("skipped", [])),
            },
            client_key=client_key,
            actor=actor,
        )
        log_event(
            logger,
            logging.INFO,
            "命中已确定处理",
            finding_id=finding_id,
            degraded=bool(outcome.get("degraded")),
            actor=actor,
        )
        return {**view, "processing": outcome, "already_processed": False}

    def _mark_processing_failed(
        self, finding_id: int, started_at: datetime, exc: Exception
    ) -> None:
        """记录失败状态；只存异常类型，绝不把异常原文写进数据库或界面。"""
        with self._database.session_scope() as session:
            finding = session.get(Finding, finding_id)
            if finding is None:
                return
            finding.processing_state = "failed"
            finding.processing_trace = {
                "started_at": started_at.isoformat() + "Z",
                "finished_at": utcnow().isoformat() + "Z",
                "error_type": type(exc).__name__,
                "degraded": True,
            }

    def abuse_records(self, *, limit: int = DEFAULT_LIMIT) -> list[dict[str, Any]]:
        """举报留痕列表。"""
        if self._abuse is None:
            return []
        return [_abuse_view(row) for row in self._abuse.list_records(limit=_clamp(limit))]

    async def confirm_abuse(
        self, record_id: int, *, actor: str = "local-admin", client_key: str = ""
    ) -> dict[str, Any]:
        """人工确认举报留痕：改用真实通道补发。"""
        if self._abuse is None:
            raise ConflictError("本部署未装配举报通道服务")
        outcome = await self._abuse.confirm(record_id, actor=actor)
        self._audit(
            ACTION_ABUSE_CONFIRM,
            target=str(record_id),
            detail={"status": outcome.status, "channel": outcome.channel},
            client_key=client_key,
            actor=actor,
        )
        return outcome.as_dict()

    async def review_submission(
        self,
        submission_id: int,
        *,
        decision: str,
        actor: str = "local-admin",
        client_key: str = "",
    ) -> dict[str, Any]:
        """人工审核举报投稿：``accepted`` 确认仿冒，``rejected`` 排除。

        采纳投稿时**一定会有一条确认仿冒记录**：已关联命中就直接确认；
        没有关联命中则按举报域名补建一条（来源 ``report``），否则用户点了
        「确认仿冒」却在确认列表里找不到任何条目，是最容易让人怀疑系统坏掉的体验。
        补建记录只使用举报本身的信息，不伪造证据或评分。

        :raises InputError: 未知的审核结论。
        :raises NotFoundError: 投稿不存在。
        """
        mapping = {
            "accepted": SubmissionStatus.ACCEPTED,
            "rejected": SubmissionStatus.REJECTED,
        }
        target_status = mapping.get((decision or "").strip().lower())
        if target_status is None:
            raise InputError("投稿审核结论只能是 accepted 或 rejected")

        reviewed_at = utcnow()
        with self._database.session_scope() as session:
            submission = session.get(ReportSubmission, submission_id)
            if submission is None:
                raise NotFoundError("举报投稿不存在", detail={"submission_id": submission_id})
            submission.status = target_status
            submission.reviewed_at = reviewed_at
            submission.reviewed_by = actor
            finding_view: dict[str, Any] | None = None
            if target_status is SubmissionStatus.ACCEPTED:
                finding = _submission_finding(session, submission, reviewed_at)
                finding.status = FindingStatus.CONFIRMED
                finding.reviewed_at = reviewed_at
                finding.reviewed_by = actor
                submission.finding_id = finding.id
                session.flush()
                sync_dashboard_event(session, finding)
                finding_view = _finding_view(finding, with_report=False)
            session.flush()
            view = _submission_view(submission)
        view["finding"] = finding_view

        # 采纳并关联命中时，与「确认仿冒」保持一致：顺手生成举报留痕。
        disposition: dict[str, Any] | None = None
        if target_status is SubmissionStatus.ACCEPTED and finding_view is not None:
            if self._disposition is None:
                disposition = {
                    "finding_id": finding_view["id"],
                    "degraded": True,
                    "skipped": ["abuse"],
                    "notes": ["本部署未装配命中处置能力，未生成举报留痕。"],
                    "report": None,
                    "evidence": None,
                    "abuse": None,
                }
            else:
                disposition = await self.dispose_finding(
                    finding_view["id"],
                    collect_evidence=False,
                    create_report=False,
                    submit_abuse=True,
                    # 仍只生成演练留痕：真正对外发送需要单独确认留痕。
                    confirm_abuse=False,
                    actor=actor,
                    client_key=client_key,
                )
        view["disposition"] = disposition

        self._audit(
            ACTION_SUBMISSION_REVIEW,
            target=str(submission_id),
            detail={
                "decision": target_status.value,
                "finding_id": view["finding_id"],
                "finding_confirmed": finding_view is not None,
            },
            client_key=client_key,
            actor=actor,
        )
        return view

    # -- 日志 -------------------------------------------------------------

    def logs(
        self,
        *,
        kind: str,
        limit: int = DEFAULT_LIMIT,
        offset: int = 0,
        status: str = "",
        action: str = "",
        channel: str = "",
        keyword: str = "",
        window_days: int | None = None,
        open_only: bool = False,
    ) -> list[dict[str, Any]]:
        """日志页：按类别返回只读记录（兼容旧调用；分页请用 :meth:`logs_page`）。"""
        return self.logs_page(
            kind=kind,
            limit=limit,
            offset=offset,
            status=status,
            action=action,
            channel=channel,
            keyword=keyword,
            window_days=window_days,
            open_only=open_only,
        )["items"]

    def logs_page(
        self,
        *,
        kind: str,
        limit: int = DEFAULT_LIMIT,
        offset: int = 0,
        status: str = "",
        action: str = "",
        channel: str = "",
        keyword: str = "",
        window_days: int | None = None,
        open_only: bool = False,
    ) -> dict[str, Any]:
        """日志分页查询（支持状态 / 动作 / 通道 / 关键词 / 时间范围过滤）。

        ``open_only`` 只对举报投稿生效：只看仍待处理的投稿，已采纳/已驳回
        的留痕默认从工作列表移出（需要时显式查全部）。

        :raises InputError: 未知类别或非法的枚举过滤值。
        """
        model, conditions, order, view = _log_query(
            kind=kind,
            status=status,
            action=action,
            channel=channel,
            keyword=keyword,
            window_days=window_days,
            open_only=open_only,
        )
        size = _clamp(limit)
        start = max(0, offset)
        with self._database.session_scope() as session:
            total = int(
                session.execute(
                    select(func.count()).select_from(model).where(*conditions)
                ).scalar_one()
                or 0
            )
            rows = list(
                session.execute(
                    select(model).where(*conditions).order_by(order).offset(start).limit(size)
                ).scalars()
            )
            items = [view(row) for row in rows]
        return {"items": items, "total": total, "limit": size, "offset": start}

    def export_logs(
        self,
        *,
        kind: str,
        fmt: str = "csv",
        limit: int = DEFAULT_EXPORT_ROWS,
        status: str = "",
        action: str = "",
        channel: str = "",
        keyword: str = "",
        window_days: int | None = None,
        open_only: bool = False,
        client_key: str = "",
        actor: str = "local-admin",
    ) -> dict[str, Any]:
        """导出日志（白名单投影 + 行数上限 + 审计留痕）。

        安全取舍：导出只包含 :data:`~app.services.log_export.EXPORT_COLUMNS`
        里的列 —— 任务 ``payload``、举报 ``request_body``、审计 ``detail`` 等
        可能含原始输入的字段一律不导出，避免把「查看日志」升级成「批量外泄」。

        :raises InputError: 未知类别、导出格式或非法过滤值。
        """
        if fmt not in {"csv", "json"}:
            raise InputError("导出格式只能是 csv 或 json", detail={"format": fmt})
        size = clamp_export_limit(limit)
        model, conditions, order, view = _log_query(
            kind=kind,
            status=status,
            action=action,
            channel=channel,
            keyword=keyword,
            window_days=window_days,
            open_only=open_only,
        )
        with self._database.session_scope() as session:
            rows = list(
                session.execute(
                    select(model).where(*conditions).order_by(order).limit(size)
                ).scalars()
            )
            projected = project_rows(kind, [view(row) for row in rows])

        content = to_csv(kind, projected) if fmt == "csv" else to_json(projected)
        filename = export_filename(kind, fmt)

        self._audit(
            ACTION_LOG_EXPORT,
            target=kind,
            detail={
                "format": fmt,
                "rows": len(projected),
                "limit": size,
                "filters": _filter_summary(
                    status=status,
                    action=action,
                    channel=channel,
                    window_days=window_days,
                    keyword=keyword,
                ),
            },
            client_key=client_key,
            actor=actor,
        )
        log_event(
            logger,
            logging.INFO,
            "日志已导出",
            kind=kind,
            fmt=fmt,
            rows=len(projected),
            actor=actor,
        )
        return {
            "kind": kind,
            "format": fmt,
            "rows": len(projected),
            "filename": filename,
            "media_type": media_type_for(fmt),
            "content": content,
        }

    # -- 检查与自检 -------------------------------------------------------

    def updates(self) -> dict[str, Any]:
        """检查页：版本、数据占用与自检项。

        单机旁路组件不做「在线检查更新」：那会把部署信息发给第三方服务，
        与方案的隐私要求冲突。此处如实声明，并提供本地自检结果。
        """
        evidence_dir = self._settings.data_path("evidence")
        files, size = _directory_stats(evidence_dir)

        with self._database.session_scope() as session:
            table_rows = {
                "findings": _count(session, Finding),
                "tasks": _count(session, TaskRecord),
                "audit_logs": _count(session, AuditLogRecord),
                "abuse_reports": _count(session, AbuseReportRecord),
                "report_submissions": _count(session, ReportSubmission),
            }
            settings_rows = _count(session, SettingRecord)

        return {
            "version": __version__,
            "stage": RELEASE_STAGE,
            "mode": self._settings.mode.value,
            "protection_level": self._settings.protection_level,
            "database": {
                "url_scheme": self._settings.resolved_database_url.split("://", 1)[0],
                "rows": table_rows,
                "settings_rows": int(settings_rows),
            },
            "evidence": {"files": files, "bytes": size, "path": str(evidence_dir)},
            "checks": _self_checks(self._settings),
            "notes": [
                "本组件为单机旁路部署，不联网检查更新。",
                "升级方式：拉取新版本代码后执行 alembic upgrade head 并重启服务。",
            ],
        }

    # -- 存储 -------------------------------------------------------------

    def storage_stats(self) -> dict[str, Any]:
        """存储页：数据目录各子目录的占用、磁盘余量与可清理范围。

        为什么单独统计而不是复用 :meth:`updates`：检查页只关心证据体积，
        存储页要让用户看清「谁在占空间、能不能清」。因此逐个目录统计，
        并明确标注 ``cleanable``，前端据此决定是否显示清理按钮。
        """
        data_dir = self._settings.resolved_data_dir
        scopes: list[dict[str, Any]] = []
        for key, label, cleanable in STORAGE_SCOPES:
            path = self._settings.data_path(key)
            files, size = _directory_stats(path)
            scopes.append(
                {
                    "key": key,
                    "label": label,
                    "path": str(path),
                    "files": files,
                    "bytes": size,
                    "cleanable": cleanable,
                }
            )
        files, size = _directory_stats(data_dir)

        base = data_dir if data_dir.exists() else data_dir.parent
        disk_total, disk_used, disk_free = shutil.disk_usage(base)

        with self._database.session_scope() as session:
            rows = {
                "findings": _count(session, Finding),
                "tasks": _count(session, TaskRecord),
                "audit_logs": _count(session, AuditLogRecord),
                "abuse_reports": _count(session, AbuseReportRecord),
                "submissions": _count(session, ReportSubmission),
            }

        return {
            "data_dir": str(data_dir),
            "total": {"files": files, "bytes": size},
            "scopes": scopes,
            "disk": {
                "path": str(base),
                "total_bytes": int(disk_total),
                "used_bytes": int(disk_used),
                "free_bytes": int(disk_free),
            },
            "rows": rows,
            "cleanable": sorted(STORAGE_CLEANABLE),
        }

    def open_storage(
        self,
        target: str,
        *,
        client_key: str = "",
        actor: str = "local-admin",
    ) -> dict[str, Any]:
        """在系统文件管理器中打开数据目录或其子目录。

        :raises InputError: ``target`` 不在白名单内。
        """
        path = self._storage_path(target)
        path.mkdir(parents=True, exist_ok=True)
        opened = True
        message = ""
        try:
            self._folder_opener(path)
        except OSError as exc:
            # 无图形界面 / 无默认文件管理器时如实告知，而不是让接口 500。
            opened = False
            message = f"无法打开目录（{type(exc).__name__}）：{exc}；请手动打开 {path}"
            log_event(
                logger,
                logging.WARNING,
                "打开存储目录失败",
                target=target,
                error_type=type(exc).__name__,
            )
        self._audit(
            ACTION_STORAGE_OPEN,
            target=target,
            detail={"path": str(path), "opened": opened},
            client_key=client_key,
            actor=actor,
        )
        return {"target": target, "path": str(path), "opened": opened, "message": message}

    def clean_storage(
        self,
        target: str,
        *,
        client_key: str = "",
        actor: str = "local-admin",
    ) -> dict[str, Any]:
        """清理可回收目录（运行日志 / 运行时临时文件）。

        只删除目录内的普通文件与子目录；数据库与证据目录**不提供**一键清理，
        证据清理由「日志 → 清空命中」负责（它同时清数据库索引，保持一致性）。

        :raises InputError: ``target`` 不在可清理白名单内。
        """
        if target not in STORAGE_CLEANABLE:
            raise InputError(
                "该目录不支持清理",
                detail={"target": target, "cleanable": sorted(STORAGE_CLEANABLE)},
            )
        path = self._storage_path(target)
        deleted = 0
        freed = 0
        errors: list[str] = []
        if path.exists():
            for item in sorted(path.iterdir()):
                try:
                    if item.is_dir() and not item.is_symlink():
                        size = _directory_stats(item)[1]
                        shutil.rmtree(item)
                        freed += size
                    else:
                        size = item.stat().st_size
                        item.unlink()
                        freed += size
                    deleted += 1
                except OSError as exc:
                    # 日志文件可能正被进程占用（Windows 无法删除），如实计入失败。
                    errors.append(f"{item.name}（{type(exc).__name__}）")
                    log_event(
                        logger,
                        logging.WARNING,
                        "存储清理失败",
                        target=target,
                        item=item.name,
                        error_type=type(exc).__name__,
                    )
        path.mkdir(parents=True, exist_ok=True)

        self._audit(
            ACTION_STORAGE_CLEAN,
            target=target,
            detail={
                "deleted": deleted,
                "bytes_freed": freed,
                "failed": len(errors),
            },
            client_key=client_key,
            actor=actor,
        )
        log_event(
            logger,
            logging.INFO,
            "存储目录已清理",
            target=target,
            deleted=deleted,
            bytes_freed=freed,
            failed=len(errors),
        )
        return {
            "target": target,
            "path": str(path),
            "deleted": deleted,
            "bytes_freed": freed,
            "failed": len(errors),
            "errors": errors[:5],
        }

    def _storage_path(self, target: str) -> Path:
        """把受控的目录键转成绝对路径（拒绝任意路径）。"""
        key = (target or "").strip()
        if key not in STORAGE_TARGETS:
            raise InputError(
                "未知的存储目录",
                detail={"target": key, "allowed": sorted(STORAGE_TARGETS)},
            )
        if key == "data":
            return self._settings.resolved_data_dir
        return self._settings.data_path(key)

    # -- 审计 -------------------------------------------------------------

    def audit_logs(self, *, limit: int = DEFAULT_LIMIT) -> list[dict[str, Any]]:
        """审计日志（``logs`` 的便捷写法）。"""
        return self.logs(kind="audit", limit=limit)

    def audit(
        self,
        action: str,
        *,
        target: str = "",
        detail: Mapping[str, Any] | None = None,
        client_key: str = "",
        actor: str = "local-admin",
    ) -> None:
        """公开的审计入口（供情报 feed 等其他服务复用同一套脱敏与容错）。"""
        self._audit(
            action,
            target=target,
            detail=detail,
            client_key=client_key,
            actor=actor,
        )

    def _audit(
        self,
        action: str,
        *,
        target: str = "",
        detail: Mapping[str, Any] | None = None,
        client_key: str = "",
        actor: str = "local-admin",
    ) -> None:
        """写一条审计记录；审计失败只记日志，绝不打断业务动作。"""
        try:
            with self._database.session_scope() as session:
                session.add(
                    AuditLogRecord(
                        actor=actor,
                        action=action,
                        target=target[:255],
                        detail=dict(detail or {}),
                        # 隐私：只落带盐哈希，不落明文 IP。
                        ip_hash=hash_identifier(
                            client_key or "local", salt=self._settings.secret_key.get_secret_value()
                        ),
                    )
                )
        except Exception as exc:
            log_event(
                logger,
                logging.ERROR,
                "审计日志写入失败",
                action=action,
                error_type=type(exc).__name__,
            )

    def _llm_status(self) -> dict[str, Any]:
        """模型层的粗粒度状态（只读数据库，不触发任何网络调用）。

        判定「可用」与装配侧保持同一口径：启用 + 有密钥 + 有合法地址 + 至少一个
        已知分工的模型名。这样服务页说「AI 不可用」时，模型页的装载原因能对得上。
        """
        with self._database.session_scope() as session:
            rows = list(session.execute(select(LlmProviderRecord)).scalars())
            total = len(rows)
            enabled = sum(1 for row in rows if row.enabled)
            usable = [
                row
                for row in rows
                if row.enabled
                and (row.api_key_encrypted or "").strip()
                and (row.base_url or "").strip()
                and purpose_coverage([row.purpose_models or {}])
            ]
            covered = purpose_coverage([row.purpose_models or {} for row in usable])
        missing = [name for name in CORE_AI_PURPOSES if name not in covered]
        return {
            "providers": total,
            "enabled": enabled,
            "available": bool(usable),
            "report_ready": "REPORT" not in missing,
            "covered_purposes": [name for name in CORE_AI_PURPOSES if name in covered],
            "missing_purposes": missing,
            "degradation": [AI_PURPOSE_DEGRADATION[name] for name in missing],
        }


# ---------------------------------------------------------------------------
# 视图函数
# ---------------------------------------------------------------------------


def _asset_view(record: ProtectedAsset) -> dict[str, Any]:
    return {
        "id": record.id,
        "kind": record.kind.value,
        "value": record.value,
        "registrable_domain": record.registrable_domain,
        "label": record.label,
        "brand_keywords": list(record.brand_keywords or []),
        "enabled": bool(record.enabled),
        "locked": bool(record.locked),
        "notes": record.notes,
        "created_at": record.created_at.isoformat() + "Z",
    }


def _list_view(record: ListEntry) -> dict[str, Any]:
    return {
        "id": record.id,
        "list_type": record.list_type.value,
        "kind": record.kind.value,
        "value": record.value,
        "reason": record.reason,
        "enabled": bool(record.enabled),
        "expires_at": record.expires_at.isoformat() + "Z" if record.expires_at else None,
        # 手动维护的条目可编辑；受保护资产合成的白名单行由资产区维护。
        "source": "manual",
        "editable": True,
    }


def _finding_view(record: Finding, *, with_report: bool) -> dict[str, Any]:
    view: dict[str, Any] = {
        "id": record.id,
        "domain": record.domain,
        "url": record.url,
        "protected_asset": record.protected_asset,
        "source": record.source.value,
        "status": record.status.value,
        "risk_level": record.risk_level.value,
        "intent": record.intent.value,
        "score": int(record.score or 0),
        "content_accessible": record.content_accessible,
        "reasons": list(record.rationale or []),
        "fingerprint": record.fingerprint,
        "has_report": bool(record.report_markdown),
        "first_seen_at": record.first_seen_at.isoformat() + "Z",
        "last_seen_at": record.last_seen_at.isoformat() + "Z",
        "reviewed_at": record.reviewed_at.isoformat() + "Z" if record.reviewed_at else None,
        "reviewed_by": record.reviewed_by,
        # 确定处理是确认仿冒之上的动作标记；未处理时统一返回 none。
        "processing_state": record.processing_state or "none",
        "processed_at": record.processed_at.isoformat() + "Z" if record.processed_at else None,
        "processed_by": record.processed_by or "",
        "processing_degraded": bool((record.processing_trace or {}).get("degraded")),
    }
    if with_report:
        # 报告正文含模型生成的文本，前端必须按受控 Markdown/纯文本渲染。
        view["report_markdown"] = record.report_markdown
        view["score_factors"] = dict(record.score_factors or {})
        view["processing_trace"] = dict(record.processing_trace or {})
    return view


def _evidence_view(record: FindingEvidence) -> dict[str, Any]:
    return {
        "id": record.id,
        "kind": record.kind.value,
        "relative_path": record.relative_path,
        "sha256": record.sha256,
        "size_bytes": int(record.size_bytes or 0),
        "captured_at": record.captured_at.isoformat() + "Z",
        "context": dict(record.context or {}),
    }


def _task_view(record: TaskRecord) -> dict[str, Any]:
    return {
        "id": record.id,
        "kind": record.kind.value,
        "status": record.status.value,
        "target_value": record.target_value,
        "protection_level": int(record.protection_level or 0),
        "executed": list(record.executed_capabilities or []),
        "skipped": list(record.skipped_capabilities or []),
        "attempts": int(record.attempts or 0),
        "error_code": record.error_code,
        "error_message": record.error_message,
        "started_at": record.started_at.isoformat() + "Z" if record.started_at else None,
        "finished_at": record.finished_at.isoformat() + "Z" if record.finished_at else None,
        "created_at": record.created_at.isoformat() + "Z",
        "payload": dict(record.payload or {}),
    }


def _audit_view(record: AuditLogRecord) -> dict[str, Any]:
    return {
        "id": record.id,
        "actor": record.actor,
        "action": record.action,
        "target": record.target,
        "detail": dict(record.detail or {}),
        "ip_hash_prefix": (record.ip_hash or "")[:12],
        "created_at": record.created_at.isoformat() + "Z",
    }


def _abuse_view(record: AbuseReportRecord) -> dict[str, Any]:
    return {
        "id": record.id,
        "finding_id": record.finding_id,
        "channel": record.channel,
        "status": record.status,
        "summary": record.response_summary,
        "submitted_at": record.submitted_at.isoformat() + "Z" if record.submitted_at else None,
        "reviewed_by": record.reviewed_by,
        "created_at": record.created_at.isoformat() + "Z",
        "request_body": dict(record.request_body or {}),
    }


def _submission_finding(session: Any, submission: ReportSubmission, moment: datetime) -> Finding:
    """取投稿对应的命中；没有就按举报域名补建一条。

    只使用投稿自身信息，不伪造证据：``score=60`` 仅用于表达「人工确认」，
    ``rationale`` 明确写明来源，避免把举报当成检测结论。
    """
    finding: Finding | None = None
    if submission.finding_id is not None:
        finding = session.get(Finding, submission.finding_id)
    if finding is None:
        fingerprint = fingerprint_for(submission.target_domain)
        finding = session.execute(
            select(Finding).where(Finding.fingerprint == fingerprint)
        ).scalar_one_or_none()
        if finding is None:
            finding = Finding(
                fingerprint=fingerprint,
                domain=submission.target_domain,
                url=submission.target_url or f"https://{submission.target_domain}/",
                protected_asset="",
                content_accessible=None,
                source=FindingSource.REPORT,
                status=FindingStatus.CONFIRMED,
                risk_level=RiskLevel.MEDIUM,
                intent=Intent.UNKNOWN,
                score=60,
                score_factors={"source": "submission_review"},
                rationale=["举报投稿经人工确认"],
                first_seen_at=moment,
                last_seen_at=moment,
            )
            session.add(finding)
            session.flush()
    return finding


def _submission_view(record: ReportSubmission) -> dict[str, Any]:
    return {
        "id": record.id,
        "target_domain": record.target_domain,
        "target_url": record.target_url,
        # 举报人填写的补充说明：列表只展示，不参与自动判定；前端负责截断。
        "note": record.note or "",
        "status": record.status.value,
        "finding_id": record.finding_id,
        "auto_verdict": dict(record.auto_verdict or {}),
        "created_at": record.created_at.isoformat() + "Z",
        "reviewed_at": record.reviewed_at.isoformat() + "Z" if record.reviewed_at else None,
        "reviewed_by": record.reviewed_by,
        # 隐私：举报人标识只以哈希前缀形式展示
        "submitter_hash_prefix": (record.submitter_hash or "")[:12],
    }


# ---------------------------------------------------------------------------
# 辅助
# ---------------------------------------------------------------------------


def _normalize_batch_values(values: Sequence[str]) -> tuple[list[str], int]:
    """规范化批量值：去空、去重、限长；返回 ``(有效值, 非法数)``。"""
    if len(values) > MAX_LINES:
        raise InputError(
            f"单次最多 {MAX_LINES} 条",
            detail={"count": len(values), "max_lines": MAX_LINES},
        )
    cleaned: list[str] = []
    seen: set[str] = set()
    invalid = 0
    for raw in values:
        value = (raw or "").strip().lower()
        if not value or len(value) > 512:
            invalid += 1
            continue
        if value in seen:
            continue
        seen.add(value)
        cleaned.append(value)
    return cleaned, invalid


def _count(session: Any, model: Any, *conditions: Any) -> int:
    statement = select(func.count()).select_from(model)
    for condition in conditions:
        statement = statement.where(condition)
    return int(session.execute(statement).scalar_one() or 0)


def _group_counts(session: Any, column: Any) -> dict[str, int]:
    rows = session.execute(select(column, func.count()).group_by(column)).all()
    return {str(row[0].value if hasattr(row[0], "value") else row[0]): int(row[1]) for row in rows}


def _clamp(limit: int) -> int:
    return max(1, min(MAX_LIMIT, int(limit or DEFAULT_LIMIT)))


def _window_start(window_days: int | None) -> datetime | None:
    """把「最近 N 天」转成 UTC 起始时间；``None`` 表示不限。"""
    if window_days is None:
        return None
    try:
        days = int(window_days)
    except (TypeError, ValueError) as exc:
        raise InputError("时间范围必须是整数天数", detail={"days": window_days}, cause=exc) from exc
    if days <= 0:
        raise InputError("时间范围必须大于 0 天", detail={"days": days})
    return utcnow() - timedelta(days=days)


def _like(column: Any, keyword: str) -> Any:
    """大小写不敏感的关键词匹配（转义 ``%`` / ``_``，避免被当成通配符）。"""
    text = (keyword or "").strip()
    if not text:
        return None
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return column.ilike(f"%{escaped}%", escape="\\")


def _enum_filter(enum_type: Any, raw: str, label: str) -> Any:
    """把查询参数转成枚举；非法值按业务错误返回 400，而不是静默忽略。"""
    text = (raw or "").strip()
    if not text:
        return None
    try:
        return enum_type(text)
    except ValueError as exc:
        raise InputError(f"未知的{label}", detail={"value": text}, cause=exc) from exc


def _filter_summary(
    *,
    status: Any = "",
    risk_level: Any = "",
    source: Any = "",
    action: Any = "",
    channel: Any = "",
    accessible: bool | None = None,
    window_days: int | None = None,
    keyword: str = "",
) -> dict[str, Any]:
    """审计里记录「用了哪些过滤条件」，但不落关键词原文（隐私最小化）。"""
    summary: dict[str, Any] = {}
    for key, value in (
        ("status", status),
        ("risk_level", risk_level),
        ("source", source),
        ("action", action),
        ("channel", channel),
    ):
        if value:
            summary[key] = str(value)
    if accessible is not None:
        summary["accessible"] = "yes" if accessible else "no"
    if window_days:
        summary["window_days"] = int(window_days)
    if (keyword or "").strip():
        summary["keyword_chars"] = len(keyword.strip())
    return summary


def _finding_order_by(*, sort_by: str = "", sort_order: str = "") -> list[Any]:
    """命中列表的排序子句；未知字段退回「最近发现」倒序。

    风险等级不能按字符串字典序排（``high`` 会排在 ``critical`` 前面），
    因此映射成业务权重后再排序。
    """
    key = (sort_by or "").strip()
    if key not in FINDING_SORT_FIELDS:
        key = "last_seen_at"
    descending = (sort_order or "").strip().lower() != "asc"
    if key == "risk_level":
        # 用显式 WHEN 条件而不是 case(dict, value=...)：后者给键绑定的是无类型
        # 字面量，枚举成员不会被 StrEnumColumn 转成库内存储的名字。
        column: Any = case(
            *[(Finding.risk_level == level, weight) for level, weight in RISK_SORT_ORDER.items()],
            else_=len(RISK_SORT_ORDER),
        )
    elif key == "score":
        column = Finding.score
    elif key == "first_seen_at":
        column = Finding.first_seen_at
    elif key == "domain":
        column = Finding.domain
    else:
        column = Finding.last_seen_at
    primary = column.desc() if descending else column.asc()
    # 次级排序固定为 id 倒序，保证分页在同一时间戳下仍然稳定。
    return [primary, Finding.id.desc()]


def _finding_conditions(
    *,
    status: FindingStatus | None = None,
    risk_level: RiskLevel | None = None,
    source: FindingSource | None = None,
    keyword: str = "",
    window_days: int | None = None,
    accessible: bool | None = None,
    ids: Sequence[int] | None = None,
    exclude_status: FindingStatus | None = None,
) -> list[Any]:
    """命中列表的过滤条件（列表 / 分页 / 导出共用同一套语义）。"""
    conditions: list[Any] = []
    if ids is not None:
        # 空列表是合法输入（本次任务没有命中），语义就是「什么都不返回」。
        conditions.append(Finding.id.in_(list(ids)))
    if status is not None:
        conditions.append(Finding.status == status)
    if exclude_status is not None:
        conditions.append(Finding.status != exclude_status)
    if risk_level is not None:
        conditions.append(Finding.risk_level == risk_level)
    if source is not None:
        conditions.append(Finding.source == source)
    if accessible is not None:
        # 历史数据为 NULL（未尝试抓取），显式按 True/False 过滤时不应混入。
        conditions.append(Finding.content_accessible.is_(accessible))

    text = (keyword or "").strip()
    if text:
        conditions.append(
            or_(
                _like(Finding.domain, text),
                _like(Finding.url, text),
                _like(Finding.protected_asset, text),
            )
        )
    since = _window_start(window_days)
    if since is not None:
        conditions.append(Finding.last_seen_at >= since)
    return conditions


def _log_query(
    *,
    kind: str,
    status: str = "",
    action: str = "",
    channel: str = "",
    keyword: str = "",
    window_days: int | None = None,
    open_only: bool = False,
) -> tuple[Any, list[Any], Any, Any]:
    """按日志类别构造查询：返回 ``(模型, 条件, 排序, 视图函数)``。

    :raises InputError: 未知类别或非法的枚举过滤值。
    """
    since = _window_start(window_days)
    text = (keyword or "").strip()

    if kind == "tasks":
        conditions: list[Any] = []
        status_value = _enum_filter(TaskStatus, status, "任务状态")
        if status_value is not None:
            conditions.append(TaskRecord.status == status_value)
        if text:
            conditions.append(
                or_(
                    _like(TaskRecord.target_value, text),
                    _like(TaskRecord.error_code, text),
                )
            )
        if since is not None:
            conditions.append(TaskRecord.created_at >= since)
        return TaskRecord, conditions, TaskRecord.created_at.desc(), _task_view

    if kind == "audit":
        conditions = []
        if (action or "").strip():
            conditions.append(AuditLogRecord.action == action.strip())
        if text:
            conditions.append(
                or_(
                    _like(AuditLogRecord.action, text),
                    _like(AuditLogRecord.target, text),
                    _like(AuditLogRecord.actor, text),
                )
            )
        if since is not None:
            conditions.append(AuditLogRecord.created_at >= since)
        return AuditLogRecord, conditions, AuditLogRecord.created_at.desc(), _audit_view

    if kind == "abuse":
        conditions = []
        if (status or "").strip():
            conditions.append(AbuseReportRecord.status == status.strip())
        if (channel or "").strip():
            conditions.append(AbuseReportRecord.channel == channel.strip())
        if text:
            conditions.append(
                or_(
                    _like(AbuseReportRecord.response_summary, text),
                    _like(AbuseReportRecord.channel, text),
                    _like(AbuseReportRecord.status, text),
                )
            )
        if since is not None:
            conditions.append(AbuseReportRecord.created_at >= since)
        return AbuseReportRecord, conditions, AbuseReportRecord.created_at.desc(), _abuse_view

    if kind == "submissions":
        conditions = []
        status_value = _enum_filter(SubmissionStatus, status, "投稿状态")
        if status_value is not None:
            conditions.append(ReportSubmission.status == status_value)
        elif open_only:
            # 默认工作列表只看仍待处理的投稿；已采纳/已驳回留在库里供追溯。
            conditions.append(
                ReportSubmission.status.in_(
                    [
                        SubmissionStatus.RECEIVED,
                        SubmissionStatus.AUTO_VERIFIED,
                        SubmissionStatus.PENDING_REVIEW,
                    ]
                )
            )
        if text:
            conditions.append(
                or_(
                    _like(ReportSubmission.target_domain, text),
                    _like(ReportSubmission.target_url, text),
                )
            )
        if since is not None:
            conditions.append(ReportSubmission.created_at >= since)
        return ReportSubmission, conditions, ReportSubmission.created_at.desc(), _submission_view

    raise InputError("未知的日志类别", detail={"kind": kind})


def _clean_models(models: Mapping[str, str] | None) -> dict[str, str]:
    """只保留合法分工名的模型映射（避免脏键进入路由）。"""
    known = set(PURPOSE_NAMES)
    cleaned: dict[str, str] = {}
    for key, value in (models or {}).items():
        name = str(key).strip().upper()
        if name not in known or not str(value or "").strip():
            continue
        cleaned[name] = str(value).strip()
    return cleaned


def _clean_keywords(values: Sequence[str]) -> list[str]:
    return list(dict.fromkeys(str(item).strip() for item in values if str(item).strip()))


def _normalize_asset(value: str) -> str:
    """资产值规范化：小写、去端口/路径、去尾点。"""
    raw = (value or "").strip()
    if not raw:
        raise InputError("资产不能为空")
    candidate = raw if "://" in raw else f"https://{raw}"
    info = normalize_url(candidate)
    if not info.host:
        raise InputError("资产必须是合法的域名或 URL", detail={"value": value})
    return info.host


def _open_folder(path: Path) -> None:
    """用系统默认文件管理器打开目录。

    Windows 优先 ``explorer.exe``：``os.startfile`` 依赖 ShellExecute/DDE，
    在以管理员或非交互身份运行时可能「返回成功但窗口不出现」；直接启动
    资源管理器进程更可靠。``explorer`` 不可用时再退回 ``os.startfile``。
    两者都失败才抛 ``OSError``，由调用方换算成可读提示。
    """
    if sys.platform.startswith("win"):
        try:
            subprocess.Popen(["explorer.exe", str(path)])
            return
        except OSError:
            os.startfile(str(path))  # type: ignore[attr-defined]
            return
    command = ["open", str(path)] if sys.platform == "darwin" else ["xdg-open", str(path)]
    # 不等待子进程结束：文件管理器关闭时不该反过来卡住后台请求。
    subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _directory_stats(path: Any) -> tuple[int, int]:
    """统计目录下的文件数与总字节数（缺失目录返回 0/0）。"""
    files = 0
    total = 0
    try:
        for item in path.rglob("*"):
            if item.is_file():
                files += 1
                total += item.stat().st_size
    except OSError:  # pragma: no cover - 目录不可读时如实返回 0
        return 0, 0
    return files, total


def _ai_guidance(*, configured: bool, available: bool, missing: Sequence[str]) -> dict[str, Any]:
    """生成 AI 配置引导（未配置时必须明确告诉用户「会失去什么、去哪里配」）。

    三种状态对应不同动作：完全没有记录 → 引导新增；有记录但没装载 → 引导排查；
    已装载但缺分工 → 指出缺哪几项以及缺了会怎样。
    """
    if not configured:
        message = "尚未配置 AI 供应商：报告将回落内置规则模板，视觉、源码与文本研判会明确跳过。"
        steps = [
            "在「模型」页新增一个 OpenAI 兼容供应商（填写接口地址与 API 密钥）。",
            "至少为一个分工填写模型名；只打算配一个模型时填 GENERAL 即可覆盖全部分工。",
            "保存后点击「重新装配」，服务页的 AI 状态会变为可用。",
        ]
    elif not available:
        message = "已配置供应商，但没有任何一个通过装载检查：请检查启用状态、密钥与分工模型。"
        steps = [
            "确认供应商处于「启用」状态，且 API 密钥已填写（密钥只可写入，不会回显）。",
            "确认接口地址是合法的 OpenAI 兼容地址（http/https）。",
            "至少配置一个分工的模型名（GENERAL 可兜底全部分工）。",
            "保存后点击「重新装配」，并查看装配结果里的跳过原因。",
        ]
    elif missing:
        names = "、".join(missing)
        message = f"AI 已可用，但缺少分工：{names}；缺失部分会按说明降级。"
        steps = [f"在现有供应商的「分工 → 模型」中补上 {names} 对应的模型名。"]
    else:
        message = "AI 已就绪：全部分工都有可路由的模型。"
        steps = []

    return {
        "configured": configured,
        "available": available,
        "report_ready": "REPORT" not in missing,
        "missing_purposes": list(missing),
        "message": message,
        "steps": steps,
        "features": [dict(item) for item in AI_FEATURES],
        "fallbacks": [AI_PURPOSE_DEGRADATION[name] for name in missing],
    }


def _self_checks(settings: Settings) -> list[dict[str, Any]]:
    """本地自检项（可读结论 + 是否通过）。"""
    checks: list[dict[str, Any]] = []
    for warning in settings.security_warnings():
        checks.append({"name": "配置安全", "ok": False, "detail": warning})
    for warning in settings.compatibility_warnings():
        checks.append({"name": "配置兼容性", "ok": False, "detail": warning})
    if settings.is_local:
        checks.append(
            {"name": "运行模式", "ok": True, "detail": "本地模式：全功能可用，数据不出本机。"}
        )
    else:
        checks.append({"name": "运行模式", "ok": True, "detail": "公网模式：仅暴露脱敏只读接口。"})
    checks.append(
        {
            "name": "证据目录",
            "ok": settings.data_path("evidence").exists(),
            "detail": str(settings.data_path("evidence")),
        }
    )
    return checks


__all__ = [
    "ACTION_ABUSE_CONFIRM",
    "ACTION_ASSET_CREATE",
    "ACTION_ASSET_DELETE",
    "ACTION_ASSET_DISABLE",
    "ACTION_ASSET_UPDATE",
    "ACTION_FINDING_CLEAR",
    "ACTION_FINDING_DISPOSE",
    "ACTION_FINDING_PROCESS",
    "ACTION_FINDING_REVIEW",
    "ACTION_INTEL_CLIENT_CREATE",
    "ACTION_INTEL_CLIENT_DISABLE",
    "ACTION_INTEL_FETCH",
    "ACTION_LIST_BATCH_CREATE",
    "ACTION_LIST_BATCH_DELETE",
    "ACTION_LIST_CREATE",
    "ACTION_LIST_DELETE",
    "ACTION_LIST_IMPORT",
    "ACTION_LIST_UPDATE",
    "ACTION_LOG_EXPORT",
    "ACTION_PROVIDER_CREATE",
    "ACTION_PROVIDER_DELETE",
    "ACTION_PROVIDER_UPDATE",
    "ACTION_SERVICE_TOGGLE",
    "ACTION_SETTINGS_RESET",
    "ACTION_SETTINGS_UPDATE",
    "ACTION_STORAGE_CLEAN",
    "ACTION_STORAGE_OPEN",
    "ACTION_SUBMISSION_REVIEW",
    "ACTION_TASK_RUN",
    "STORAGE_CLEANABLE",
    "STORAGE_TARGETS",
    "AdminService",
]
