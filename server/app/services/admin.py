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

import logging
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select

from app import RELEASE_STAGE, __version__
from app.core.config import Settings
from app.core.degradation import CapabilityRegistry
from app.core.errors import ConflictError, InputError, NotFoundError, TrueSightError
from app.core.logging import get_logger, log_event
from app.core.security import SecretBox, SecurityServices, hash_identifier, mask_secret
from app.db.base import utcnow
from app.db.enums import (
    AssetKind,
    FindingStatus,
    ListEntryKind,
    ListType,
    LlmPurpose,
    TaskKind,
    TaskStatus,
)
from app.db.models import (
    AbuseReportRecord,
    AuditLogRecord,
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
from app.services.findings import FindingRecorder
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
from app.services.settings_store import SettingsStore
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
ACTION_LOG_EXPORT = "log.export"
ACTION_FINDING_REVIEW = "finding.review"
ACTION_FINDING_DISPOSE = "finding.dispose"
ACTION_ABUSE_CONFIRM = "abuse.confirm"
ACTION_TASK_RUN = "task.run"

#: 默认查询条数。
DEFAULT_LIMIT = 50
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
            "warnings": self._settings.security_warnings(),
        }

    def capabilities(self) -> list[dict[str, Any]]:
        """每个检测能力的当前状态（可供前端展示「熔断/降级」）。"""
        snapshot = self._registry.snapshot()
        return [
            {
                "capability": capability.value,
                "state": status.state.value,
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
        with self._database.session_scope() as session:
            existing = session.execute(
                select(ProtectedAsset).where(ProtectedAsset.value == normalized)
            ).scalar_one_or_none()
            if existing is not None:
                raise ConflictError("该资产已存在", detail={"value": normalized})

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
        label: str | None = None,
        brand_keywords: Sequence[str] | None = None,
        enabled: bool | None = None,
        notes: str | None = None,
        client_key: str = "",
        actor: str = "local-admin",
    ) -> dict[str, Any]:
        """更新资产（品牌名、关键词、启停、备注）。

        资产本身可删除（见 :meth:`delete_asset`）；停用只是保留在册、便于恢复。
        """
        with self._database.session_scope() as session:
            record = session.get(ProtectedAsset, asset_id)
            if record is None:
                raise NotFoundError("资产不存在", detail={"asset_id": asset_id})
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
        self._audit(ACTION_ASSET_UPDATE, target=view["value"], client_key=client_key, actor=actor)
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
        """黑白名单与词典集条目。"""
        with self._database.session_scope() as session:
            statement = select(ListEntry).order_by(ListEntry.id)
            if list_type is not None:
                statement = statement.where(ListEntry.list_type == list_type)
            rows = list(session.execute(statement).scalars())
            return [_list_view(row) for row in rows]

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
        self._audit(
            ACTION_SETTINGS_UPDATE,
            target=",".join(sorted(values)),
            detail={"values": dict(values), "scheduler": scheduler_note},
            client_key=client_key,
            actor=actor,
        )
        payload = [view.as_dict() for view in views]
        if scheduler_note:
            payload.append({"key": "schedule.note", "label": "调度器", "value": scheduler_note})
        return payload

    def reset_settings(self, *, client_key: str = "", actor: str = "local-admin") -> dict[str, Any]:
        """把所有可调设置恢复为部署基线（清除界面上的全部覆盖）。

        只重置 :data:`~app.services.settings_store.MUTABLE_SETTINGS` 里的参数，
        **不触碰资产、名单、模型供应商、日志等业务数据**。周期任务会按恢复后的
        ``schedule.enabled`` 联动启停，避免「设置显示已关闭、调度器却还在跑」。
        """
        views = self._store.reset()
        scheduler_note = ""
        if self._scheduler is not None:
            if bool(self._settings.schedule.enabled):
                scheduler_note = self._toggle_scheduler(True)
                if getattr(self._scheduler, "running", False):
                    self._scheduler.reschedule()
                    scheduler_note = f"{scheduler_note} 周期任务已按默认间隔重建。".strip()
            else:
                scheduler_note = self._toggle_scheduler(False)

        self._audit(
            ACTION_SETTINGS_RESET,
            target="all",
            detail={"count": len(views), "scheduler": scheduler_note},
            client_key=client_key,
            actor=actor,
        )
        log_event(
            logger,
            logging.WARNING,
            "全部可调设置已重置",
            count=len(views),
            actor=actor,
            scheduler=scheduler_note,
        )
        return {
            "items": [view.as_dict() for view in views],
            "total": len(views),
            "reset": len(views),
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
    ) -> list[dict[str, Any]]:
        """命中记录列表（默认按最近发现时间倒序）。"""
        size = _clamp(limit)
        with self._database.session_scope() as session:
            statement = select(Finding).order_by(Finding.last_seen_at.desc())
            if status is not None:
                statement = statement.where(Finding.status == status)
            rows = list(session.execute(statement.offset(max(0, offset)).limit(size)).scalars())
            return [_finding_view(row, with_report=False) for row in rows]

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
            view = _finding_view(finding, with_report=False)

        self._audit(
            ACTION_FINDING_REVIEW,
            target=str(finding_id),
            detail={"decision": target_status.value},
            client_key=client_key,
            actor=actor,
        )
        return view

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

    # -- 日志 -------------------------------------------------------------

    def logs(self, *, kind: str, limit: int = DEFAULT_LIMIT) -> list[dict[str, Any]]:
        """日志页：按类别返回只读记录。

        :raises InputError: 未知的日志类别。
        """
        return self._log_rows(kind=kind, size=_clamp(limit))

    def export_logs(
        self,
        *,
        kind: str,
        fmt: str = "csv",
        limit: int = DEFAULT_EXPORT_ROWS,
        client_key: str = "",
        actor: str = "local-admin",
    ) -> dict[str, Any]:
        """导出日志（白名单投影 + 行数上限 + 审计留痕）。

        安全取舍：导出只包含 :data:`~app.services.log_export.EXPORT_COLUMNS`
        里的列 —— 任务 ``payload``、举报 ``request_body``、审计 ``detail`` 等
        可能含原始输入的字段一律不导出，避免把「查看日志」升级成「批量外泄」。

        :raises InputError: 未知类别或导出格式。
        """
        if fmt not in {"csv", "json"}:
            raise InputError("导出格式只能是 csv 或 json", detail={"format": fmt})
        size = clamp_export_limit(limit)
        rows = project_rows(kind, self._log_rows(kind=kind, size=size))
        content = to_csv(kind, rows) if fmt == "csv" else to_json(rows)
        filename = export_filename(kind, fmt)

        self._audit(
            ACTION_LOG_EXPORT,
            target=kind,
            detail={"format": fmt, "rows": len(rows), "limit": size},
            client_key=client_key,
            actor=actor,
        )
        log_event(
            logger,
            logging.INFO,
            "日志已导出",
            kind=kind,
            fmt=fmt,
            rows=len(rows),
            actor=actor,
        )
        return {
            "kind": kind,
            "format": fmt,
            "rows": len(rows),
            "filename": filename,
            "media_type": media_type_for(fmt),
            "content": content,
        }

    def _log_rows(self, *, kind: str, size: int) -> list[dict[str, Any]]:
        """按类别取原始视图行（``size`` 由调用方收敛）。"""
        with self._database.session_scope() as session:
            if kind == "tasks":
                rows = session.execute(
                    select(TaskRecord).order_by(TaskRecord.created_at.desc()).limit(size)
                ).scalars()
                return [_task_view(row) for row in rows]
            if kind == "audit":
                rows = session.execute(
                    select(AuditLogRecord).order_by(AuditLogRecord.created_at.desc()).limit(size)
                ).scalars()
                return [_audit_view(row) for row in rows]
            if kind == "abuse":
                rows = session.execute(
                    select(AbuseReportRecord)
                    .order_by(AbuseReportRecord.created_at.desc())
                    .limit(size)
                ).scalars()
                return [_abuse_view(row) for row in rows]
            if kind == "submissions":
                rows = session.execute(
                    select(ReportSubmission)
                    .order_by(ReportSubmission.created_at.desc())
                    .limit(size)
                ).scalars()
                return [_submission_view(row) for row in rows]
        raise InputError("未知的日志类别", detail={"kind": kind})

    # -- 更新与自检 -------------------------------------------------------

    def updates(self) -> dict[str, Any]:
        """更新页：版本、数据占用与自检项。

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

    # -- 审计 -------------------------------------------------------------

    def audit_logs(self, *, limit: int = DEFAULT_LIMIT) -> list[dict[str, Any]]:
        """审计日志（``logs`` 的便捷写法）。"""
        return self.logs(kind="audit", limit=limit)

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
        "reasons": list(record.rationale or []),
        "fingerprint": record.fingerprint,
        "has_report": bool(record.report_markdown),
        "first_seen_at": record.first_seen_at.isoformat() + "Z",
        "last_seen_at": record.last_seen_at.isoformat() + "Z",
        "reviewed_at": record.reviewed_at.isoformat() + "Z" if record.reviewed_at else None,
        "reviewed_by": record.reviewed_by,
    }
    if with_report:
        # 报告正文含模型生成的文本，前端必须按受控 Markdown/纯文本渲染。
        view["report_markdown"] = record.report_markdown
        view["score_factors"] = dict(record.score_factors or {})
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


def _submission_view(record: ReportSubmission) -> dict[str, Any]:
    return {
        "id": record.id,
        "target_domain": record.target_domain,
        "target_url": record.target_url,
        "status": record.status.value,
        "finding_id": record.finding_id,
        "auto_verdict": dict(record.auto_verdict or {}),
        "created_at": record.created_at.isoformat() + "Z",
        "reviewed_at": record.reviewed_at.isoformat() + "Z" if record.reviewed_at else None,
        # 隐私：举报人标识只以哈希前缀形式展示
        "submitter_hash_prefix": (record.submitter_hash or "")[:12],
    }


# ---------------------------------------------------------------------------
# 辅助
# ---------------------------------------------------------------------------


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
    "ACTION_FINDING_DISPOSE",
    "ACTION_FINDING_REVIEW",
    "ACTION_LIST_CREATE",
    "ACTION_LIST_DELETE",
    "ACTION_LIST_UPDATE",
    "ACTION_LOG_EXPORT",
    "ACTION_PROVIDER_CREATE",
    "ACTION_PROVIDER_DELETE",
    "ACTION_PROVIDER_UPDATE",
    "ACTION_SERVICE_TOGGLE",
    "ACTION_SETTINGS_RESET",
    "ACTION_SETTINGS_UPDATE",
    "ACTION_TASK_RUN",
    "AdminService",
]
