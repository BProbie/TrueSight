"""对外举报通道（方案 §4⑤-III）。

为什么默认「只演练、不发送」
----------------------------
向注册商 / 托管商 / 反诈平台提交仿冒举报，是**对外产生法律与声誉后果**的动作：
一旦提交错误目标，就是在诬告一家正常站点。因此本模块的默认行为是
**dry-run** —— 把要发送的内容完整生成、落库留痕，但不真正发出去；只有人工在
管理后台确认（``confirmed=True`` 或 :meth:`AbuseService.confirm`）之后，才会
通过已配置的真实通道发送。

通道形态
--------
===========  ==================  ==========================================
形态          触发条件             行为
===========  ==================  ==========================================
``dry_run``  默认                 只生成请求体并落库，零网络调用
``webhook``  配置了端点与开关      POST JSON 到端点；失败只记降级，不抛错
===========  ==================  ==========================================

冗余与降级
----------
* 未配置真实通道、端点缺失或被熔断 → 一律回落到 dry-run，**举报流程不会中断**；
* 通道调用失败 → 记录 ``failed`` 状态并将错误归一为项目错误类型，交由人工处理；
* 无论成败都写 :class:`~app.db.models.AbuseReportRecord`，保证「做了什么」可追溯。

隐私与合规
----------
提交内容只包含**站点自身的事实**（域名、URL、结论、依据、报告正文），
不含举报人信息、不含访客数据、不含原始证据文件本体；证据链以清单引用方式
留存在本地，由人工按需打包，绝不自动外传。
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol, runtime_checkable

import httpx
from pydantic import SecretStr
from sqlalchemy import select

from app.core.config import Settings
from app.core.errors import (
    ConflictError,
    FeatureDisabledError,
    InputError,
    NotFoundError,
    TrueSightError,
    UpstreamError,
)
from app.core.logging import get_logger, log_event
from app.db.base import utcnow
from app.db.models import AbuseReportRecord, Finding
from app.db.session import Database
from app.utils.ssrf import SsrfGuard
from app.utils.urls import normalize_url

logger = get_logger(__name__)

#: 通道形态。
MODE_DRY_RUN = "dry_run"
MODE_WEBHOOK = "webhook"

#: 受理记录状态。
STATUS_DRY_RUN = "dry_run"
STATUS_SUBMITTED = "submitted"
STATUS_FAILED = "failed"

MODE_LABELS: dict[str, str] = {
    MODE_DRY_RUN: "演练模式（只生成、不发送）",
    MODE_WEBHOOK: "Webhook 通道",
}

STATUS_LABELS: dict[str, str] = {
    STATUS_DRY_RUN: "演练留痕",
    STATUS_SUBMITTED: "已提交",
    STATUS_FAILED: "提交失败",
}

#: 报告正文随举报一起提交的字符上限（避免超出通道请求体限制）。
MAX_REPORT_CHARS = 8000


@dataclass(frozen=True, slots=True)
class AbusePayload:
    """一次举报提交的内容（全部是站点事实，不含任何个人信息）。"""

    domain: str
    url: str = ""
    brand: str = ""
    intent: str = "unknown"
    risk_level: str = "unknown"
    score: int = 0
    reasons: tuple[str, ...] = ()
    report_markdown: str = ""
    #: 本地证据清单的相对路径（引用而非上传，证据本体不出网）。
    evidence_manifest: str = ""
    #: 发起方标识（默认本地管理员），不含举报人隐私。
    submitted_by: str = "local-admin"

    def as_dict(self) -> dict[str, Any]:
        """可安全序列化并入库/外发的字段集合。"""
        return {
            "domain": self.domain,
            "url": self.url,
            "brand": self.brand,
            "intent": self.intent,
            "risk_level": self.risk_level,
            "score": self.score,
            "reasons": list(self.reasons),
            "report_markdown": self.report_markdown,
            "evidence_manifest": self.evidence_manifest,
            "submitted_by": self.submitted_by,
        }


@dataclass(frozen=True, slots=True)
class ChannelReceipt:
    """通道返回的受理回执。"""

    status: str
    summary: str = ""
    external_id: str = ""


@dataclass(frozen=True, slots=True)
class AbuseOutcome:
    """一次举报提交的结果（含留痕记录主键）。"""

    record_id: int
    finding_id: int | None
    channel: str
    status: str
    request_body: dict[str, Any] = field(default_factory=dict)
    summary: str = ""

    @property
    def dry_run(self) -> bool:
        """本次是否只是演练（未真正对外发送）。"""
        return self.status == STATUS_DRY_RUN

    @property
    def ok(self) -> bool:
        """是否已完成（演练或提交成功）。"""
        return self.status in (STATUS_DRY_RUN, STATUS_SUBMITTED)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.record_id,
            "finding_id": self.finding_id,
            "channel": self.channel,
            "channel_label": MODE_LABELS.get(self.channel, self.channel),
            "status": self.status,
            "status_label": STATUS_LABELS.get(self.status, self.status),
            "dry_run": self.dry_run,
            "summary": self.summary,
            "request_body": dict(self.request_body),
        }


def build_payload(
    finding: Finding,
    *,
    brand: str = "",
    evidence_manifest: str = "",
    submitted_by: str = "local-admin",
    report_markdown: str = "",
    max_report_chars: int = MAX_REPORT_CHARS,
) -> AbusePayload:
    """由命中记录构造举报内容（纯函数，便于单测与审计）。"""
    report = report_markdown or finding.report_markdown or ""
    return AbusePayload(
        domain=finding.domain,
        url=finding.url,
        brand=brand,
        intent=finding.intent.value if hasattr(finding.intent, "value") else str(finding.intent),
        risk_level=(
            finding.risk_level.value
            if hasattr(finding.risk_level, "value")
            else str(finding.risk_level)
        ),
        score=int(finding.score or 0),
        reasons=tuple(str(item) for item in (finding.rationale or [])),
        report_markdown=report[:max_report_chars],
        evidence_manifest=evidence_manifest,
        submitted_by=submitted_by,
    )


@runtime_checkable
class AbuseChannel(Protocol):
    """举报通道接口。"""

    name: str

    async def submit(self, payload: AbusePayload) -> ChannelReceipt:
        """提交举报；失败应抛 :class:`~app.core.errors.TrueSightError`。"""
        ...


class DryRunAbuseChannel:
    """演练通道：完整生成请求体，但零网络调用。"""

    name = MODE_DRY_RUN

    async def submit(self, payload: AbusePayload) -> ChannelReceipt:
        return ChannelReceipt(
            status=STATUS_DRY_RUN,
            summary=f"演练模式：已生成提交内容（目标 {payload.domain}），未对外发送。",
        )


class WebhookAbuseChannel:
    """以 HTTP POST 提交举报的通用通道。

    做成通用 Webhook 而非绑定某家平台，是因为举报渠道（注册商、反诈平台、
    品牌保护服务商）各不相同，换渠道只需改配置，不改代码。
    """

    name = MODE_WEBHOOK

    def __init__(
        self,
        *,
        endpoint: str,
        api_key: SecretStr | str = "",
        client: httpx.AsyncClient | None = None,
        timeout: float = 15.0,
        ssrf_guard: SsrfGuard | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        if not endpoint:
            raise InputError("举报通道端点不能为空")
        # 端点在装配期就做结构校验，避免运行期才发现配置非法。
        self._url = normalize_url(endpoint)
        key = api_key.get_secret_value() if isinstance(api_key, SecretStr) else api_key
        self._api_key = key
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(timeout=httpx.Timeout(timeout))
        self._ssrf = ssrf_guard
        self._extra_headers = dict(extra_headers or {})

    async def aclose(self) -> None:
        """关闭内部自建的 HTTP 客户端。"""
        if self._owns_client:
            await self._client.aclose()

    async def submit(self, payload: AbusePayload) -> ChannelReceipt:
        """POST 举报内容。

        :raises SsrfBlockedError: 端点命中 SSRF 规则。
        :raises UpstreamError: 网络失败或上游非 2xx。
        """
        if self._ssrf is not None:
            self._ssrf.assert_allowed(self._url)

        try:
            response = await self._client.post(
                self._url.full_url,
                json=payload.as_dict(),
                headers=self._headers(),
            )
        except httpx.HTTPError as exc:
            raise UpstreamError(
                "举报通道请求失败",
                detail={"error_type": type(exc).__name__},
                cause=exc,
            ) from exc

        if response.status_code >= 400:
            raise UpstreamError(
                "举报通道返回异常状态",
                detail={"status_code": response.status_code},
            )
        return ChannelReceipt(
            status=STATUS_SUBMITTED,
            summary=f"通道已受理（HTTP {response.status_code}）。",
            external_id=_external_id(response),
        )

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json", **self._extra_headers}
        if self._api_key:
            # 密钥只出现在请求头里，绝不进日志、异常或留痕记录。
            headers["Authorization"] = f"Bearer {self._api_key}"
        return headers


def _external_id(response: httpx.Response) -> str:
    """尽力从响应体里取出通道侧编号（取不到就留空，绝不因此报错）。"""
    try:
        payload = response.json()
    except ValueError:
        return ""
    if isinstance(payload, dict):
        for key in ("id", "report_id", "ticket", "ticket_id"):
            value = payload.get(key)
            if isinstance(value, str | int):
                return str(value)
    return ""


class AbuseService:
    """举报通道的服务层：判定是否可发送、留痕、以及人工确认后的补发。"""

    def __init__(
        self,
        *,
        settings: Settings,
        database: Database,
        channel: AbuseChannel | None = None,
        dry_run_channel: AbuseChannel | None = None,
    ) -> None:
        self._settings = settings
        self._database = database
        self._channel = channel
        self._dry_run = dry_run_channel or DryRunAbuseChannel()

    @property
    def enabled(self) -> bool:
        """功能开关（管理后台「服务」页可关闭）。"""
        return self._settings.features.abuse_channel_enabled

    @property
    def has_real_channel(self) -> bool:
        """是否配置了真实通道（否则一切提交都只能演练）。"""
        return self._channel is not None

    @property
    def channel_name(self) -> str:
        """当前生效的通道标识（未配置真实通道时即演练通道）。"""
        return self._channel.name if self._channel is not None else self._dry_run.name

    def describe(self) -> dict[str, Any]:
        """通道能力摘要（管理后台展示用；绝不包含密钥）。"""
        return {
            "enabled": self.enabled,
            "channel": self.channel_name,
            "channel_label": MODE_LABELS.get(self.channel_name, self.channel_name),
            "has_real_channel": self.has_real_channel,
            "dry_run": not self.has_real_channel,
        }

    # -- 提交 -------------------------------------------------------------

    async def submit_finding(
        self,
        finding: Finding,
        *,
        confirmed: bool = False,
        brand: str = "",
        evidence_manifest: str = "",
        actor: str = "local-admin",
    ) -> AbuseOutcome:
        """提交一条命中记录的举报。

        :param confirmed: 是否已由人工确认。缺省 ``False`` → 只做演练留痕，
            这是「默认不对外发送」这条安全约束在代码里的落点。
        """
        self._assert_enabled()
        payload = build_payload(
            finding,
            brand=brand,
            evidence_manifest=evidence_manifest,
            submitted_by=actor,
        )
        channel: AbuseChannel = (
            self._channel if (confirmed and self._channel is not None) else self._dry_run
        )
        return await self._submit(
            finding_id=finding.id,
            channel=channel,
            payload=payload,
            note="" if confirmed else "未经人工确认，本次仅演练留痕。",
            actor=actor if confirmed else "",
        )

    async def confirm(self, record_id: int, *, actor: str = "local-admin") -> AbuseOutcome:
        """人工确认一条演练记录：用真实通道补发。

        :raises NotFoundError: 记录不存在。
        :raises ConflictError: 该记录已经提交过。
        """
        record = self._load_record(record_id)
        if record.status == STATUS_SUBMITTED:
            raise ConflictError("该举报已提交，无需重复确认", detail={"record_id": record_id})

        self._assert_enabled()
        channel: AbuseChannel = self._channel if self._channel is not None else self._dry_run
        payload = build_payload(
            self._load_finding(record.finding_id),
            submitted_by=actor,
            report_markdown=str((record.request_body or {}).get("report_markdown", "")),
            evidence_manifest=str((record.request_body or {}).get("evidence_manifest", "")),
        )
        outcome = await self._submit(
            finding_id=record.finding_id,
            channel=channel,
            payload=payload,
            note="经人工确认后提交。"
            if self._channel is not None
            else "未配置真实通道，仍按演练处理。",
            actor=actor,
            record_id=record_id,
        )
        return outcome

    async def aclose(self) -> None:
        """释放通道自建的 HTTP 客户端（注入的客户端由调用方负责）。"""
        closer = getattr(self._channel, "aclose", None)
        if closer is not None:
            await closer()

    # -- 查询 -------------------------------------------------------------

    def list_records(self, *, limit: int = 50) -> list[AbuseReportRecord]:
        """按创建时间倒序返回举报留痕。"""
        with self._database.session_scope() as session:
            rows = list(
                session.execute(
                    select(AbuseReportRecord)
                    .order_by(AbuseReportRecord.created_at.desc())
                    .limit(max(1, limit))
                ).scalars()
            )
            for row in rows:
                session.expunge(row)
            return rows

    # -- 内部 -------------------------------------------------------------

    async def _submit(
        self,
        *,
        finding_id: int | None,
        channel: AbuseChannel,
        payload: AbusePayload,
        note: str,
        actor: str,
        record_id: int | None = None,
    ) -> AbuseOutcome:
        """执行一次通道提交并把结果留痕；通道失败不抛错。"""
        request_body = payload.as_dict()
        status = STATUS_DRY_RUN
        summary = note
        submitted_at: datetime | None = None

        try:
            receipt = await channel.submit(payload)
        except TrueSightError as error:
            status = STATUS_FAILED
            summary = f"{error.message}（{note}）" if note else error.message
            log_event(
                logger,
                logging.WARNING,
                "举报通道提交失败，已留痕待人工处理",
                channel=channel.name,
                finding_id=finding_id,
                error_code=error.code.value,
            )
        else:
            status = receipt.status
            summary = f"{receipt.summary} {note}".strip()
            if status == STATUS_SUBMITTED:
                submitted_at = utcnow()

        record_id = self._persist(
            record_id=record_id,
            finding_id=finding_id,
            channel=channel.name,
            status=status,
            request_body=request_body,
            summary=summary,
            submitted_at=submitted_at,
            actor=actor,
        )
        log_event(
            logger,
            logging.INFO,
            "举报处置已留痕",
            record_id=record_id,
            channel=channel.name,
            status=status,
            finding_id=finding_id,
        )
        return AbuseOutcome(
            record_id=record_id,
            finding_id=finding_id,
            channel=channel.name,
            status=status,
            request_body=request_body,
            summary=summary,
        )

    def _persist(
        self,
        *,
        record_id: int | None,
        finding_id: int | None,
        channel: str,
        status: str,
        request_body: dict[str, Any],
        summary: str,
        submitted_at: datetime | None,
        actor: str,
    ) -> int:
        with self._database.session_scope() as session:
            if record_id is None:
                record = AbuseReportRecord(
                    finding_id=finding_id,
                    channel=channel,
                    status=status,
                    request_body=request_body,
                    response_summary=summary[:2000],
                    submitted_at=submitted_at,
                    reviewed_by=actor,
                )
                session.add(record)
            else:
                record = session.get(AbuseReportRecord, record_id)
                if record is None:
                    raise NotFoundError("举报留痕记录不存在", detail={"record_id": record_id})
                record.channel = channel
                record.status = status
                record.request_body = request_body
                record.response_summary = summary[:2000]
                record.submitted_at = submitted_at
                record.reviewed_by = actor
            session.flush()
            return record.id

    def _load_record(self, record_id: int) -> AbuseReportRecord:
        with self._database.session_scope() as session:
            record = session.get(AbuseReportRecord, record_id)
            if record is None:
                raise NotFoundError("举报留痕记录不存在", detail={"record_id": record_id})
            session.expunge(record)
            return record

    def _load_finding(self, finding_id: int | None) -> Finding:
        if finding_id is None:
            raise NotFoundError("该举报留痕未关联命中记录")
        with self._database.session_scope() as session:
            finding = session.get(Finding, finding_id)
            if finding is None:
                raise NotFoundError("关联的命中记录不存在", detail={"finding_id": finding_id})
            session.expunge(finding)
            return finding

    def _assert_enabled(self) -> None:
        if not self.enabled:
            raise FeatureDisabledError("自动举报通道当前未启用")


def build_abuse_service(
    settings: Settings,
    *,
    database: Database,
    ssrf_guard: SsrfGuard | None = None,
    client: httpx.AsyncClient | None = None,
) -> AbuseService:
    """按配置装配举报服务。

    配置了 ``webhook`` 但端点缺失时，不视为致命错误：记录一条告警并降级为
    dry-run，保证举报流程本身始终可用（举报只是处置手段之一）。
    """
    mode = settings.abuse.channel_mode.strip().lower()
    channel: AbuseChannel | None = None
    if mode == MODE_WEBHOOK and settings.abuse.channel_endpoint.strip():
        channel = WebhookAbuseChannel(
            endpoint=settings.abuse.channel_endpoint,
            api_key=settings.abuse.channel_api_key or "",
            client=client,
            timeout=settings.abuse.channel_timeout_seconds,
            ssrf_guard=ssrf_guard,
        )
    elif mode == MODE_WEBHOOK:
        log_event(
            logger,
            logging.WARNING,
            "举报通道配置为 webhook 但缺少端点，已降级为演练模式",
            mode=mode,
        )
    return AbuseService(settings=settings, database=database, channel=channel)
