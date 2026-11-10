"""对外开放情报（intel feed）服务。

设计目标
--------
* **最小披露**：只输出「已确认 / 已处理」的仿冒目标，不带租户、举报人、备注、
  证据路径、报告正文或内部自增 id；对外 id 用命中指纹派生，稳定且不可枚举。
* **密钥只进不出**：创建客户端时返回一次明文，之后只保留 SHA-256 与前缀。
* **分页稳定**：游标基于 ``(last_seen_at, id)`` 降序，翻页不重不漏。
* **可降级**：限流是进程内令牌桶；单实例部署够用，多实例时替换为共享存储即可，
  接口契约不变。
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import and_, or_, select

from app.core.config import Settings
from app.core.errors import (
    ApiKeyInvalidError,
    InputError,
    NotFoundError,
    ScopeDeniedError,
)
from app.core.logging import get_logger, log_event
from app.core.security import TokenBucketRateLimiter
from app.db.base import utcnow
from app.db.enums import FindingStatus
from app.db.models import ApiClient, Finding, FindingEvidence
from app.db.session import Database

logger = get_logger(__name__)

#: 对外 feed 的作用域。
INTEL_SCOPES: tuple[str, ...] = ("intel.confirmed", "intel.processed")

#: 单页上限；超过部分由调用方翻页，避免一次拉走整库。
MAX_LIMIT = 200
DEFAULT_LIMIT = 100
SCHEMA_VERSION = "1.0"

#: 同一客户端 ``last_used_at`` 的写入节流（秒），避免每个请求都写库。
TOUCH_INTERVAL_SECONDS = 60


@dataclass(frozen=True, slots=True)
class IntelPrincipal:
    """已通过鉴权的调用方。"""

    id: int
    name: str
    scopes: tuple[str, ...]
    rate_limit_per_minute: int

    def allows(self, scope: str) -> bool:
        return scope in self.scopes


class IntelService:
    """情报 feed 与 API 客户端管理。"""

    def __init__(self, *, database: Database, settings: Settings) -> None:
        self._database = database
        self._settings = settings
        self._limiters: dict[int, tuple[int, TokenBucketRateLimiter]] = {}
        self._touched: dict[int, datetime] = {}

    # -- 客户端管理 -------------------------------------------------------

    def create_client(
        self,
        *,
        name: str,
        scopes: list[str] | tuple[str, ...],
        rate_limit_per_minute: int = 60,
        notes: str = "",
        actor: str = "local-admin",
    ) -> dict[str, Any]:
        """创建 API 客户端；明文 Key **只在本响应里出现一次**。"""
        clean_name = (name or "").strip()
        if not clean_name or len(clean_name) > 64:
            raise InputError("客户端名称长度必须在 1–64 个字符之间")
        clean_scopes = tuple(dict.fromkeys(str(item) for item in scopes if str(item).strip()))
        if not clean_scopes:
            raise InputError("至少授予一个作用域", detail={"allowed": list(INTEL_SCOPES)})
        unknown = [item for item in clean_scopes if item not in INTEL_SCOPES]
        if unknown:
            raise InputError(
                "存在未知的作用域", detail={"unknown": unknown, "allowed": list(INTEL_SCOPES)}
            )
        if not 1 <= int(rate_limit_per_minute) <= 600:
            raise InputError("限流必须在 1–600 次/分钟之间")

        raw_key = f"ts_{secrets.token_urlsafe(32)}"
        key_hash = _hash_key(raw_key)
        with self._database.session_scope() as session:
            exists = session.execute(
                select(ApiClient).where(ApiClient.name == clean_name)
            ).scalar_one_or_none()
            if exists is not None:
                raise InputError("该客户端名称已存在", detail={"name": clean_name})
            row = ApiClient(
                name=clean_name,
                key_hash=key_hash,
                key_prefix=raw_key[:10],
                scopes=list(clean_scopes),
                enabled=True,
                rate_limit_per_minute=int(rate_limit_per_minute),
                notes=(notes or "")[:500],
            )
            session.add(row)
            session.flush()
            view = _client_view(row)
        log_event(
            logger,
            logging.INFO,
            "已创建对外情报客户端",
            client=clean_name,
            scopes=list(clean_scopes),
            actor=actor,
        )
        return {**view, "api_key": raw_key}

    def list_clients(self) -> list[dict[str, Any]]:
        with self._database.session_scope() as session:
            rows = list(session.execute(select(ApiClient).order_by(ApiClient.id)).scalars())
            return [_client_view(row) for row in rows]

    def disable_client(self, client_id: int, *, actor: str = "local-admin") -> dict[str, Any]:
        """软停用：保留记录与历史调用归属，密钥立即失效。"""
        with self._database.session_scope() as session:
            row = session.get(ApiClient, client_id)
            if row is None:
                raise NotFoundError("API 客户端不存在", detail={"client_id": client_id})
            row.enabled = False
            session.flush()
            view = _client_view(row)
        log_event(
            logger,
            logging.INFO,
            "已停用对外情报客户端",
            client_id=client_id,
            actor=actor,
        )
        return view

    # -- 鉴权 -------------------------------------------------------------

    def authenticate(self, raw_key: str, scope: str) -> IntelPrincipal:
        """校验 API Key、作用域与限流；失败一律抛统一业务异常。"""
        key = (raw_key or "").strip()
        if not key:
            raise ApiKeyInvalidError("缺少 API Key")
        with self._database.session_scope() as session:
            row = session.execute(
                select(ApiClient).where(
                    ApiClient.key_hash == _hash_key(key),
                    ApiClient.enabled.is_(True),
                )
            ).scalar_one_or_none()
            if row is None:
                raise ApiKeyInvalidError("API Key 无效或已停用")
            principal = IntelPrincipal(
                id=row.id,
                name=row.name,
                scopes=tuple(str(item) for item in (row.scopes or [])),
                rate_limit_per_minute=int(row.rate_limit_per_minute or 60),
            )
            if not principal.allows(scope):
                raise ScopeDeniedError(
                    "该 API Key 没有访问此接口的权限",
                    detail={"required": scope, "granted": list(principal.scopes)},
                )
            self._limiter(principal).check(str(principal.id))
            self._touch(session, row)
        return principal

    def _limiter(self, principal: IntelPrincipal) -> TokenBucketRateLimiter:
        limit = max(1, principal.rate_limit_per_minute)
        existing = self._limiters.get(principal.id)
        if existing is not None and existing[0] == limit:
            return existing[1]
        limiter = TokenBucketRateLimiter(
            rate_per_minute=limit,
            burst=max(1, min(10, limit)),
        )
        self._limiters[principal.id] = (limit, limiter)
        return limiter

    def _touch(self, session: Any, row: ApiClient) -> None:
        """节流更新 ``last_used_at``：单实例下不必每个请求都写一次库。"""
        now = utcnow()
        last = self._touched.get(row.id)
        if last is not None and (now - last).total_seconds() < TOUCH_INTERVAL_SECONDS:
            return
        row.last_used_at = now
        session.flush()
        self._touched[row.id] = now

    # -- feed -------------------------------------------------------------

    def fetch(
        self,
        feed: str,
        *,
        limit: int,
        cursor: str | None,
        since: str | None,
        principal: IntelPrincipal,
        include_processed: bool = False,
    ) -> dict[str, Any]:
        """返回一页标准 JSON。"""
        if feed not in {"confirmed", "processed"}:
            raise InputError("未知的情报类别", detail={"feed": feed})
        scope = f"intel.{feed}"
        if not principal.allows(scope):
            raise ScopeDeniedError(
                "该 API Key 没有访问此接口的权限",
                detail={"required": scope, "granted": list(principal.scopes)},
            )
        size = max(1, min(MAX_LIMIT, int(limit or DEFAULT_LIMIT)))
        conditions: list[Any] = [Finding.status == FindingStatus.CONFIRMED]
        if feed == "processed":
            conditions.append(Finding.processed_at.is_not(None))
        elif not include_processed:
            conditions.append(Finding.processed_at.is_(None))

        since_dt = _parse_since(since)
        if since_dt is not None:
            conditions.append(Finding.last_seen_at >= since_dt)
        cursor_value = _decode_cursor(cursor)
        if cursor_value is not None:
            seen_at, last_id = cursor_value
            conditions.append(
                or_(
                    Finding.last_seen_at < seen_at,
                    and_(Finding.last_seen_at == seen_at, Finding.id < last_id),
                )
            )

        with self._database.session_scope() as session:
            rows = list(
                session.execute(
                    select(Finding)
                    .where(*conditions)
                    .order_by(Finding.last_seen_at.desc(), Finding.id.desc())
                    .limit(size + 1)
                ).scalars()
            )
            has_more = len(rows) > size
            page = rows[:size]
            evidence = _evidence_digests(session, [row.id for row in page])
            items = [self._item(row, evidence.get(row.id, "")) for row in page]
            next_cursor = _encode_cursor(page[-1]) if has_more and page else None

        return {
            "schema_version": SCHEMA_VERSION,
            "feed": feed,
            "generated_at": utcnow().isoformat() + "Z",
            "pagination": {
                "limit": size,
                "next_cursor": next_cursor,
                "has_more": has_more,
            },
            "items": items,
        }

    def _item(self, finding: Finding, evidence_digest: str) -> dict[str, Any]:
        processed = finding.processed_at is not None
        trace = dict(finding.processing_trace or {})
        reason_codes = ["human_confirmed"]
        if processed:
            reason_codes.append("processed")
        actions: list[dict[str, Any]] = []
        abuse = trace.get("abuse")
        if isinstance(abuse, dict):
            reason_codes.append("abuse_trace_created")
            actions.append(
                {
                    "type": "abuse_report",
                    "status": str(abuse.get("status") or ""),
                    "channel": str(abuse.get("channel") or ""),
                }
            )
        return {
            "public_id": f"f_{finding.fingerprint[:24]}",
            "domain": finding.domain,
            "url": finding.url,
            "brand_asset": finding.protected_asset,
            "status": "confirmed",
            "risk_level": finding.risk_level.value,
            "score": int(finding.score or 0),
            "intent": finding.intent.value,
            "reason_codes": reason_codes,
            "confirmed_at": _iso(finding.reviewed_at or finding.last_seen_at),
            "first_seen_at": _iso(finding.first_seen_at),
            "last_seen_at": _iso(finding.last_seen_at),
            "processed": processed,
            "processed_at": _iso(finding.processed_at),
            "actions": actions,
            "evidence_digest": evidence_digest or None,
        }


# ---------------------------------------------------------------------------
# 辅助
# ---------------------------------------------------------------------------


def _hash_key(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _client_view(row: ApiClient) -> dict[str, Any]:
    return {
        "id": row.id,
        "name": row.name,
        "key_prefix": row.key_prefix,
        "scopes": list(row.scopes or []),
        "enabled": bool(row.enabled),
        "rate_limit_per_minute": int(row.rate_limit_per_minute or 60),
        "last_used_at": _iso(row.last_used_at),
        "notes": row.notes or "",
        "created_at": _iso(row.created_at),
    }


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() + "Z" if value is not None else None


def _parse_since(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1]
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise InputError("since 必须是 ISO-8601 时间") from exc
    # 库里统一存无时区 UTC；带时区的输入先换算到 UTC 再丢弃 tzinfo。
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(UTC).replace(tzinfo=None)
    return parsed


def _encode_cursor(row: Finding) -> str:
    payload = json.dumps(
        {"seen_at": row.last_seen_at.isoformat(), "id": row.id},
        separators=(",", ":"),
    ).encode("utf-8")
    return base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def _decode_cursor(value: str | None) -> tuple[datetime, int] | None:
    if not value:
        return None
    text = value.strip()
    padding = "=" * (-len(text) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(text + padding).decode("utf-8"))
        seen_at = datetime.fromisoformat(str(payload["seen_at"]))
        last_id = int(payload["id"])
    except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        raise InputError("cursor 无效") from exc
    return seen_at, last_id


def _evidence_digests(session: Any, finding_ids: list[int]) -> dict[int, str]:
    """按命中聚合一页的证据摘要，避免 N+1 查询。"""
    if not finding_ids:
        return {}
    rows = session.execute(
        select(FindingEvidence.finding_id, FindingEvidence.sha256).where(
            FindingEvidence.finding_id.in_(finding_ids)
        )
    ).all()
    grouped: dict[int, list[str]] = {}
    for finding_id, sha in rows:
        if sha:
            grouped.setdefault(int(finding_id), []).append(str(sha))
    digests: dict[int, str] = {}
    for finding_id, values in grouped.items():
        joined = "|".join(sorted(values))
        digests[finding_id] = "sha256:" + hashlib.sha256(joined.encode("utf-8")).hexdigest()
    return digests


__all__ = [
    "DEFAULT_LIMIT",
    "INTEL_SCOPES",
    "MAX_LIMIT",
    "SCHEMA_VERSION",
    "IntelPrincipal",
    "IntelService",
]
