"""命中记录的自动化取证与落库（方案 §4⑤-II）。

为什么取证要「重新抓一次」
------------------------
:class:`~app.engine.contracts.SiteAssessment` 刻意**不携带页面原文**（见该模块
说明）：判定链路只带走脱敏结论，隐私面最小。因此取证必须自己再取一次页面。
这也顺带带来两点好处：

* 取证在 ``goto`` 热路径之外，慢一点不影响用户被拦截时的体验；
* 判定与取证可以各自独立降级 —— 取证失败只意味着「证据链不完整」，
  绝不影响已经做出的判定结论。

落库分工
--------
* 文件本体交给 :class:`~app.engine.forensics.EvidenceStore`（``data/evidence/``）；
* 数据库只写 :class:`~app.db.models.FindingEvidence` 索引行（路径 + 哈希 + 上下文）。

隐私
----
入库的上下文只保留脱敏字段（HTTP 状态、最终 URL、体积、耗时），**不记录**解析
出的 IP、请求头原文或任何访问者信息；证据文件本身取自公开页面，不涉及举报人数据。

合规
----
取证复用 :class:`~app.engine.crawler.fetcher.SafeFetcher`，因此逐跳 SSRF 校验、
robots 遵从、跳转层数与体积上限等规则与检测链路完全一致；证书取证走原始 socket
握手，握手前同样先过 :class:`~app.utils.ssrf.SsrfGuard` —— 没有任何一条路径能
绕过安全裁决。

已知取舍
--------
HTML 证据按 **UTF-8 归一化后的文本**保存（抓取器只回传解码结果）。原始字符集声明
与「是否被截断」记录在索引行的 ``context`` 里，便于日后比对差异来源。
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select

from app.core.degradation import run_with_fallback
from app.core.errors import TrueSightError
from app.core.logging import get_logger, log_event
from app.db.enums import EvidenceKind
from app.db.models import FindingEvidence
from app.db.session import Database
from app.engine.analyzers.ssl_icp import TlsInfo, TlsInspector, analyze_tls
from app.engine.analyzers.text_semantic import ExtractedText, extract_text
from app.engine.forensics import EvidenceArtifact, EvidenceStore
from app.engine.pipeline import PageFetcher
from app.services.findings import fingerprint_for
from app.utils.ssrf import SsrfGuard
from app.utils.urls import UrlInfo, normalize_url

logger = get_logger(__name__)

#: 取证各环节的降级说明（面向用户，不含任何内部细节或主机名）。
NOTES: dict[str, str] = {
    "no_url": "命中记录未提供页面地址，本次未采集内容与证书证据。",
    "bad_url": "目标地址无法规范化，本次未采集内容与证书证据。",
    "blocked": "目标被安全策略拦截，本次未采集内容与证书证据。",
    "no_fetcher": "未启用抓取能力，本次未采集页面内容证据。",
    "fetch_failed": "页面抓取失败，本次未采集页面内容证据。",
    "html_store_failed": "页面原文写入失败，本次未固定页面证据。",
    "text_store_failed": "页面文本写入失败，本次未固定文本证据。",
    "http_only": "目标使用 HTTP 协议，本次未采集证书证据。",
    "no_tls": "未启用证书检查能力，本次未采集证书证据。",
    "tls_unguarded": "未配置安全裁决器，本次未采集证书证据。",
    "tls_failed": "证书检查失败，本次未采集证书证据。",
    "tls_store_failed": "证书信息写入失败，本次未固定证书证据。",
    "manifest_skipped": "本次未产出任何证据文件，未生成证据清单。",
    "manifest_failed": "证据清单生成失败，本次未产出清单。",
    "index_failed": "证据索引写入失败，证据文件已落盘但暂未入库。",
}


@dataclass(frozen=True, slots=True)
class EvidenceOutcome:
    """一次取证的结果。"""

    fingerprint: str
    finding_id: int
    #: 本轮实际固定下来的证据（含清单本身）。
    artifacts: tuple[EvidenceArtifact, ...] = ()
    #: 本次新写入的索引行数。
    indexed: int = 0
    #: 与库中已有证据内容完全一致、跳过重复索引的件数。
    reused: int = 0
    #: 未能采集或未能落库的项目标签（证据类型，或索引落库失败的 ``index``）。
    skipped: tuple[str, ...] = ()
    #: 面向用户的中文说明。
    notes: tuple[str, ...] = ()

    @property
    def degraded(self) -> bool:
        """是否有项目未能完成（降级运行）。"""
        return bool(self.skipped)

    def summary(self) -> dict[str, Any]:
        """脱敏摘要，可直接对外返回。"""
        return {
            "finding_id": self.finding_id,
            "fingerprint": self.fingerprint,
            "kinds": sorted({item.kind.value for item in self.artifacts}),
            "artifact_count": len(self.artifacts),
            "indexed": self.indexed,
            "reused": self.reused,
            "skipped": list(self.skipped),
            "notes": list(self.notes),
            "degraded": self.degraded,
        }


class EvidenceCollector:
    """命中后的自动化取证器。

    ``fetcher`` / ``tls`` / ``ssrf_guard`` 均允许为 ``None``：缺哪一项就少采哪一类
    证据，并在结果里如实记录降级说明。取证是**纯增益**环节 —— 它失败不会改变任何
    判定结论，也不会向调用方抛错。
    """

    def __init__(
        self,
        *,
        store: EvidenceStore,
        database: Database,
        fetcher: PageFetcher | None = None,
        tls: TlsInspector | None = None,
        ssrf_guard: SsrfGuard | None = None,
    ) -> None:
        self._store = store
        self._database = database
        self._fetcher = fetcher
        self._tls = tls
        self._ssrf = ssrf_guard

    @property
    def store(self) -> EvidenceStore:
        """证据文件仓库（校验、打包维权时使用）。"""
        return self._store

    async def collect(self, *, finding_id: int, domain: str, url: str = "") -> EvidenceOutcome:
        """对一条命中记录执行取证。

        :param finding_id: 已落库的命中记录主键（索引行以它为外键）。
        :param domain: 命中域名，用于计算证据目录（与命中记录同一去重键）。
        :param url: 取证目标地址；为空表示只做登记、不采集网络证据。
        """
        fingerprint = fingerprint_for(domain)
        artifacts: list[EvidenceArtifact] = []
        skipped: list[str] = []
        notes: list[str] = []

        target = self._resolve(url, skipped=skipped, notes=notes)
        if target is not None:
            for artifact in await self._collect_page(
                target, fingerprint=fingerprint, skipped=skipped, notes=notes
            ):
                artifacts.append(artifact)
            tls_artifact = await self._collect_tls(
                target, fingerprint=fingerprint, skipped=skipped, notes=notes
            )
            if tls_artifact is not None:
                artifacts.append(tls_artifact)

        manifest = self._write_manifest(
            fingerprint=fingerprint,
            domain=domain,
            finding_id=finding_id,
            artifacts=artifacts,
            skipped=skipped,
            notes=notes,
        )
        if manifest is not None:
            artifacts.append(manifest)

        indexed, reused = self._index(
            finding_id=finding_id, artifacts=artifacts, skipped=skipped, notes=notes
        )

        outcome = EvidenceOutcome(
            fingerprint=fingerprint,
            finding_id=finding_id,
            artifacts=tuple(artifacts),
            indexed=indexed,
            reused=reused,
            skipped=tuple(dict.fromkeys(skipped)),
            notes=tuple(dict.fromkeys(notes)),
        )
        log_event(
            logger,
            logging.INFO,
            "命中取证完成",
            finding_id=finding_id,
            artifact_count=len(artifacts),
            indexed=indexed,
            reused=reused,
            skipped=len(outcome.skipped),
        )
        return outcome

    # -- 内部：目标与安全裁决 ---------------------------------------------

    def _resolve(self, url: str, *, skipped: list[str], notes: list[str]) -> UrlInfo | None:
        """规范化目标地址并做安全裁决；不通过则如实降级。"""
        if not url:
            skipped.extend(("html", "text"))
            notes.append(NOTES["no_url"])
            return None

        try:
            info = normalize_url(url)
        except TrueSightError as error:
            skipped.extend(("html", "text"))
            notes.append(NOTES["bad_url"])
            log_event(
                logger, logging.WARNING, "取证目标无法规范化，已降级", error_code=error.code.value
            )
            return None

        if self._ssrf is not None:
            try:
                self._ssrf.assert_allowed(info)
            except TrueSightError as error:
                skipped.extend(("html", "text", "tls"))
                notes.append(NOTES["blocked"])
                log_event(
                    logger, logging.WARNING, "取证目标被拦截，已降级", error_code=error.code.value
                )
                return None
        return info

    # -- 内部：各类证据 ---------------------------------------------------

    async def _collect_page(
        self, target: UrlInfo, *, fingerprint: str, skipped: list[str], notes: list[str]
    ) -> tuple[EvidenceArtifact, ...]:
        """采集页面原文（HTML）与从其中抽取的纯文本。"""
        fetcher = self._fetcher
        if fetcher is None:
            skipped.extend(("html", "text"))
            notes.append(NOTES["no_fetcher"])
            return ()

        result = await self._capture(
            "html",
            lambda: fetcher.fetch(target.full_url),
            skipped=skipped,
            notes=notes,
            note=NOTES["fetch_failed"],
        )
        if result is None:
            # 文本证据依赖页面内容，抓取失败即一并跳过。
            skipped.append("text")
            return ()

        context: dict[str, Any] = {
            "http_status": result.status_code,
            "final_url": result.final_url,
            "content_type": result.content_type,
            "hops": result.hops,
            "elapsed_ms": round(result.elapsed_ms, 2),
            "truncated": result.truncated,
            "robots_allowed": result.robots_allowed,
            "captured_via": "evidence_refetch",
        }
        html = self._save(
            "html",
            lambda: self._store.save_bytes(
                fingerprint=fingerprint,
                kind=EvidenceKind.HTML,
                payload=result.text.encode("utf-8"),
                context=context,
            ),
            skipped=skipped,
            notes=notes,
            note=NOTES["html_store_failed"],
        )

        extracted: ExtractedText = extract_text(result.text)
        text = self._save(
            "text",
            lambda: self._store.save_text(
                fingerprint=fingerprint,
                kind=EvidenceKind.TEXT,
                text=extracted.visible_text,
                context={
                    **context,
                    "title": extracted.title,
                    "text_length": extracted.text_length,
                    "derived_from": html.relative_path if html is not None else "",
                },
            ),
            skipped=skipped,
            notes=notes,
            note=NOTES["text_store_failed"],
        )

        return tuple(item for item in (html, text) if item is not None)

    async def _collect_tls(
        self, target: UrlInfo, *, fingerprint: str, skipped: list[str], notes: list[str]
    ) -> EvidenceArtifact | None:
        """采集证书信息（含「握手失败」这一事实本身）。"""
        if target.scheme != "https":
            notes.append(NOTES["http_only"])
            return None

        inspector = self._tls
        if inspector is None:
            skipped.append("tls")
            notes.append(NOTES["no_tls"])
            return None
        if self._ssrf is None:
            # 原始 socket 握手没有内建的 SSRF 校验，缺裁决器时宁可不做。
            skipped.append("tls")
            notes.append(NOTES["tls_unguarded"])
            return None

        info = await self._capture(
            "tls",
            lambda: inspector.inspect(target.host, target.effective_port),
            skipped=skipped,
            notes=notes,
            note=NOTES["tls_failed"],
        )
        if info is None:
            return None

        return self._save(
            "tls",
            lambda: self._store.save_json(
                fingerprint=fingerprint,
                kind=EvidenceKind.TLS,
                data=tls_payload(info),
                context={"host": target.host, "port": target.effective_port},
            ),
            skipped=skipped,
            notes=notes,
            note=NOTES["tls_store_failed"],
        )

    # -- 内部：清单与索引 -------------------------------------------------

    def _write_manifest(
        self,
        *,
        fingerprint: str,
        domain: str,
        finding_id: int,
        artifacts: Sequence[EvidenceArtifact],
        skipped: list[str],
        notes: list[str],
    ) -> EvidenceArtifact | None:
        """生成并固定证据清单（清单本身也是一件证据）。

        清单是从已采集的证据派生出来的，因此「没有证据」不算清单失败：
        只记一条说明，不列入 :attr:`EvidenceOutcome.skipped`。
        """
        if not artifacts:
            notes.append(NOTES["manifest_skipped"])
            return None

        manifest = self._store.build_manifest(
            fingerprint=fingerprint,
            domain=domain,
            artifacts=artifacts,
            extra={"finding_id": finding_id},
        )
        return self._save(
            "manifest",
            lambda: self._store.write_manifest(fingerprint=fingerprint, manifest=manifest),
            skipped=skipped,
            notes=notes,
            note=NOTES["manifest_failed"],
        )

    def _index(
        self,
        *,
        finding_id: int,
        artifacts: Sequence[EvidenceArtifact],
        skipped: list[str],
        notes: list[str],
    ) -> tuple[int, int]:
        """把证据写入索引表；内容重复的证据不重复建索引行。"""
        if not artifacts:
            return 0, 0

        try:
            with self._database.session_scope() as session:
                existing: set[tuple[EvidenceKind, str]] = {
                    (kind, digest)
                    for kind, digest in session.execute(
                        select(FindingEvidence.kind, FindingEvidence.sha256).where(
                            FindingEvidence.finding_id == finding_id
                        )
                    ).all()
                }
                indexed = 0
                reused = 0
                for artifact in artifacts:
                    key = (artifact.kind, artifact.sha256)
                    if key in existing:
                        reused += 1
                        continue
                    existing.add(key)
                    session.add(
                        FindingEvidence(
                            finding_id=finding_id,
                            kind=artifact.kind,
                            relative_path=artifact.relative_path,
                            sha256=artifact.sha256,
                            size_bytes=artifact.size_bytes,
                            captured_at=_naive_utc(artifact.captured_at),
                            context=dict(artifact.context),
                        )
                    )
                    indexed += 1
            return indexed, reused
        except TrueSightError as error:
            log_event(
                logger,
                logging.ERROR,
                "证据索引写入失败，已降级",
                finding_id=finding_id,
                error_code=error.code.value,
            )
            skipped.append("index")
            notes.append(NOTES["index_failed"])
            return 0, 0

    # -- 内部：通用兜底 ---------------------------------------------------

    async def _capture[T](
        self,
        label: str,
        step: Callable[[], Awaitable[T]],
        *,
        skipped: list[str],
        notes: list[str],
        note: str,
    ) -> T | None:
        """执行一件网络取证；失败只记降级说明，绝不抛出（取消除外）。"""
        outcome = await run_with_fallback([step])
        if outcome.succeeded:
            return outcome.value

        error = outcome.errors[-1] if outcome.errors else TrueSightError("取证失败")
        skipped.append(label)
        notes.append(note)
        log_event(
            logger,
            logging.WARNING,
            "网络取证失败，已降级",
            evidence=label,
            error_code=error.code.value,
        )
        return None

    @staticmethod
    def _save[T](
        label: str,
        produce: Callable[[], T],
        *,
        skipped: list[str],
        notes: list[str],
        note: str,
    ) -> T | None:
        """执行一件本地落盘；失败只记降级说明，绝不抛出。"""
        try:
            return produce()
        except TrueSightError as error:
            skipped.append(label)
            notes.append(note)
            log_event(
                logger,
                logging.WARNING,
                "证据落盘失败，已降级",
                evidence=label,
                error_code=error.code.value,
            )
            return None


def tls_payload(info: TlsInfo) -> dict[str, Any]:
    """把一次握手结果整理成归档 JSON（只含证书公开信息，无任何私钥材料）。"""
    return {
        "host": info.host,
        "protocol": info.protocol,
        "issuer": info.issuer,
        "subject": info.subject,
        "organization": info.organization,
        "not_before": _iso(info.not_before),
        "not_after": _iso(info.not_after),
        "san_domains": list(info.san_domains),
        "self_signed": info.is_self_signed,
        "reachable": info.reachable,
        "error": info.error,
        "signals": analyze_tls(info).summary(),
    }


def _iso(value: datetime | None) -> str | None:
    """时间转 ISO 字符串；``None`` 原样返回。"""
    return value.isoformat() if value is not None else None


def _naive_utc(moment: datetime) -> datetime:
    """统一为「无时区的 UTC」再落库，避免把带偏移的字符串写进 SQLite 时间列。"""
    if moment.tzinfo is None:
        return moment
    return moment.astimezone(UTC).replace(tzinfo=None)


__all__ = [
    "NOTES",
    "EvidenceCollector",
    "EvidenceOutcome",
    "tls_payload",
]
