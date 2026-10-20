"""``app.services.evidence`` 的单元测试。

关注点
------
1. **取证是纯增益**：任何一步失败都只记降级说明，绝不抛错、绝不改变判定。
2. **证据链自洽**：文件可校验（SHA-256）、索引行与文件一一对应、清单可自证。
3. **幂等**：内容完全相同的证据不重复建索引行。
4. **安全裁决先于采集**：SSRF 拦截时一次网络请求都不发；证书握手的原始
   socket 路径在没有裁决器时直接放弃（fail-closed）。

全部依赖为注入的假实现，测试不访问真实网络。
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.core.errors import StorageError, UpstreamError
from app.db.enums import EvidenceKind, FindingSource, Intent, RiskLevel
from app.db.models import FindingEvidence
from app.db.session import Database
from app.engine.analyzers.ssl_icp import TlsInfo
from app.engine.contracts import SiteAssessment, Verdict
from app.engine.crawler.fetcher import FetchResult
from app.engine.forensics import EvidenceStore
from app.services.evidence import NOTES, EvidenceCollector, tls_payload
from app.services.findings import FindingRecorder, fingerprint_for
from app.utils.ssrf import SsrfGuard
from sqlalchemy import select

#: 测试统一使用该公网 IP 作为解析结果，避免任何真实 DNS 查询。
FAKE_PUBLIC_IP = "93.184.216.34"

DOMAIN = "fake.example"
LOGIN_URL = f"https://{DOMAIN}/login"

HTML = (
    "<html><head><title>稳赚理财 官方登录</title></head>"
    '<body><form action="/login"><input name="account"><input name="password"></form>'
    "立即充值提现，导师带单稳赚不赔</body></html>"
)

MOMENT = datetime(2026, 10, 20, 12, 0, 0, tzinfo=UTC)


def fake_resolver(_host: str) -> tuple[str, ...]:
    return (FAKE_PUBLIC_IP,)


def make_guard(settings: Any) -> SsrfGuard:
    return SsrfGuard.from_settings(settings, resolver=fake_resolver)


# ---------------------------------------------------------------------------
# 假实现
# ---------------------------------------------------------------------------


def fetch_result(url: str, html: str = HTML, *, status_code: int = 200) -> FetchResult:
    return FetchResult(
        requested_url=url,
        final_url=url,
        status_code=status_code,
        content_type="text/html",
        text=html,
        headers={"content-type": "text/html; charset=utf-8"},
        hops=0,
        elapsed_ms=15.0,
        truncated=False,
    )


class FakeFetcher:
    """假抓取器：记录被请求的地址，便于断言「拦截时一次都没抓」。"""

    name = "fake"

    def __init__(self, html: str = HTML, *, error: Exception | None = None) -> None:
        self._html = html
        self._error = error
        self.calls: list[str] = []

    async def fetch(self, url: str, *, respect_robots: bool | None = None) -> FetchResult:
        self.calls.append(url)
        if self._error is not None:
            raise self._error
        return fetch_result(url, self._html)


class FakeTls:
    """假证书检查器。"""

    name = "fake"

    def __init__(self, info: TlsInfo | None = None, *, error: Exception | None = None) -> None:
        self._info = info
        self._error = error
        self.calls: list[tuple[str, int]] = []

    async def inspect(self, host: str, port: int = 443) -> TlsInfo:
        self.calls.append((host, port))
        if self._error is not None:
            raise self._error
        assert self._info is not None
        return self._info


class UnwritableDatabase:
    """模拟「数据库不可写」：会话一建立就抛错。"""

    def session_scope(self) -> Any:
        raise StorageError("模拟数据库不可用")


def default_tls_info() -> TlsInfo:
    return TlsInfo(
        host=DOMAIN,
        issuer="C = US, O = Let's Encrypt, CN = R3",
        subject=f"CN = {DOMAIN}",
        organization="",
        not_before=datetime(2026, 1, 1, tzinfo=UTC),
        not_after=datetime(2027, 1, 1, tzinfo=UTC),
        san_domains=(DOMAIN,),
        is_self_signed=False,
        protocol="TLSv1.3",
    )


def make_finding(database: Database, domain: str = DOMAIN) -> int:
    """先按正常流程落一条命中记录，返回其主键。"""
    recorder = FindingRecorder(database)
    finding = recorder.upsert(
        domain=domain,
        url=f"https://{domain}/login",
        source=FindingSource.REPORT,
        assessment=SiteAssessment(
            domain=domain,
            verdict=Verdict.DANGEROUS,
            score=88,
            risk_level=RiskLevel.HIGH,
            intent=Intent.PHISHING,
            reasons=("脚本化结论",),
        ),
    )
    return finding.id


def make_collector(
    database: Database,
    tmp_path: Path,
    *,
    fetcher: Any = None,
    tls: Any = None,
    guard: SsrfGuard | None = None,
    store: EvidenceStore | None = None,
) -> EvidenceCollector:
    return EvidenceCollector(
        store=store or EvidenceStore(tmp_path / "evidence"),
        database=database,  # type: ignore[arg-type]
        fetcher=fetcher,
        tls=tls,
        ssrf_guard=guard,
    )


def evidence_rows(database: Database) -> list[FindingEvidence]:
    with database.session_scope() as session:
        found = list(session.execute(select(FindingEvidence)).scalars())
        for row in found:
            session.expunge(row)
        return found


# ---------------------------------------------------------------------------
# 完整取证
# ---------------------------------------------------------------------------


async def test_collect_gathers_html_text_tls_and_manifest(
    database: Database, settings: Any, tmp_path: Path
) -> None:
    finding_id = make_finding(database)
    fetcher = FakeFetcher()
    tls = FakeTls(default_tls_info())
    collector = make_collector(
        database, tmp_path, fetcher=fetcher, tls=tls, guard=make_guard(settings)
    )

    outcome = await collector.collect(finding_id=finding_id, domain=DOMAIN, url=LOGIN_URL)

    assert outcome.fingerprint == fingerprint_for(DOMAIN)
    assert outcome.skipped == ()
    assert outcome.degraded is False
    assert outcome.indexed == 4
    assert outcome.reused == 0
    assert sorted(item.kind.value for item in outcome.artifacts) == [
        "html",
        "report",
        "text",
        "tls",
    ]
    # 每件证据都能通过哈希校验，且确实落在证据目录里
    assert all(collector.store.verify(item) for item in outcome.artifacts)
    for item in outcome.artifacts:
        assert collector.store.absolute_path(item.relative_path).is_file()

    assert fetcher.calls == [LOGIN_URL]
    assert tls.calls == [(DOMAIN, 443)]


async def test_collect_writes_one_index_row_per_artifact(
    database: Database, settings: Any, tmp_path: Path
) -> None:
    finding_id = make_finding(database)
    collector = make_collector(
        database,
        tmp_path,
        fetcher=FakeFetcher(),
        tls=FakeTls(default_tls_info()),
        guard=make_guard(settings),
    )

    outcome = await collector.collect(finding_id=finding_id, domain=DOMAIN, url=LOGIN_URL)

    rows = evidence_rows(database)
    assert len(rows) == 4
    assert {row.kind for row in rows} == {
        EvidenceKind.HTML,
        EvidenceKind.TEXT,
        EvidenceKind.TLS,
        EvidenceKind.REPORT,
    }
    assert all(row.finding_id == finding_id for row in rows)
    assert {row.sha256 for row in rows} == {item.sha256 for item in outcome.artifacts}
    # 隐私：上下文不含原始 IP 或请求头原文
    assert all("ip" not in key for row in rows for key in row.context)


async def test_html_evidence_keeps_original_page_text(
    database: Database, settings: Any, tmp_path: Path
) -> None:
    finding_id = make_finding(database)
    collector = make_collector(
        database, tmp_path, fetcher=FakeFetcher(), guard=make_guard(settings)
    )

    outcome = await collector.collect(finding_id=finding_id, domain=DOMAIN, url=LOGIN_URL)

    html = next(item for item in outcome.artifacts if item.kind is EvidenceKind.HTML)
    saved = collector.store.absolute_path(html.relative_path).read_text(encoding="utf-8")
    assert saved == HTML

    text = next(item for item in outcome.artifacts if item.kind is EvidenceKind.TEXT)
    visible = collector.store.absolute_path(text.relative_path).read_text(encoding="utf-8")
    # 可见文本已剥离标签，但保留页面文案本身；标题单独记录在上下文里
    assert "<html>" not in visible
    assert visible == "立即充值提现，导师带单稳赚不赔"
    assert text.context["title"] == "稳赚理财 官方登录"
    assert text.context["derived_from"] == html.relative_path


async def test_manifest_is_written_and_indexed(
    database: Database, settings: Any, tmp_path: Path
) -> None:
    finding_id = make_finding(database)
    collector = make_collector(
        database,
        tmp_path,
        fetcher=FakeFetcher(),
        tls=FakeTls(default_tls_info()),
        guard=make_guard(settings),
    )

    outcome = await collector.collect(finding_id=finding_id, domain=DOMAIN, url=LOGIN_URL)

    manifest = next(item for item in outcome.artifacts if item.kind is EvidenceKind.REPORT)
    payload = collector.store.absolute_path(manifest.relative_path).read_text(encoding="utf-8")
    assert "truesight.evidence.manifest/1" in payload
    assert '"domain":"fake.example"' in payload
    assert f'"finding_id":{finding_id}' in payload
    assert manifest.relative_path.endswith("manifest.json")


# ---------------------------------------------------------------------------
# 幂等
# ---------------------------------------------------------------------------


async def test_second_collect_reuses_identical_content(
    database: Database, settings: Any, tmp_path: Path
) -> None:
    finding_id = make_finding(database)
    collector = make_collector(
        database,
        tmp_path,
        fetcher=FakeFetcher(),
        tls=FakeTls(default_tls_info()),
        guard=make_guard(settings),
    )

    await collector.collect(finding_id=finding_id, domain=DOMAIN, url=LOGIN_URL)
    second = await collector.collect(finding_id=finding_id, domain=DOMAIN, url=LOGIN_URL)

    # 内容一致的 HTML / TEXT / TLS 不再重复建索引；清单含生成时间，每次都会新写一份。
    assert second.reused == 3
    assert second.indexed == 1
    assert second.degraded is False
    assert len(evidence_rows(database)) == 5


async def test_collect_is_safe_to_call_without_fetched_page(
    database: Database, settings: Any, tmp_path: Path
) -> None:
    """页面抓不到时也必须有结论：只登记「没采到」，不抛错。"""
    finding_id = make_finding(database)
    collector = make_collector(
        database,
        tmp_path,
        fetcher=FakeFetcher(error=UpstreamError("上游异常")),
        tls=FakeTls(default_tls_info()),
        guard=make_guard(settings),
    )

    outcome = await collector.collect(finding_id=finding_id, domain=DOMAIN, url=LOGIN_URL)

    assert outcome.skipped == ("html", "text")
    assert NOTES["fetch_failed"] in outcome.notes
    # 证书取证与页面抓取互不依赖，仍然完成
    assert EvidenceKind.TLS in {item.kind for item in outcome.artifacts}
    assert outcome.indexed == 2


# ---------------------------------------------------------------------------
# 降级与降级可见性
# ---------------------------------------------------------------------------


async def test_missing_capabilities_are_reported(database: Database, tmp_path: Path) -> None:
    finding_id = make_finding(database)
    collector = make_collector(database, tmp_path, guard=None)

    outcome = await collector.collect(finding_id=finding_id, domain=DOMAIN, url=LOGIN_URL)

    assert outcome.artifacts == ()
    assert outcome.indexed == 0
    assert outcome.skipped == ("html", "text", "tls")
    assert NOTES["no_fetcher"] in outcome.notes
    assert NOTES["no_tls"] in outcome.notes
    assert NOTES["manifest_skipped"] in outcome.notes
    assert evidence_rows(database) == []


async def test_certificate_capture_requires_the_ssrf_guard(
    database: Database, tmp_path: Path
) -> None:
    """原始 socket 握手必须过裁决器；缺裁决器时宁可不采（fail-closed）。"""
    finding_id = make_finding(database)
    tls = FakeTls(default_tls_info())
    collector = make_collector(database, tmp_path, fetcher=FakeFetcher(), tls=tls, guard=None)

    outcome = await collector.collect(finding_id=finding_id, domain=DOMAIN, url=LOGIN_URL)

    assert tls.calls == []
    assert outcome.skipped == ("tls",)
    assert NOTES["tls_unguarded"] in outcome.notes


async def test_certificate_failure_does_not_block_content_evidence(
    database: Database, settings: Any, tmp_path: Path
) -> None:
    finding_id = make_finding(database)
    collector = make_collector(
        database,
        tmp_path,
        fetcher=FakeFetcher(),
        tls=FakeTls(error=UpstreamError("握手失败")),
        guard=make_guard(settings),
    )

    outcome = await collector.collect(finding_id=finding_id, domain=DOMAIN, url=LOGIN_URL)

    assert outcome.skipped == ("tls",)
    assert NOTES["tls_failed"] in outcome.notes
    assert {item.kind for item in outcome.artifacts} == {
        EvidenceKind.HTML,
        EvidenceKind.TEXT,
        EvidenceKind.REPORT,
    }


async def test_non_https_target_is_not_reported_as_degraded(
    database: Database, settings: Any, tmp_path: Path
) -> None:
    """HTTP 站点本就没有证书可采，这是事实而不是能力缺失。"""
    finding_id = make_finding(database)
    collector = make_collector(
        database, tmp_path, fetcher=FakeFetcher(), guard=make_guard(settings)
    )

    outcome = await collector.collect(
        finding_id=finding_id, domain=DOMAIN, url=f"http://{DOMAIN}/login"
    )

    assert outcome.skipped == ()
    assert outcome.degraded is False
    assert NOTES["http_only"] in outcome.notes
    assert EvidenceKind.TLS not in {item.kind for item in outcome.artifacts}


async def test_ssrf_block_prevents_every_network_capture(
    database: Database, settings: Any, tmp_path: Path
) -> None:
    finding_id = make_finding(database)
    fetcher = FakeFetcher()
    tls = FakeTls(default_tls_info())
    collector = make_collector(
        database, tmp_path, fetcher=fetcher, tls=tls, guard=make_guard(settings)
    )

    outcome = await collector.collect(
        finding_id=finding_id, domain=DOMAIN, url="http://127.0.0.1/admin"
    )

    assert fetcher.calls == []
    assert tls.calls == []
    assert outcome.artifacts == ()
    assert outcome.skipped == ("html", "text", "tls")
    assert NOTES["blocked"] in outcome.notes


async def test_empty_url_is_reported(database: Database, settings: Any, tmp_path: Path) -> None:
    finding_id = make_finding(database)
    fetcher = FakeFetcher()
    collector = make_collector(database, tmp_path, fetcher=fetcher, guard=make_guard(settings))

    outcome = await collector.collect(finding_id=finding_id, domain=DOMAIN, url="")

    assert fetcher.calls == []
    assert outcome.skipped == ("html", "text")
    assert NOTES["no_url"] in outcome.notes


async def test_invalid_url_is_reported(database: Database, settings: Any, tmp_path: Path) -> None:
    finding_id = make_finding(database)
    fetcher = FakeFetcher()
    collector = make_collector(database, tmp_path, fetcher=fetcher, guard=make_guard(settings))

    outcome = await collector.collect(
        finding_id=finding_id, domain=DOMAIN, url="ftp://fake.example/login"
    )

    assert fetcher.calls == []
    assert outcome.skipped == ("html", "text")
    assert NOTES["bad_url"] in outcome.notes


async def test_storage_failure_is_reported_without_raising(
    database: Database, settings: Any, tmp_path: Path
) -> None:
    """证据目录不可写时，只报「没固定住证据」，绝不向上抛错。"""
    finding_id = make_finding(database)
    blocked = tmp_path / "blocked"
    blocked.write_text("占位文件，使证据目录无法创建", encoding="utf-8")
    collector = make_collector(
        database,
        tmp_path,
        fetcher=FakeFetcher(),
        tls=FakeTls(default_tls_info()),
        guard=make_guard(settings),
        store=EvidenceStore(blocked / "evidence"),
    )

    outcome = await collector.collect(finding_id=finding_id, domain=DOMAIN, url=LOGIN_URL)

    assert outcome.artifacts == ()
    assert outcome.skipped == ("html", "text", "tls")
    assert NOTES["html_store_failed"] in outcome.notes
    assert NOTES["tls_store_failed"] in outcome.notes
    assert NOTES["manifest_skipped"] in outcome.notes
    assert evidence_rows(database) == []


async def test_index_failure_keeps_files_on_disk(
    database: Database, settings: Any, tmp_path: Path
) -> None:
    """索引写入失败不等于取证失败：文件已固定，只是暂未入库。"""
    finding_id = make_finding(database)
    collector = EvidenceCollector(
        store=EvidenceStore(tmp_path / "evidence"),
        database=UnwritableDatabase(),  # type: ignore[arg-type]
        fetcher=FakeFetcher(),
        tls=FakeTls(default_tls_info()),
        ssrf_guard=make_guard(settings),
    )

    outcome = await collector.collect(finding_id=finding_id, domain=DOMAIN, url=LOGIN_URL)

    assert outcome.indexed == 0
    assert outcome.reused == 0
    assert outcome.skipped == ("index",)
    assert NOTES["index_failed"] in outcome.notes
    assert all(collector.store.verify(item) for item in outcome.artifacts)
    assert evidence_rows(database) == []


# ---------------------------------------------------------------------------
# 摘要与证书载荷
# ---------------------------------------------------------------------------


async def test_summary_reports_degradation(
    database: Database, settings: Any, tmp_path: Path
) -> None:
    finding_id = make_finding(database)
    collector = make_collector(
        database,
        tmp_path,
        fetcher=FakeFetcher(error=UpstreamError("上游异常")),
        guard=make_guard(settings),
    )

    outcome = await collector.collect(finding_id=finding_id, domain=DOMAIN, url=LOGIN_URL)
    summary = outcome.summary()

    assert summary["degraded"] is True
    assert summary["finding_id"] == finding_id
    assert summary["skipped"] == ["html", "text", "tls"]
    assert summary["kinds"] == []
    assert summary["artifact_count"] == 0
    # 没有任何证据可依附时也要说清楚：清单因此未生成
    assert NOTES["manifest_skipped"] in summary["notes"]


def test_tls_payload_contains_only_public_certificate_material() -> None:
    payload = tls_payload(default_tls_info())

    assert payload["host"] == DOMAIN
    assert payload["protocol"] == "TLSv1.3"
    assert payload["san_domains"] == [DOMAIN]
    assert payload["self_signed"] is False
    assert payload["reachable"] is True
    assert payload["signals"]["checked"] is True
    assert payload["signals"]["free_ca"] is True  # Let's Encrypt 属免费 CA（弱信号）
    assert set(payload) == {
        "host",
        "protocol",
        "issuer",
        "subject",
        "organization",
        "not_before",
        "not_after",
        "san_domains",
        "self_signed",
        "reachable",
        "error",
        "signals",
    }


def test_tls_payload_keeps_unreachable_result_as_evidence() -> None:
    """握手失败也是证据：如实记录「不可达」，绝不推断为伪造证书。"""
    payload = tls_payload(TlsInfo(host=DOMAIN, error="ConnectionRefusedError: refused"))

    assert payload["reachable"] is False
    assert payload["error"]
    assert payload["signals"]["reachable"] is False
    assert payload["signals"]["checked"] is True
