"""``app.services.abuse`` 的单元测试。

核心契约
--------
1. **默认只演练、不发送**：未人工确认时绝不产生任何对外请求，只落一条留痕。
2. **失败不中断**：通道报错只记 ``failed`` 状态并留痕，不向调用方抛错。
3. **密钥零外泄**：API Key 只出现在请求头，绝不出现在日志、留痕字段或摘要里。
4. **可人工补发**：演练记录经确认后可改用真实通道提交，重复确认被拒绝。
"""

from __future__ import annotations

import hashlib
import json

import httpx
import pytest
import respx
from app.core.config import Settings
from app.core.errors import (
    ConflictError,
    FeatureDisabledError,
    InputError,
    NotFoundError,
    SsrfBlockedError,
)
from app.db.enums import FindingSource, FindingStatus, Intent, RiskLevel
from app.db.models import AbuseReportRecord, Finding
from app.db.session import Database
from app.services.abuse import (
    MODE_DRY_RUN,
    MODE_WEBHOOK,
    STATUS_DRY_RUN,
    STATUS_FAILED,
    STATUS_SUBMITTED,
    AbusePayload,
    AbuseService,
    WebhookAbuseChannel,
    build_abuse_service,
    build_payload,
)
from app.utils.ssrf import SsrfGuard
from sqlalchemy import select

ENDPOINT = "https://abuse.example.test/api/report"
API_KEY = "sk-abuse-secret-key"
PUBLIC_IP = "93.184.216.34"

BODY = {"domain": "fake.example", "url": "https://fake.example/login"}


def public_resolver(_host: str) -> tuple[str, ...]:
    return (PUBLIC_IP,)


def make_settings(**overrides: object) -> Settings:
    base: dict[str, object] = {
        "secret_key": "unit-test-key",
        "features": {"abuse_channel_enabled": True},
    }
    base.update(overrides)
    return Settings(_env_file=None, **base)  # type: ignore[arg-type]


def make_finding(database: Database, *, domain: str = "fake.example") -> Finding:
    finding = Finding(
        # 去重键随域名变化，避免同一测试里建多条命中记录时撞唯一约束。
        fingerprint=hashlib.sha256(domain.encode()).hexdigest(),
        domain=domain,
        url=f"https://{domain}/login",
        protected_asset="example.com",
        source=FindingSource.REPORT,
        status=FindingStatus.PENDING_REVIEW,
        risk_level=RiskLevel.HIGH,
        intent=Intent.PHISHING,
        score=88,
        score_factors={"scripted": 1},
        rationale=["页面存在仿冒登录表单", "证书与品牌域名不匹配"],
        report_markdown="# 仿冒研判报告\n\n结论：确认仿冒（高危）",
    )
    with database.session_scope() as session:
        session.add(finding)
        session.flush()
        session.expunge(finding)
        return finding


def make_webhook_channel(**overrides: object) -> WebhookAbuseChannel:
    base: dict[str, object] = {
        "endpoint": ENDPOINT,
        "api_key": API_KEY,
        "ssrf_guard": SsrfGuard(resolver=public_resolver),
    }
    base.update(overrides)
    return WebhookAbuseChannel(**base)  # type: ignore[arg-type]


def make_service(
    database: Database, *, settings: Settings | None = None, **overrides: object
) -> AbuseService:
    base: dict[str, object] = {"settings": settings or make_settings(), "database": database}
    base.update(overrides)
    return AbuseService(**base)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 载荷构造
# ---------------------------------------------------------------------------


def test_build_payload_takes_only_site_facts(database: Database) -> None:
    finding = make_finding(database)

    payload = build_payload(finding, brand="示例品牌", evidence_manifest="ev/manifest.json")

    assert payload.domain == "fake.example"
    assert payload.url == "https://fake.example/login"
    assert payload.brand == "示例品牌"
    assert payload.intent == "phishing"
    assert payload.risk_level == "high"
    assert payload.score == 88
    assert payload.reasons == ("页面存在仿冒登录表单", "证书与品牌域名不匹配")
    assert "确认仿冒" in payload.report_markdown
    assert payload.evidence_manifest == "ev/manifest.json"
    # 只包含站点事实，不含任何举报人信息
    assert set(payload.as_dict()) == {
        "domain",
        "url",
        "brand",
        "intent",
        "risk_level",
        "score",
        "reasons",
        "report_markdown",
        "evidence_manifest",
        "submitted_by",
    }


def test_build_payload_truncates_the_report(database: Database) -> None:
    finding = make_finding(database)
    payload = build_payload(finding, report_markdown="x" * 100, max_report_chars=10)

    assert payload.report_markdown == "x" * 10


# ---------------------------------------------------------------------------
# 开关与演练
# ---------------------------------------------------------------------------


async def test_submit_requires_the_feature_switch(database: Database) -> None:
    finding = make_finding(database)
    service = make_service(
        database, settings=make_settings(features={"abuse_channel_enabled": False})
    )

    with pytest.raises(FeatureDisabledError):
        await service.submit_finding(finding)
    assert _records(database) == []


async def test_unconfirmed_submit_only_dry_runs(database: Database) -> None:
    """默认路径必须零网络：即使配置了真实通道，未确认也不会发出。"""
    finding = make_finding(database)
    service = make_service(database, channel=make_webhook_channel())

    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(ENDPOINT)
        outcome = await service.submit_finding(finding)

    assert route.called is False
    assert outcome.status == STATUS_DRY_RUN
    assert outcome.dry_run is True
    assert outcome.ok is True
    records = _records(database)
    assert len(records) == 1
    assert records[0].channel == MODE_DRY_RUN
    assert records[0].status == STATUS_DRY_RUN
    assert records[0].submitted_at is None
    assert records[0].request_body["domain"] == "fake.example"


async def test_dry_run_channel_generates_the_request_body(database: Database) -> None:
    finding = make_finding(database)
    service = make_service(database)

    outcome = await service.submit_finding(finding, confirmed=True)

    # 未注入真实通道：确认过也只能演练，但内容已完整生成
    assert outcome.status == STATUS_DRY_RUN
    assert outcome.request_body["report_markdown"].startswith("# 仿冒研判报告")
    assert "未配置真实通道" not in outcome.summary


# ---------------------------------------------------------------------------
# Webhook 通道
# ---------------------------------------------------------------------------


async def test_confirmed_submit_posts_to_the_webhook(database: Database) -> None:
    finding = make_finding(database)
    service = make_service(database, channel=make_webhook_channel())

    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(ENDPOINT).mock(
            return_value=httpx.Response(200, json={"report_id": "R-42"})
        )
        outcome = await service.submit_finding(finding, confirmed=True)

    assert route.called
    request = route.calls[-1].request
    assert request.headers["authorization"] == f"Bearer {API_KEY}"
    body = json_body(request)
    assert body["domain"] == "fake.example"
    assert "report_markdown" in body
    # 请求体里绝不能带上密钥
    assert API_KEY not in str(body)

    assert outcome.status == STATUS_SUBMITTED
    assert outcome.dry_run is False
    record = _records(database)[0]
    assert record.status == STATUS_SUBMITTED
    assert record.submitted_at is not None
    assert "R-42" not in record.response_summary  # 通道编号只用于人工核对，不入摘要
    assert API_KEY not in record.response_summary


async def test_webhook_error_status_is_recorded_not_raised(database: Database) -> None:
    finding = make_finding(database)
    service = make_service(database, channel=make_webhook_channel())

    with respx.mock(assert_all_called=False) as mock:
        mock.post(ENDPOINT).mock(return_value=httpx.Response(502))
        outcome = await service.submit_finding(finding, confirmed=True)

    assert outcome.status == STATUS_FAILED
    assert outcome.ok is False
    record = _records(database)[0]
    assert record.status == STATUS_FAILED
    assert record.submitted_at is None


async def test_webhook_network_failure_is_recorded_not_raised(database: Database) -> None:
    finding = make_finding(database)
    service = make_service(database, channel=make_webhook_channel())

    with respx.mock(assert_all_called=False) as mock:
        mock.post(ENDPOINT).mock(side_effect=httpx.ConnectError("mock refused"))
        outcome = await service.submit_finding(finding, confirmed=True)

    assert outcome.status == STATUS_FAILED
    assert _records(database)[0].status == STATUS_FAILED


async def test_webhook_channel_rejects_ssrf_endpoints() -> None:
    channel = make_webhook_channel(endpoint="http://127.0.0.1:8080/hook")

    with pytest.raises(SsrfBlockedError):
        await channel.submit(AbusePayload(domain="fake.example"))


async def test_webhook_channel_requires_an_endpoint() -> None:
    with pytest.raises(InputError):
        WebhookAbuseChannel(endpoint="")


async def test_webhook_channel_closes_only_its_own_client() -> None:
    external = httpx.AsyncClient()
    channel = make_webhook_channel(client=external)
    await channel.aclose()
    assert external.is_closed is False
    await external.aclose()


# ---------------------------------------------------------------------------
# 人工确认
# ---------------------------------------------------------------------------


async def test_confirm_resubmits_through_the_real_channel(database: Database) -> None:
    finding = make_finding(database)
    service = make_service(database, channel=make_webhook_channel())

    first = await service.submit_finding(finding)
    assert first.status == STATUS_DRY_RUN

    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(ENDPOINT).mock(return_value=httpx.Response(201, json={}))
        second = await service.confirm(first.record_id, actor="reviewer")

    assert route.called
    assert second.status == STATUS_SUBMITTED
    assert second.record_id == first.record_id  # 同一条留痕被更新，不新增
    assert len(_records(database)) == 1
    record = _records(database)[0]
    assert record.reviewed_by == "reviewer"
    assert record.request_body["report_markdown"].startswith("# 仿冒研判报告")


async def test_confirm_keeps_dry_run_when_no_real_channel(database: Database) -> None:
    finding = make_finding(database)
    service = make_service(database)

    first = await service.submit_finding(finding)
    second = await service.confirm(first.record_id)

    assert second.status == STATUS_DRY_RUN
    assert "未配置真实通道" in second.summary


async def test_confirm_rejects_a_submitted_record(database: Database) -> None:
    finding = make_finding(database)
    service = make_service(database, channel=make_webhook_channel())

    with respx.mock(assert_all_called=False) as mock:
        mock.post(ENDPOINT).mock(return_value=httpx.Response(200, json={}))
        first = await service.submit_finding(finding, confirmed=True)

    with pytest.raises(ConflictError):
        await service.confirm(first.record_id)


async def test_confirm_rejects_unknown_records(database: Database) -> None:
    service = make_service(database)
    with pytest.raises(NotFoundError):
        await service.confirm(999)


async def test_confirm_requires_the_feature_switch(database: Database) -> None:
    finding = make_finding(database)
    enabled = make_service(database, channel=make_webhook_channel())
    first = await enabled.submit_finding(finding)

    disabled = make_service(
        database, settings=make_settings(features={"abuse_channel_enabled": False})
    )
    with pytest.raises(FeatureDisabledError):
        await disabled.confirm(first.record_id)


# ---------------------------------------------------------------------------
# 查询与装配
# ---------------------------------------------------------------------------


def test_list_records_returns_newest_first(database: Database) -> None:
    service = make_service(database)
    for index in range(3):
        make_finding(database, domain=f"fake{index}.example")
    for index in range(3):
        _insert_record(database, finding_id=None, channel=f"c{index}")

    rows = service.list_records(limit=2)
    assert len(rows) == 2
    assert [row.channel for row in rows] == ["c2", "c1"]


def test_describe_never_exposes_the_api_key(database: Database) -> None:
    with_channel = make_service(database, channel=make_webhook_channel())
    assert with_channel.describe() == {
        "enabled": True,
        "channel": MODE_WEBHOOK,
        "channel_label": "Webhook 通道",
        "has_real_channel": True,
        "dry_run": False,
    }
    assert API_KEY not in str(with_channel.describe())

    without_channel = make_service(database)
    assert without_channel.channel_name == MODE_DRY_RUN
    assert without_channel.describe()["dry_run"] is True


def test_build_service_defaults_to_dry_run(database: Database) -> None:
    service = build_abuse_service(make_settings(), database=database)
    assert service.has_real_channel is False
    assert service.channel_name == MODE_DRY_RUN


def test_build_service_creates_webhook_when_fully_configured(database: Database) -> None:
    settings = make_settings(
        abuse={
            "channel_mode": MODE_WEBHOOK,
            "channel_endpoint": ENDPOINT,
            "channel_api_key": API_KEY,
        }
    )
    service = build_abuse_service(
        settings, database=database, ssrf_guard=SsrfGuard(resolver=public_resolver)
    )
    assert service.has_real_channel is True
    assert service.channel_name == MODE_WEBHOOK


def test_build_service_degrades_when_endpoint_is_missing(database: Database) -> None:
    settings = make_settings(abuse={"channel_mode": MODE_WEBHOOK})
    service = build_abuse_service(settings, database=database)
    assert service.has_real_channel is False


def test_settings_reject_unknown_channel_mode() -> None:
    with pytest.raises(ValueError):
        make_settings(abuse={"channel_mode": "carrier_pigeon"})


# ---------------------------------------------------------------------------
# 辅助
# ---------------------------------------------------------------------------


def _records(database: Database) -> list[AbuseReportRecord]:
    with database.session_scope() as session:
        rows = list(session.execute(select(AbuseReportRecord)).scalars())
        for row in rows:
            session.expunge(row)
        return rows


def _insert_record(database: Database, *, finding_id: int | None, channel: str) -> None:
    with database.session_scope() as session:
        session.add(
            AbuseReportRecord(finding_id=finding_id, channel=channel, status=STATUS_DRY_RUN)
        )


def json_body(request: httpx.Request) -> dict:
    return json.loads(request.content.decode("utf-8"))
