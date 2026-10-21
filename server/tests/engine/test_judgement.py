"""AI 研判层的离线测试。

覆盖重点：
1. 输出必须是严格 JSON；非法结论按能力失败处理（降级可见），绝不猜测；
2. 加分只增不减、有上限、且有置信度门槛；
3. 页面文本被截断并放进不可信数据定界符；
4. 同一页面内容命中缓存，不重复消耗模型额度。

全部依赖为注入的假注册表，测试不访问真实网络。
"""

from __future__ import annotations

import pytest
from app.core.config import Settings
from app.core.errors import CapabilityUnavailableError, UpstreamError
from app.db.enums import Intent, LlmPurpose
from app.engine.judgement import (
    DATA_CLOSE,
    DATA_OPEN,
    MAX_BOOST,
    JudgementResult,
    LlmJudge,
    build_messages,
    parse_payload,
    score_boost,
)
from app.llm.providers.base import LlmResponse, LlmUsage


class FakeRegistry:
    """按分工返回预置响应；记录调用次数与消息内容。"""

    def __init__(self, responses: dict[LlmPurpose, object]) -> None:
        self._responses = responses
        self.calls: list[LlmPurpose] = []
        self.messages: list[object] = []

    async def chat(
        self,
        purpose: LlmPurpose,
        messages: object,
        *,
        temperature: float = 0.2,
        max_tokens: int | None = None,
    ) -> LlmResponse:
        self.calls.append(purpose)
        self.messages.append(messages)
        response = self._responses.get(purpose)
        if response is None:
            raise CapabilityUnavailableError("无可用供应商")
        if isinstance(response, BaseException):
            raise response
        assert isinstance(response, LlmResponse)
        return response


def response(text: str, *, provider: str = "fake", model: str = "fake-model") -> LlmResponse:
    return LlmResponse(
        text=text,
        provider=provider,
        model=model,
        usage=LlmUsage(prompt_tokens=10, completion_tokens=5, total_tokens=15),
        latency_ms=12.0,
    )


PAYLOAD = (
    '{"verdict":"dangerous","intent":"phishing","confidence":0.9,'
    '"evidence":["页面要求输入银行卡与密码"]}'
)


# ---------------------------------------------------------------------------
# 解析
# ---------------------------------------------------------------------------


def test_parse_payload_accepts_plain_and_fenced_json() -> None:
    plain = parse_payload(PAYLOAD)
    fenced = parse_payload(f"```json\n{PAYLOAD}\n```")

    assert plain.verdict == "dangerous"
    assert plain.intent is Intent.PHISHING
    assert plain.confidence == 0.9
    assert plain.evidence == ("页面要求输入银行卡与密码",)
    assert fenced == plain


def test_parse_payload_clamps_confidence_and_unknown_intent() -> None:
    payload = parse_payload('{"verdict":"suspicious","intent":"weird","confidence":9}')

    assert payload.confidence == 1.0
    assert payload.intent is Intent.UNKNOWN


def test_parse_payload_rejects_invalid_output() -> None:
    with pytest.raises(UpstreamError):
        parse_payload("not json")
    with pytest.raises(UpstreamError):
        parse_payload('{"verdict":"totally-safe"}')
    with pytest.raises(UpstreamError):
        parse_payload("[]")


# ---------------------------------------------------------------------------
# 加分规则
# ---------------------------------------------------------------------------


def test_score_boost_is_bounded_and_requires_confidence() -> None:
    assert score_boost("dangerous", 1.0) == MAX_BOOST
    assert score_boost("dangerous", 0.9) < MAX_BOOST
    assert score_boost("suspicious", 1.0) < MAX_BOOST
    assert score_boost("dangerous", 0.59) == 0
    # 只有正分：safe 永远不加分（也绝不允许降分）。
    assert score_boost("safe", 1.0) == 0


# ---------------------------------------------------------------------------
# 提示词与调用
# ---------------------------------------------------------------------------


def test_build_messages_wraps_untrusted_text_and_truncates() -> None:
    messages = build_messages(domain="bad.test", url="https://bad.test/", text="A" * 50)
    body = messages[1].text

    assert DATA_OPEN in body and DATA_CLOSE in body
    assert "bad.test" in body
    assert len(body.split(DATA_OPEN, 1)[1].split(DATA_CLOSE, 1)[0].strip()) == 50

    short = build_messages(domain="bad.test", url="", text="B" * 5000, max_text_chars=100)[1].text
    assert "B" * 100 in short
    assert "B" * 101 not in short


async def test_judge_returns_structured_result_and_caches_by_content() -> None:
    registry = FakeRegistry({LlmPurpose.TEXT: response(PAYLOAD)})
    judge = LlmJudge(registry=registry)  # type: ignore[arg-type]

    first = await judge.judge(domain="bad.test", url="https://bad.test/", text="页面正文")
    second = await judge.judge(domain="bad.test", url="https://bad.test/", text="页面正文")

    assert isinstance(first, JudgementResult)
    assert first.verdict == "dangerous"
    assert first.provider == "fake"
    assert second == first
    assert registry.calls == [LlmPurpose.TEXT]  # 第二次命中缓存，不再调用


async def test_judge_falls_back_to_general_purpose() -> None:
    registry = FakeRegistry({LlmPurpose.GENERAL: response(PAYLOAD)})
    judge = LlmJudge(registry=registry)  # type: ignore[arg-type]

    result = await judge.judge(domain="bad.test", url="", text="页面正文")

    assert result.verdict == "dangerous"
    assert registry.calls == [LlmPurpose.TEXT, LlmPurpose.GENERAL]


async def test_judge_falls_back_to_report_purpose() -> None:
    """只配了 REPORT 分工时，AI 研判仍可用（否则能力健康会一直显示失败）。"""
    registry = FakeRegistry({LlmPurpose.REPORT: response(PAYLOAD)})
    judge = LlmJudge(registry=registry)  # type: ignore[arg-type]

    result = await judge.judge(domain="bad.test", url="", text="页面正文")

    assert result.verdict == "dangerous"
    assert registry.calls == [
        LlmPurpose.TEXT,
        LlmPurpose.GENERAL,
        LlmPurpose.REPORT,
    ]


async def test_judge_raises_visible_error_when_no_provider() -> None:
    judge = LlmJudge(registry=FakeRegistry({}))  # type: ignore[arg-type]

    with pytest.raises(CapabilityUnavailableError):
        await judge.judge(domain="bad.test", url="", text="页面正文")


async def test_judge_converts_timeout_to_project_error() -> None:
    registry = FakeRegistry({LlmPurpose.TEXT: TimeoutError("slow")})
    judge = LlmJudge(registry=registry)  # type: ignore[arg-type]

    with pytest.raises(UpstreamError) as excinfo:
        await judge.judge(domain="bad.test", url="", text="页面正文")

    assert excinfo.value.code.value == "upstream_unavailable"


async def test_judge_reads_limits_from_settings() -> None:
    """设置页调小文本上限后，下一次调用立即使用新值。"""
    registry = FakeRegistry({LlmPurpose.TEXT: response(PAYLOAD)})
    settings = Settings(
        _env_file=None,
        secret_key="unit-test-key",
        ai={"max_text_chars": 500},
    )
    judge = LlmJudge(registry=registry, settings=settings)  # type: ignore[arg-type]

    await judge.judge(domain="bad.test", url="", text="X" * 2000)

    messages = registry.messages[0]
    body = messages[1].text  # type: ignore[index]
    assert "X" * 500 in body
    assert "X" * 501 not in body
