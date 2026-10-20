"""``app.llm.providers.openai_compat`` 的单元测试。

覆盖
----
请求头 / 请求体构造、多模态 ``content`` 拼接、成功响应解析，以及各类上游失败
（401 / 429 / 500 / 超时 / 非法 JSON / 缺 ``choices``）到项目错误类型的归一化，
外加重试次数与「密钥零泄漏」的断言。

全程用 respx 拦截 httpx，不触达真实网络；退避等待注入零延迟实现，避免测试变慢。
"""

from __future__ import annotations

import json
import logging
from typing import Any

import httpx
import pytest
import respx
from app.core.errors import TrueSightError, UpstreamError, UpstreamRejectedError
from app.llm.providers import openai_compat
from app.llm.providers.base import LlmMessage, LlmRole
from app.llm.providers.openai_compat import OpenAiCompatProvider, sanitize_raw
from pydantic import SecretStr

BASE_URL = "https://llm.example/v1"
CHAT_URL = f"{BASE_URL}/chat/completions"

#: 可识别的假密钥：任何泄漏都能被字符串断言捕获。
FAKE_KEY = "sk-llmtest-0123456789abcdef"

OK_BODY: dict[str, Any] = {
    "id": "chatcmpl-unit",
    "model": "unit-model-2024",
    "choices": [
        {
            "index": 0,
            "message": {"role": "assistant", "content": "你好，我是被 mock 的模型"},
            "finish_reason": "stop",
        }
    ],
    "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18},
}


class SleepSpy:
    """记录退避请求的假 sleep：既断言重试次数，又避免真的等待。"""

    def __init__(self) -> None:
        self.delays: list[float] = []

    async def __call__(self, seconds: float) -> None:
        self.delays.append(seconds)


def make_provider(
    *,
    client: httpx.AsyncClient | None = None,
    max_retries: int = 2,
    sleep: SleepSpy | None = None,
) -> OpenAiCompatProvider:
    return OpenAiCompatProvider(
        name="unit-provider",
        base_url=BASE_URL,
        api_key=SecretStr(FAKE_KEY),
        client=client,
        timeout_seconds=5.0,
        max_retries=max_retries,
        sleep=sleep,
    )


def make_message(**overrides: Any) -> LlmMessage:
    payload: dict[str, Any] = {"role": LlmRole.USER, "text": "你好"}
    payload.update(overrides)
    return LlmMessage(**payload)


# ---------------------------------------------------------------------------
# 请求构造
# ---------------------------------------------------------------------------


async def test_text_request_body_and_headers_match_openai_protocol() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(CHAT_URL).mock(return_value=httpx.Response(200, json=OK_BODY))
        provider = make_provider()
        await provider.chat(
            [make_message(text="分析这段 HTML")], model="unit-model", temperature=0.7
        )
        request = route.calls.last.request
        await provider.aclose()

    assert request.headers["authorization"] == f"Bearer {FAKE_KEY}"
    assert request.headers["content-type"] == "application/json"
    body = json.loads(request.content)
    assert body["model"] == "unit-model"
    assert body["temperature"] == 0.7
    assert body["messages"] == [{"role": "user", "content": "分析这段 HTML"}]
    # max_tokens 缺省时不应出现该键（上游对 null 的处理并不一致）。
    assert "max_tokens" not in body


async def test_max_tokens_is_sent_when_provided() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(CHAT_URL).mock(return_value=httpx.Response(200, json=OK_BODY))
        provider = make_provider()
        await provider.chat([make_message()], model="m", max_tokens=256)
        body = json.loads(route.calls.last.request.content)
        await provider.aclose()

    assert body["max_tokens"] == 256


async def test_image_message_becomes_data_uri_content_array() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(CHAT_URL).mock(return_value=httpx.Response(200, json=OK_BODY))
        provider = make_provider()
        await provider.chat(
            [make_message(text="对比这张截图", image_base64="QUJDRA==", image_mime="image/jpeg")],
            model="vision-model",
        )
        body = json.loads(route.calls.last.request.content)
        await provider.aclose()

    assert body["messages"][0]["content"] == [
        {"type": "text", "text": "对比这张截图"},
        {
            "type": "image_url",
            "image_url": {"url": "data:image/jpeg;base64,QUJDRA=="},
        },
    ]


async def test_base_url_already_ending_with_endpoint_is_not_duplicated() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(CHAT_URL).mock(return_value=httpx.Response(200, json=OK_BODY))
        provider = OpenAiCompatProvider(
            name="p",
            base_url=f"{CHAT_URL}/",
            api_key=SecretStr(FAKE_KEY),
            max_retries=0,
        )
        await provider.chat([make_message()], model="unit-model")
        requested_url = str(route.calls.last.request.url)
        await provider.aclose()

    assert requested_url == CHAT_URL


# ---------------------------------------------------------------------------
# 成功解析
# ---------------------------------------------------------------------------


async def test_successful_response_is_parsed_into_response_object() -> None:
    with respx.mock(assert_all_called=False) as mock:
        mock.post(CHAT_URL).mock(return_value=httpx.Response(200, json=OK_BODY))
        provider = make_provider()
        response = await provider.chat([make_message()], model="unit-model")
        await provider.aclose()

    assert response.text == "你好，我是被 mock 的模型"
    assert response.model == "unit-model-2024"
    assert response.provider == "unit-provider"
    assert response.usage.prompt_tokens == 11
    assert response.usage.completion_tokens == 7
    assert response.usage.total_tokens == 18
    assert response.latency_ms >= 0.0
    assert FAKE_KEY not in str(response.raw)


async def test_missing_usage_and_model_fall_back_to_defaults() -> None:
    with respx.mock(assert_all_called=False) as mock:
        mock.post(CHAT_URL).mock(
            return_value=httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})
        )
        provider = make_provider()
        response = await provider.chat([make_message()], model="requested-model")
        await provider.aclose()

    assert response.model == "requested-model"
    assert response.usage.total_tokens == 0


# ---------------------------------------------------------------------------
# 失败归一化
# ---------------------------------------------------------------------------


async def test_401_is_normalized_to_upstream_rejected_without_retry() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(CHAT_URL).mock(
            return_value=httpx.Response(401, json={"error": {"message": "invalid api key"}})
        )
        provider = make_provider()
        with pytest.raises(UpstreamRejectedError) as excinfo:
            await provider.chat([make_message()], model="unit-model")
        await provider.aclose()

    assert excinfo.value.retryable is False
    assert excinfo.value.http_status == 502
    # 401 不可重试：只应发出一次请求。
    assert len(route.calls) == 1


@pytest.mark.parametrize("status_code", [500, 503, 429])
async def test_retryable_statuses_are_retried_then_raise(status_code: int) -> None:
    sleep = SleepSpy()
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(CHAT_URL).mock(side_effect=[httpx.Response(status_code)] * 3)
        provider = make_provider(max_retries=2, sleep=sleep)
        with pytest.raises(UpstreamError) as excinfo:
            await provider.chat([make_message()], model="unit-model")
        await provider.aclose()

    assert excinfo.value.retryable is True
    assert not isinstance(excinfo.value, UpstreamRejectedError)
    # max_retries=2 → 首次 + 2 次重试，共 3 次请求、2 次等待。
    assert len(route.calls) == 3
    assert len(sleep.delays) == 2
    assert sleep.delays[1] > sleep.delays[0]


async def test_retryable_status_recovers_on_second_attempt() -> None:
    sleep = SleepSpy()
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(CHAT_URL).mock(
            side_effect=[httpx.Response(429), httpx.Response(200, json=OK_BODY)]
        )
        provider = make_provider(max_retries=1, sleep=sleep)
        response = await provider.chat([make_message()], model="unit-model")
        await provider.aclose()

    assert response.text == OK_BODY["choices"][0]["message"]["content"]
    assert len(route.calls) == 2
    assert len(sleep.delays) == 1


async def test_timeout_is_normalized_to_upstream_error() -> None:
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(CHAT_URL).mock(side_effect=httpx.ReadTimeout("mock timeout"))
        provider = make_provider(max_retries=0)
        with pytest.raises(UpstreamError) as excinfo:
            await provider.chat([make_message()], model="unit-model")
        await provider.aclose()

    assert excinfo.value.retryable is True
    assert "超时" in excinfo.value.message
    assert len(route.calls) == 1


async def test_connection_error_is_normalized_to_upstream_error() -> None:
    with respx.mock(assert_all_called=False) as mock:
        mock.post(CHAT_URL).mock(side_effect=httpx.ConnectError("mock refused"))
        provider = make_provider(max_retries=0)
        with pytest.raises(UpstreamError) as excinfo:
            await provider.chat([make_message()], model="unit-model")
        await provider.aclose()

    assert excinfo.value.retryable is True


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(200, content=b"<html>not json</html>"),
        httpx.Response(200, json={"model": "unit-model"}),
        httpx.Response(200, json={"model": "unit-model", "choices": []}),
    ],
    ids=["invalid-json", "missing-choices", "empty-choices"],
)
async def test_bad_response_body_is_normalized_to_upstream_error(response: httpx.Response) -> None:
    with respx.mock(assert_all_called=False) as mock:
        mock.post(CHAT_URL).mock(return_value=response)
        provider = make_provider(max_retries=0)
        with pytest.raises(UpstreamError):
            await provider.chat([make_message()], model="unit-model")
        await provider.aclose()


# ---------------------------------------------------------------------------
# 密钥零泄漏
# ---------------------------------------------------------------------------


class _RecordCollector(logging.Handler):
    """把本模块的日志记录攒在本地，供「零泄漏」断言使用。

    不使用 pytest 的 ``caplog``：``truesight`` 的 ``propagate`` 会被
    ``configure_logging`` 置为 False（而其他测试模块并不还原），caplog 的 root
    处理器因此会随执行顺序漏记本模块日志。
    """

    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


async def test_api_key_never_leaks_on_error_paths() -> None:
    cases = [
        httpx.Response(401, json={"error": {"message": "bad key"}}),
        httpx.Response(500, json={"error": {"message": "boom"}}),
        httpx.Response(200, content=b"oops"),
    ]
    module_logger = openai_compat.logger
    collector = _RecordCollector()
    previous_level = module_logger.level
    # 全库运行时 alembic 的 ``fileConfig(disable_existing_loggers=True)`` 会把收集阶段
    # 就已存在的 logger 全部禁用；这里临时放行，否则观察不到失败日志。
    previous_disabled = module_logger.disabled
    module_logger.disabled = False
    module_logger.setLevel(logging.DEBUG)
    module_logger.addHandler(collector)
    try:
        for response in cases:
            with respx.mock(assert_all_called=False) as mock:
                mock.post(CHAT_URL).mock(return_value=response)
                provider = make_provider(max_retries=0)
                assert FAKE_KEY not in repr(provider)
                with pytest.raises(TrueSightError) as excinfo:
                    await provider.chat([make_message()], model="unit-model")
                await provider.aclose()
            error = excinfo.value
            assert FAKE_KEY not in str(error)
            assert FAKE_KEY not in str(error.detail)
            assert FAKE_KEY not in repr(error)
    finally:
        module_logger.removeHandler(collector)
        module_logger.setLevel(previous_level)
        module_logger.disabled = previous_disabled

    messages = [record.getMessage() for record in collector.records]
    assert "LLM 调用失败" in messages  # 失败路径确实走了结构化日志
    assert all(FAKE_KEY not in record.getMessage() for record in collector.records)
    # 结构化字段（provider / model / status_code …）落在 record.__dict__ 里，一并检查。
    assert all(FAKE_KEY not in str(record.__dict__) for record in collector.records)


def test_sanitize_raw_masks_sensitive_field_names() -> None:
    cleaned = sanitize_raw(
        {
            "model": "unit-model",
            "api_key": FAKE_KEY,
            "nested": {"Authorization": f"Bearer {FAKE_KEY}"},
            "items": [{"total_tokens": 18}],
        }
    )
    assert cleaned["model"] == "unit-model"
    assert cleaned["api_key"] == "***"
    assert cleaned["nested"]["Authorization"] == "***"
    assert cleaned["items"][0]["total_tokens"] == "***"
    assert FAKE_KEY not in json.dumps(cleaned)
