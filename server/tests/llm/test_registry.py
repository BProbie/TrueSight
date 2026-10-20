"""``app.llm.registry`` 的单元测试。

覆盖
----
按分工路由与 priority 择优、无匹配时的降级语义（``None`` / ``CapabilityUnavailableError``）、
``GENERAL`` 模型回退、``from_settings`` 在缺少引导配置时给出空注册表，以及端到端
（respx 拦截）确认注册表确实把请求发给了被选中的供应商与模型。
"""

from __future__ import annotations

import json

import httpx
import pytest
import respx
from app.core.config import Settings
from app.core.errors import CapabilityUnavailableError
from app.db.enums import LlmPurpose
from app.llm.providers.base import LlmMessage, LlmProvider, LlmRole
from app.llm.registry import LlmProviderConfig, LlmRegistry
from pydantic import SecretStr

BASE_URL = "https://llm.example/v1"
CHAT_URL = f"{BASE_URL}/chat/completions"

#: 可识别的假密钥：任何泄漏都能被字符串断言捕获。
FAKE_KEY = "sk-llmtest-0123456789abcdef"


def make_config(
    name: str,
    *,
    priority: int = 0,
    purpose_models: dict[str, str] | None = None,
    enabled: bool = True,
    base_url: str = BASE_URL,
    timeout_seconds: float = 30.0,
) -> LlmProviderConfig:
    return LlmProviderConfig(
        name=name,
        base_url=base_url,
        api_key=SecretStr(FAKE_KEY),
        purpose_models=purpose_models or {},
        enabled=enabled,
        priority=priority,
        timeout_seconds=timeout_seconds,
    )


def make_message(text: str = "你好") -> LlmMessage:
    return LlmMessage(role=LlmRole.USER, text=text)


# ---------------------------------------------------------------------------
# 配置对象
# ---------------------------------------------------------------------------


def test_repr_never_leaks_api_key() -> None:
    config = make_config("alpha", purpose_models={LlmPurpose.TEXT.name: "tiny"})
    assert FAKE_KEY not in repr(config)
    assert "***" in repr(config)


def test_model_for_falls_back_to_general_then_empty() -> None:
    # 映射键是 ``LlmPurpose.name``（大写），与库内记录 model_for 的语义保持一致。
    general_key = LlmPurpose.GENERAL.name
    exact = make_config(
        "exact", purpose_models={LlmPurpose.VISION.name: "vision-x", general_key: "general-y"}
    )
    general_only = make_config("general-only", purpose_models={general_key: "general-y"})
    empty = make_config("empty")

    assert exact.model_for(LlmPurpose.VISION) == "vision-x"
    assert exact.model_for(LlmPurpose.TEXT) == "general-y"
    assert general_only.model_for(LlmPurpose.REPORT) == "general-y"
    assert empty.model_for(LlmPurpose.REPORT) == ""


# ---------------------------------------------------------------------------
# 路由
# ---------------------------------------------------------------------------


def test_for_purpose_returns_none_when_nothing_matches() -> None:
    registry = LlmRegistry(
        [make_config("alpha", purpose_models={LlmPurpose.VISION.name: "v-model"})]
    )

    assert registry.resolve(LlmPurpose.TEXT) is None
    assert registry.for_purpose(LlmPurpose.TEXT) is None


def test_priority_ordering_prefers_highest_priority_match() -> None:
    registry = LlmRegistry(
        [
            make_config("low", priority=1, purpose_models={LlmPurpose.TEXT.name: "tiny"}),
            make_config("high", priority=9, purpose_models={LlmPurpose.TEXT.name: "large"}),
        ]
    )

    route = registry.resolve(LlmPurpose.TEXT)

    assert route is not None
    assert (route.provider, route.model) == ("high", "large")
    assert registry.providers == ["low", "high"]


def test_provider_without_the_purpose_is_skipped_for_a_lower_priority_one() -> None:
    registry = LlmRegistry(
        [
            make_config("vision-first", priority=9, purpose_models={"vision": "v-model"}),
            make_config("text-any", priority=1, purpose_models={LlmPurpose.TEXT.name: "t-model"}),
        ]
    )

    route = registry.resolve(LlmPurpose.TEXT)

    assert route is not None
    assert (route.provider, route.model) == ("text-any", "t-model")


def test_disabled_provider_is_not_registered() -> None:
    registry = LlmRegistry(
        [make_config("off", enabled=False, purpose_models={LlmPurpose.TEXT.name: "t-model"})]
    )

    assert registry.providers == []
    assert registry.for_purpose(LlmPurpose.TEXT) is None


def test_for_purpose_returns_a_usable_provider() -> None:
    registry = LlmRegistry([make_config("alpha", purpose_models={LlmPurpose.TEXT.name: "t-model"})])

    provider = registry.for_purpose(LlmPurpose.TEXT)

    assert provider is not None
    assert isinstance(provider, LlmProvider)
    assert provider.name == "alpha"


# ---------------------------------------------------------------------------
# 调用
# ---------------------------------------------------------------------------


async def test_chat_without_provider_raises_capability_unavailable() -> None:
    registry = LlmRegistry([])

    with pytest.raises(CapabilityUnavailableError) as excinfo:
        await registry.chat(LlmPurpose.VISION, [make_message()])

    assert excinfo.value.retryable is False
    await registry.aclose()


async def test_chat_routes_to_the_selected_provider_and_model() -> None:
    config = make_config("alpha", priority=5, purpose_models={LlmPurpose.TEXT.name: "t-model"})
    body = {
        "model": "t-model",
        "choices": [{"message": {"role": "assistant", "content": "路由正确"}}],
        "usage": {"total_tokens": 3},
    }

    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(CHAT_URL).mock(return_value=httpx.Response(200, json=body))
        registry = LlmRegistry([config])
        response = await registry.chat(LlmPurpose.TEXT, [make_message("hi")])
        request_body = json.loads(route.calls.last.request.content)
        await registry.aclose()

    assert response.text == "路由正确"
    assert response.provider == "alpha"
    assert request_body["model"] == "t-model"
    assert FAKE_KEY not in str(response.raw)


async def test_injected_client_factory_is_used_and_closed_by_registry() -> None:
    created: list[httpx.AsyncClient] = []

    def factory(timeout: float) -> httpx.AsyncClient:
        client = httpx.AsyncClient(
            timeout=timeout, transport=httpx.MockTransport(lambda request: httpx.Response(200))
        )
        created.append(client)
        return client

    registry = LlmRegistry([make_config("alpha", timeout_seconds=7.5)], client_factory=factory)

    assert len(created) == 1
    assert created[0].timeout.connect == 7.5  # 超时按供应商配置透传

    await registry.aclose()

    assert created[0].is_closed is True


# ---------------------------------------------------------------------------
# from_settings
# ---------------------------------------------------------------------------


def test_from_settings_without_bootstrap_is_empty() -> None:
    settings = Settings(_env_file=None)

    registry = LlmRegistry.from_settings(settings)

    assert settings.llm.bootstrap is None
    assert registry.providers == []
    assert registry.for_purpose(LlmPurpose.TEXT) is None


def test_from_settings_skips_bootstrap_without_api_key() -> None:
    settings = Settings(
        _env_file=None,
        llm={"default_provider": "boot", "bootstrap": {"base_url": BASE_URL, "api_key": ""}},
    )

    registry = LlmRegistry.from_settings(settings)

    assert registry.providers == []


def test_from_settings_builds_provider_from_bootstrap() -> None:
    settings = Settings(
        _env_file=None,
        llm={
            "default_provider": "boot",
            "bootstrap": {
                "name": "siliconflow",
                "base_url": BASE_URL,
                "api_key": FAKE_KEY,
                "model_text": "text-model",
                "model_vision": "vision-model",
            },
        },
    )

    registry = LlmRegistry.from_settings(settings)

    text_route = registry.resolve(LlmPurpose.TEXT)
    vision_route = registry.resolve(LlmPurpose.VISION)

    assert registry.providers == ["boot"]
    assert text_route is not None and text_route.model == "text-model"
    assert vision_route is not None and vision_route.model == "vision-model"
    # 未配置的分工不猜测模型，直接降级。
    assert registry.for_purpose(LlmPurpose.SOURCE) is None


def test_from_settings_propagates_bootstrap_timeout() -> None:
    """多模态请求很慢，超时必须可由部署配置而不是写死。"""
    settings = Settings(
        _env_file=None,
        llm={
            "default_provider": "boot",
            "bootstrap": {
                "base_url": BASE_URL,
                "api_key": FAKE_KEY,
                "model_text": "text-model",
                "timeout_seconds": 7.5,
            },
        },
    )

    registry = LlmRegistry.from_settings(settings)

    assert registry.configs[0].timeout_seconds == 7.5
