"""OpenAI 兼容协议的 LLM 供应商实现。

OpenAI、DeepSeek、SiliconFlow、自建 vLLM/Ollama 网关等绝大多数厂商都提供
``/chat/completions`` 兼容接口，因此把这一种实现作为默认适配器：接入新厂商通常
只需在注册表里填 ``base_url`` 与模型名。

设计要点
--------
* **密钥只出现在请求头**：``api_key`` 以 :class:`~pydantic.SecretStr` 持有，仅在拼
  ``Authorization`` 头时取出一次明文；日志、异常 ``message``/``detail``、``repr``
  与 ``raw`` 一律不含明文。
* **失败归一化**：所有 httpx 异常都映射为项目错误类型，4xx（除 429）视为上游明确
  拒绝（不可重试），429/5xx/超时/连接错误视为可重试。
* **可测试**：``client`` 与 ``sleep`` 均可注入 —— 测试用 respx 拦截请求，并把指数
  退避压成零延迟。
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Any

import httpx
from pydantic import SecretStr

from app.core.errors import TrueSightError, UpstreamError, UpstreamRejectedError
from app.core.logging import get_logger, log_event
from app.llm.providers.base import LlmMessage, LlmResponse, LlmUsage

logger = get_logger(__name__)

#: 重试等待函数签名（默认 :func:`asyncio.sleep`，测试注入零延迟实现）。
SleepFunc = Callable[[float], Awaitable[None]]

#: 对话补全端点后缀。
_COMPLETIONS_PATH = "/chat/completions"

#: 指数退避的基准等待秒数。
_BASE_RETRY_DELAY_SECONDS = 0.5

#: 遮蔽后的占位文本。
_MASKED = "***"

#: 字段名中出现这些子串即视为敏感（大小写不敏感）。
_SENSITIVE_FIELD_TOKENS: tuple[str, ...] = ("key", "token", "authorization")


def sanitize_raw(value: Any) -> Any:
    """递归遮蔽响应中的敏感字段，使 ``LlmResponse.raw`` 可安全落盘。

    只按字段名判定（字段名含 ``key`` / ``token`` / ``authorization`` 一律置为
    ``***``），不做取值特征扫描 —— 原始响应里出现明文密钥的唯一途径就是它被回显，
    而回显必然带这些字段名。
    """
    if isinstance(value, Mapping):
        return {
            str(key): _MASKED if _is_sensitive_field(str(key)) else sanitize_raw(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [sanitize_raw(item) for item in value]
    return value


def _is_sensitive_field(name: str) -> bool:
    lowered = name.lower()
    return any(token in lowered for token in _SENSITIVE_FIELD_TOKENS)


def _as_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


class OpenAiCompatProvider:
    """基于 OpenAI 兼容 ``/chat/completions`` 协议的供应商适配器。"""

    def __init__(
        self,
        *,
        name: str,
        base_url: str,
        api_key: SecretStr,
        client: httpx.AsyncClient | None = None,
        timeout_seconds: float = 30.0,
        max_retries: int = 2,
        sleep: SleepFunc | None = None,
    ) -> None:
        """构造适配器。

        :param client: 可注入的 HTTP 客户端；缺省时内部自建，并由 :meth:`aclose` 负责关闭。
        :param max_retries: 首次调用之外的重试次数，仅对可重试错误生效。
        :param sleep: 退避等待函数；注入零延迟实现可让测试瞬间完成。
        """
        self.name = name
        self._base_url = (base_url or "").rstrip("/")
        self._api_key = api_key
        self._timeout_seconds = timeout_seconds
        self.max_retries = max(0, int(max_retries))
        self._sleep: SleepFunc = sleep or asyncio.sleep
        self._client = client or httpx.AsyncClient(timeout=timeout_seconds)
        self._owns_client = client is None

    # -- 对外契约 ---------------------------------------------------------

    async def chat(
        self,
        messages: Sequence[LlmMessage],
        *,
        model: str,
        temperature: float = 0.2,
        max_tokens: int | None = None,
    ) -> LlmResponse:
        """发送一轮对话；可重试错误按 :attr:`max_retries` 做指数退避重试。"""
        payload = self._build_payload(
            messages, model=model, temperature=temperature, max_tokens=max_tokens
        )
        # 密钥在这里短暂以明文出现，且只进入请求头。
        headers = {
            "Authorization": f"Bearer {self._api_key.get_secret_value()}",
            "Content-Type": "application/json",
        }
        url = self._chat_completions_url()

        attempt = 0
        while True:
            attempt += 1
            started = time.perf_counter()
            status_code: int | None = None
            try:
                response = await self._client.post(url, json=payload, headers=headers)
                status_code = response.status_code
                latency_ms = round((time.perf_counter() - started) * 1000, 3)
                result = self._parse_response(response, model=model, latency_ms=latency_ms)
            except httpx.TimeoutException as exc:
                failure: TrueSightError = UpstreamError(
                    "LLM 上游请求超时", detail=self._error_detail(None), cause=exc
                )
            except httpx.RequestError as exc:
                failure = UpstreamError(
                    "LLM 上游连接失败", detail=self._error_detail(None), cause=exc
                )
            except TrueSightError as exc:
                failure = exc
            else:
                log_event(
                    logger,
                    logging.INFO,
                    "LLM 调用成功",
                    provider=self.name,
                    model=result.model,
                    latency_ms=latency_ms,
                    status_code=status_code,
                    total_tokens=result.usage.total_tokens,
                )
                return result

            latency_ms = round((time.perf_counter() - started) * 1000, 3)
            exhausted = attempt > self.max_retries
            will_retry = failure.retryable and not exhausted
            log_event(
                logger,
                logging.WARNING if will_retry else logging.ERROR,
                "LLM 调用失败",
                provider=self.name,
                model=model,
                latency_ms=latency_ms,
                status_code=status_code,
                attempt=attempt,
                error_code=failure.code.value,
            )
            if not will_retry:
                raise failure
            await self._sleep(self._backoff_delay(attempt))

    async def aclose(self) -> None:
        """关闭内部自建的 HTTP 客户端；注入的客户端由调用方自行负责。"""
        if self._owns_client:
            await self._client.aclose()

    def __repr__(self) -> str:
        return (
            f"OpenAiCompatProvider(name={self.name!r}, base_url={self._base_url!r}, "
            f"api_key=SecretStr('**********'), timeout_seconds={self._timeout_seconds!r})"
        )

    # -- 内部实现 ---------------------------------------------------------

    def _build_payload(
        self,
        messages: Sequence[LlmMessage],
        *,
        model: str,
        temperature: float,
        max_tokens: int | None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": model,
            "messages": [
                {"role": message.role.value, "content": message.as_openai_content()}
                for message in messages
            ],
            "temperature": temperature,
        }
        # 上游对 ``max_tokens: null`` 的处理并不一致，缺省时干脆不带这个键。
        if max_tokens is not None:
            payload["max_tokens"] = max_tokens
        return payload

    def _chat_completions_url(self) -> str:
        if self._base_url.endswith(_COMPLETIONS_PATH):
            return self._base_url
        return f"{self._base_url}{_COMPLETIONS_PATH}"

    def _parse_response(
        self, response: httpx.Response, *, model: str, latency_ms: float
    ) -> LlmResponse:
        if response.status_code >= 400:
            raise self._status_error(response.status_code)
        try:
            data = response.json()
        except ValueError as exc:
            raise UpstreamError(
                "LLM 上游返回了非法 JSON",
                detail=self._error_detail(response.status_code),
                cause=exc,
            ) from exc
        choices = data.get("choices") if isinstance(data, dict) else None
        if not isinstance(choices, list) or not choices:
            raise UpstreamError(
                "LLM 上游响应缺少 choices", detail=self._error_detail(response.status_code)
            )
        first = choices[0] if isinstance(choices[0], Mapping) else {}
        message = first.get("message")
        content = message.get("content") if isinstance(message, Mapping) else None
        return LlmResponse(
            text=content if isinstance(content, str) else "",
            model=str(data.get("model") or model),
            provider=self.name,
            usage=self._parse_usage(data.get("usage")),
            raw=sanitize_raw(data),
            latency_ms=latency_ms,
        )

    def _parse_usage(self, usage: Any) -> LlmUsage:
        if not isinstance(usage, Mapping):
            return LlmUsage()
        return LlmUsage(
            prompt_tokens=_as_int(usage.get("prompt_tokens")),
            completion_tokens=_as_int(usage.get("completion_tokens")),
            total_tokens=_as_int(usage.get("total_tokens")),
        )

    def _status_error(self, status_code: int) -> UpstreamError:
        """把 HTTP 状态码映射为可重试 / 不可重试的上游错误。"""
        detail = self._error_detail(status_code)
        # 429（限流）与 5xx 是上游「暂时不行」，值得退避后再试。
        if status_code == 429 or status_code >= 500:
            return UpstreamError(f"LLM 上游返回 {status_code}", detail=detail)
        return UpstreamRejectedError(f"LLM 上游拒绝请求（{status_code}）", detail=detail)

    def _error_detail(self, status_code: int | None) -> dict[str, Any]:
        detail: dict[str, Any] = {"provider": self.name}
        if status_code is not None:
            detail["status_code"] = status_code
        return detail

    def _backoff_delay(self, attempt: int) -> float:
        return _BASE_RETRY_DELAY_SECONDS * (2 ** (attempt - 1))
