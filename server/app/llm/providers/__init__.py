"""LLM 供应商适配器实现集合。

当前只提供 OpenAI 兼容协议一种实现（覆盖 OpenAI / DeepSeek / SiliconFlow / 自建
vLLM 网关等绝大多数厂商）；不同厂商之间只差 ``base_url`` 与模型名。
"""

from __future__ import annotations

from app.llm.providers.base import (
    LlmMessage,
    LlmProvider,
    LlmPurposeRoute,
    LlmResponse,
    LlmRole,
    LlmUsage,
)
from app.llm.providers.openai_compat import OpenAiCompatProvider

__all__ = [
    "LlmMessage",
    "LlmProvider",
    "LlmPurposeRoute",
    "LlmResponse",
    "LlmRole",
    "LlmUsage",
    "OpenAiCompatProvider",
]
