"""LLM 多厂商适配层。

对外只暴露两件东西：

* **与厂商无关的契约**（:mod:`app.llm.providers.base`）—— 消息、用量、响应与路由，
  让上层业务无需感知 OpenAI 兼容协议的细节；
* **注册表**（:mod:`app.llm.registry`）—— 按「分工」把请求路由到具体供应商与模型，
  配置缺失时降级而不是让裸异常冒泡。

供应商具体实现放在 :mod:`app.llm.providers` 下，新增厂商只需实现
:class:`~app.llm.providers.base.LlmProvider` 协议并在注册表里登记。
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
from app.llm.registry import LlmProviderConfig, LlmRegistry

__all__ = [
    "LlmMessage",
    "LlmProvider",
    "LlmProviderConfig",
    "LlmPurposeRoute",
    "LlmRegistry",
    "LlmResponse",
    "LlmRole",
    "LlmUsage",
    "OpenAiCompatProvider",
]
