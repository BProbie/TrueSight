"""LLM 供应商适配层的公共契约。

为什么单独抽一层
----------------
上层业务（视觉比对、源码分析、报告生成）只关心「发一段图文消息、拿回文本与用量」，
不应该知道请求体长什么样。这里用一组不可变值对象把这条边界固定下来：

* 值对象一律用 ``frozen dataclass`` 而非 pydantic 模型 —— 它们处在每次调用的热路径上，
  不需要校验与序列化能力，冻结 + ``slots`` 更轻且天然线程安全；
* :class:`LlmProvider` 用 :class:`typing.Protocol` 描述 —— 厂商适配器只要「长得像」
  就能被注册表调度，新增实现无需继承任何基类。

图片走「内联 base64」而不是公网 URL：目标站点往往不可被上游回访，且外链会把
被测站点地址暴露给第三方。
"""

from __future__ import annotations

import enum
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable


class LlmRole(enum.StrEnum):
    """对话角色，取值与 OpenAI 兼容协议一致。"""

    SYSTEM = "system"
    USER = "user"
    ASSISTANT = "assistant"


@dataclass(frozen=True, slots=True)
class LlmMessage:
    """一条对话消息（可选携带一张内联图片）。

    :attr:`image_mime` 只在携带图片时生效；裸文本消息的 ``content`` 保持字符串形态，
    以免上游为纯文本也走多模态分支。
    """

    role: LlmRole
    text: str = ""
    image_base64: str | None = None
    image_mime: str = "image/png"

    def as_openai_content(self) -> str | list[dict[str, Any]]:
        """转换为 OpenAI 兼容协议要求的 ``content`` 字段。

        :return: 无图片时是纯字符串；有图片时是 ``[text, image_url]`` 数组。
        """
        if not self.image_base64:
            return self.text
        return [
            {"type": "text", "text": self.text},
            {
                "type": "image_url",
                "image_url": {"url": f"data:{self.image_mime};base64,{self.image_base64}"},
            },
        ]


@dataclass(frozen=True, slots=True)
class LlmUsage:
    """一次调用的 token 用量；上游未返回时保持 0，避免上层做 None 判断。"""

    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0


@dataclass(frozen=True, slots=True)
class LlmResponse:
    """一次成功调用的结果。

    :attr:`raw` 保留原始响应以便排查，但已在供应商实现内做递归字段遮蔽，
    调用方可以安全地落盘或打日志。
    """

    text: str
    model: str
    provider: str
    usage: LlmUsage = field(default_factory=LlmUsage)
    raw: dict[str, Any] = field(default_factory=dict)
    latency_ms: float = 0.0


@dataclass(frozen=True, slots=True)
class LlmPurposeRoute:
    """某一分工最终落到的「供应商 + 模型」组合。"""

    provider: str
    model: str


@runtime_checkable
class LlmProvider(Protocol):
    """供应商适配器协议（结构化类型，无需继承）。"""

    #: 供应商标识，用作路由键与日志字段。
    name: str

    async def chat(
        self,
        messages: Sequence[LlmMessage],
        *,
        model: str,
        temperature: float = 0.2,
        max_tokens: int | None = None,
    ) -> LlmResponse:
        """发送一轮对话并返回结果。

        实现方必须把网络层失败归一化为 :mod:`app.core.errors` 中的错误类型。
        """
        ...
