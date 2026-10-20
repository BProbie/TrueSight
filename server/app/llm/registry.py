"""按「分工」把 LLM 请求路由到具体供应商与模型。

为什么要注册表
--------------
方案里的「模型」页允许为每个供应商配置「视觉 / 源码 / 文本 / 报告 / 通用」五类模型，
同一分工可能只有一部分供应商支持。因此路由必须满足：

* **按优先级择优**：``priority`` 大的先试，便于把额度紧张的贵模型往后放；
* **缺能力就降级**：没有任何供应商支持该分工时返回 ``None`` 或抛
  :class:`~app.core.errors.CapabilityUnavailableError`，由上层走降级路径，
  绝不让「没有供应商」变成进程级故障；
* **密钥不进日志**：配置对象持有 :class:`~pydantic.SecretStr`，``repr`` 亦做遮蔽。

本模块不做任何隐式网络调用 —— HTTP 客户端通过 ``client_factory`` 注入，
测试因此可以完全离线。
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import httpx
from pydantic import SecretStr

from app.core.config import Settings
from app.core.errors import CapabilityUnavailableError
from app.db.enums import LlmPurpose
from app.llm.providers.base import LlmMessage, LlmProvider, LlmPurposeRoute, LlmResponse
from app.llm.providers.openai_compat import OpenAiCompatProvider

#: HTTP 客户端工厂签名：超时秒数 → 客户端。便于测试注入 mock transport。
ClientFactory = Callable[[float], httpx.AsyncClient]


@dataclass(frozen=True, slots=True, repr=False)
class LlmProviderConfig:
    """单个供应商的运行时配置（由管理后台的加密记录解密后构造）。"""

    name: str
    base_url: str
    api_key: SecretStr
    purpose_models: Mapping[str, str] = field(default_factory=dict)
    enabled: bool = True
    priority: int = 0
    timeout_seconds: float = 30.0

    def model_for(self, purpose: LlmPurpose) -> str:
        """取某分工下的模型名；缺失时回退 ``general``，再回退空串。

        与 :meth:`app.db.models.LlmProviderRecord.model_for` 保持同一语义，
        使内存配置与库内记录不会出现「同一分工不同答案」的偏差。
        """
        mapping = self.purpose_models or {}
        return str(mapping.get(purpose.name) or mapping.get(LlmPurpose.GENERAL.name) or "")

    def __repr__(self) -> str:
        # 手写 repr（并关闭 dataclass 自动生成）以确保 key 永远不会被打印出来。
        return (
            f"LlmProviderConfig(name={self.name!r}, base_url={self.base_url!r}, "
            f"api_key=SecretStr('**********'), purpose_models={dict(self.purpose_models)!r}, "
            f"enabled={self.enabled!r}, priority={self.priority!r})"
        )


class LlmRegistry:
    """供应商注册表：负责路由、调用与统一关闭。"""

    def __init__(
        self,
        providers: Sequence[LlmProviderConfig] = (),
        *,
        client_factory: ClientFactory | None = None,
    ) -> None:
        """装配注册表；仅 :attr:`LlmProviderConfig.enabled` 为真的供应商会被实例化。"""
        self._configs: list[LlmProviderConfig] = [item for item in providers if item.enabled]
        self._clients: list[httpx.AsyncClient] = []
        self._providers: dict[str, OpenAiCompatProvider] = {}

        for config in self._configs:
            client: httpx.AsyncClient | None = None
            if client_factory is not None:
                client = client_factory(config.timeout_seconds)
                self._clients.append(client)
            self._providers[config.name] = OpenAiCompatProvider(
                name=config.name,
                base_url=config.base_url,
                api_key=config.api_key,
                client=client,
                timeout_seconds=config.timeout_seconds,
            )

    # -- 查询 -------------------------------------------------------------

    @property
    def providers(self) -> list[str]:
        """已登记的供应商标识（只读）。"""
        return list(self._providers)

    @property
    def configs(self) -> tuple[LlmProviderConfig, ...]:
        """已启用的供应商配置快照（只读，供健康检查与「模型」页展示）。"""
        return tuple(self._configs)

    def resolve(self, purpose: LlmPurpose) -> LlmPurposeRoute | None:
        """按优先级降序找到第一个支持该分工的供应商；都没有则返回 ``None``。"""
        for config in sorted(self._configs, key=lambda item: item.priority, reverse=True):
            model = config.model_for(purpose)
            if model:
                return LlmPurposeRoute(provider=config.name, model=model)
        return None

    def for_purpose(self, purpose: LlmPurpose) -> LlmProvider | None:
        """取该分工对应的适配器实例；无匹配时返回 ``None``（降级信号）。"""
        route = self.resolve(purpose)
        if route is None:
            return None
        return self._providers.get(route.provider)

    # -- 调用 -------------------------------------------------------------

    async def chat(
        self,
        purpose: LlmPurpose,
        messages: Sequence[LlmMessage],
        *,
        temperature: float = 0.2,
        max_tokens: int | None = None,
    ) -> LlmResponse:
        """按分工发起一次对话。

        :raises CapabilityUnavailableError: 没有任何供应商支持该分工，
            调用方应据此走降级路径而不是重试。
        """
        route = self.resolve(purpose)
        provider = self._providers.get(route.provider) if route is not None else None
        if route is None or provider is None:
            raise CapabilityUnavailableError(
                f"没有可用于「{purpose.value}」分工的 LLM 供应商",
                detail={"purpose": purpose.value},
            )
        return await provider.chat(
            messages, model=route.model, temperature=temperature, max_tokens=max_tokens
        )

    async def aclose(self) -> None:
        """关闭注册表创建的所有客户端与适配器自建的客户端。"""
        for client in self._clients:
            await client.aclose()
        self._clients.clear()
        for provider in self._providers.values():
            await provider.aclose()

    # -- 构造 -------------------------------------------------------------

    @classmethod
    def from_settings(cls, settings: Settings, **kwargs: Any) -> LlmRegistry:
        """从应用设置装配注册表。

        只有显式提供了引导密钥时才产生供应商；缺省（未填密钥或未配置引导项）时返回
        空注册表，让上层以「能力不可用」的方式降级，而不是启动即失败。
        """
        bootstrap = settings.llm.bootstrap
        api_key = bootstrap.api_key if bootstrap is not None else None
        if bootstrap is None or api_key is None or not api_key.get_secret_value():
            return cls((), **kwargs)

        purpose_models: dict[str, str] = {}
        if bootstrap.model_text:
            purpose_models[LlmPurpose.TEXT.name] = bootstrap.model_text
        if bootstrap.model_vision:
            purpose_models[LlmPurpose.VISION.name] = bootstrap.model_vision

        config = LlmProviderConfig(
            name=settings.llm.default_provider or bootstrap.name,
            base_url=bootstrap.base_url,
            api_key=api_key,
            purpose_models=purpose_models,
            timeout_seconds=bootstrap.timeout_seconds,
        )
        return cls((config,), **kwargs)
