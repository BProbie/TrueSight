"""把管理后台「模型」页的供应商记录装配成运行时注册表。

为什么单独一层
--------------
:mod:`app.llm.registry` 是纯运行时逻辑（路由 / 调用 / 关闭），**不认识 SQLAlchemy**；
:mod:`app.db.models` 描述持久化结构，**不认识 HTTP 客户端**。两者在这里汇合，
因此装配规则（解密、校验、跳过哪些记录）可以脱离数据库与网络单独测试。

装配原则
--------
* **坏配置不拖垮服务**：某条供应商记录不可用（密钥无法解密、地址非法、未配模型）
  只把这**一条**跳过，并留下可读的中文说明；其余供应商照常工作。整表都不可用时，
  上层按「能力不可用」降级（报告回落到规则模板），而不是启动失败。
* **密钥只解密到内存**：明文只在 :class:`~pydantic.SecretStr` 里存在，装配结果与
  本模块的日志都不含明文。
* **顺序稳定**：先按 ``priority`` 降序、再按 ``id`` 升序，保证同一份配置每次装配
  得到同样的路由结果（避免「重启后换了供应商」这类不可复现问题）。
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from pydantic import SecretStr
from sqlalchemy import select

from app.core.errors import InputError, SecretUnavailableError, TrueSightError
from app.core.logging import get_logger, log_event
from app.core.security import SecretBox
from app.db.enums import LlmPurpose
from app.db.models import LlmProviderRecord
from app.db.session import Database
from app.llm.registry import ClientFactory, LlmProviderConfig, LlmRegistry
from app.utils.urls import normalize_url

logger = get_logger(__name__)

#: 单次模型调用超时缺省值。视觉请求要先上传图片、长报告要生成上千 token，
#: 30 秒常不够用（见 ``LlmBootstrapProvider`` 的标定说明）。
DEFAULT_TIMEOUT_SECONDS = 120.0

#: 装配过程中的降级说明。
NOTES: dict[str, str] = {
    "disabled": "供应商已停用，本次未装载。",
    "empty_key": "未配置 API 密钥，本次未装载。",
    "bad_key": "密钥无法解密（主密钥变更或密文被篡改），本次未装载。",
    "bad_url": "接口地址非法，本次未装载。",
    "no_model": "未配置任何分工的模型，本次未装载。",
}


@dataclass(frozen=True, slots=True)
class SkippedProvider:
    """被跳过的供应商记录及其原因。"""

    name: str
    reason: str

    def as_dict(self) -> dict[str, str]:
        return {"name": self.name, "reason": self.reason}


@dataclass(frozen=True, slots=True)
class LlmAssembly:
    """装配结果：可用注册表 + 装载/跳过明细。"""

    registry: LlmRegistry
    loaded: tuple[str, ...] = ()
    skipped: tuple[SkippedProvider, ...] = ()
    #: 本次装配使用的超时（管理后台展示用）。
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS

    @property
    def available(self) -> bool:
        """是否至少装载了一个供应商。"""
        return bool(self.loaded)

    @property
    def notes(self) -> tuple[str, ...]:
        """面向用户的中文说明（形如「siliconflow：密钥无法解密…」）。"""
        return tuple(f"{item.name}：{item.reason}" for item in self.skipped)

    def as_dict(self) -> dict[str, Any]:
        """脱敏摘要（绝不含密钥明文）。"""
        return {
            "loaded": list(self.loaded),
            "skipped": [item.as_dict() for item in self.skipped],
            "available": self.available,
            "timeout_seconds": self.timeout_seconds,
            "routes": {
                config.name: dict(config.purpose_models) for config in self.registry.configs
            },
        }


# ---------------------------------------------------------------------------
# 写入侧（管理后台保存密钥时使用）
# ---------------------------------------------------------------------------


def encrypt_api_key(secret_box: SecretBox, plaintext: str) -> str:
    """加密待入库的 API 密钥。

    :raises SecretUnavailableError: 主密钥不可用（加密盒无法初始化）。
    """
    if not plaintext:
        raise SecretUnavailableError("待加密的密钥为空")
    return secret_box.encrypt(plaintext)


def decrypt_api_key(secret_box: SecretBox, ciphertext: str) -> str:
    """解密密文。

    :raises SecretUnavailableError: 密文为空、被篡改或主密钥已变更。
    """
    return secret_box.decrypt(ciphertext)


# ---------------------------------------------------------------------------
# 装配
# ---------------------------------------------------------------------------


def provider_config_from_record(
    record: LlmProviderRecord,
    *,
    secret_box: SecretBox,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
) -> LlmProviderConfig:
    """把一条记录转成运行时配置。

    :raises SecretUnavailableError: 密钥缺失或无法解密。
    :raises InputError: 接口地址非法。
    """
    if not (record.api_key_encrypted or "").strip():
        raise SecretUnavailableError(NOTES["empty_key"])
    api_key = decrypt_api_key(secret_box, record.api_key_encrypted)
    if not api_key.strip():
        raise SecretUnavailableError(NOTES["empty_key"])
    # 地址做结构校验（协议/主机必须合法），避免运行期才在 httpx 层报错。
    normalize_url(record.base_url)
    return LlmProviderConfig(
        name=record.name,
        base_url=record.base_url,
        api_key=SecretStr(api_key),
        purpose_models=dict(record.purpose_models or {}),
        enabled=bool(record.enabled),
        priority=int(record.priority or 0),
        timeout_seconds=timeout_seconds,
    )


def assemble_from_records(
    records: Sequence[LlmProviderRecord],
    *,
    secret_box: SecretBox,
    client_factory: ClientFactory | None = None,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
) -> LlmAssembly:
    """由记录列表装配注册表（纯函数，测试无需数据库）。"""
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds 必须为正数")

    ordered = sorted(records, key=lambda item: (-int(item.priority or 0), item.id or 0))
    configs: list[LlmProviderConfig] = []
    skipped: list[SkippedProvider] = []

    for record in ordered:
        reason = _skip_reason(record)
        if reason:
            skipped.append(SkippedProvider(name=record.name, reason=reason))
            continue
        try:
            configs.append(
                provider_config_from_record(
                    record, secret_box=secret_box, timeout_seconds=timeout_seconds
                )
            )
        except SecretUnavailableError as error:
            # 单条记录失败只影响它自己；说明文案固定，绝不回显密文或堆栈。
            skipped.append(_skip(record, NOTES["bad_key"], error))
        except InputError as error:
            skipped.append(_skip(record, NOTES["bad_url"], error))
        except TrueSightError as error:  # pragma: no cover - 兜住将来新增的校验
            skipped.append(_skip(record, NOTES["bad_url"], error))

    registry = LlmRegistry(configs, client_factory=client_factory)
    assembly = LlmAssembly(
        registry=registry,
        # 只把「实际参与路由」的供应商列为已装载，避免展示与行为不一致。
        loaded=tuple(registry.providers),
        skipped=tuple(skipped),
        timeout_seconds=timeout_seconds,
    )
    log_event(
        logger,
        logging.INFO,
        "LLM 供应商装配完成",
        loaded=len(assembly.loaded),
        skipped=len(assembly.skipped),
    )
    return assembly


def assemble_registry(
    *,
    database: Database,
    secret_box: SecretBox,
    client_factory: ClientFactory | None = None,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
) -> LlmAssembly:
    """从数据库读取供应商记录并装配注册表。"""
    records: list[LlmProviderRecord] = []
    with database.session_scope() as session:
        found = list(
            session.execute(
                select(LlmProviderRecord).order_by(
                    LlmProviderRecord.priority.desc(), LlmProviderRecord.id
                )
            ).scalars()
        )
        for record in found:
            session.expunge(record)
            records.append(record)
    return assemble_from_records(
        records,
        secret_box=secret_box,
        client_factory=client_factory,
        timeout_seconds=timeout_seconds,
    )


def _skip(record: LlmProviderRecord, reason: str, error: TrueSightError) -> SkippedProvider:
    """记录一次跳过并留下结构化日志（不含密钥、不含堆栈）。"""
    log_event(
        logger,
        logging.WARNING,
        "LLM 供应商装载失败，已跳过",
        provider=record.name,
        error_code=error.code.value,
    )
    return SkippedProvider(name=record.name, reason=reason)


def _skip_reason(record: LlmProviderRecord) -> str:
    """装配前的静态检查：不满足条件的记录连解密都不必尝试。"""
    if not record.enabled:
        return NOTES["disabled"]
    if not (record.api_key_encrypted or "").strip():
        return NOTES["empty_key"]
    if not _has_any_model(record):
        return NOTES["no_model"]
    if not (record.base_url or "").strip():
        return NOTES["bad_url"]
    return ""


def _has_any_model(record: LlmProviderRecord) -> bool:
    """是否至少配置了一个**已知分工**的模型名。

    未知分工键不参与路由（``LlmProviderConfig.model_for`` 只认 :class:`LlmPurpose`
    的成员名），因此不能拿它来证明「这条记录有用」。
    """
    mapping = record.purpose_models or {}
    for key, value in mapping.items():
        if str(key).strip().upper() not in LlmPurpose.__members__:
            continue
        if value is not None and str(value).strip():
            return True
    return False


__all__ = [
    "DEFAULT_TIMEOUT_SECONDS",
    "NOTES",
    "LlmAssembly",
    "SkippedProvider",
    "assemble_from_records",
    "assemble_registry",
    "decrypt_api_key",
    "encrypt_api_key",
    "provider_config_from_record",
]
