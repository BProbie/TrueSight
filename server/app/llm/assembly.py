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
from collections.abc import Mapping, Sequence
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

#: 真正会被业务调用的分工（GENERAL 是兜底，不单独列在这里）。
CORE_AI_PURPOSES: tuple[str, ...] = (
    LlmPurpose.VISION.name,
    LlmPurpose.SOURCE.name,
    LlmPurpose.TEXT.name,
    LlmPurpose.REPORT.name,
)

#: 某个分工缺失时**具体会发生什么**——必须是可诊断的降级，而不是静默少做一步。
AI_PURPOSE_DEGRADATION: dict[str, str] = {
    LlmPurpose.VISION.name: "视觉研判跳过：截图不参与比对，评分只依据域名、证书与文本。",
    LlmPurpose.SOURCE.name: "源码线索抽取跳过：表单与外链线索缺失，研判依据变少。",
    LlmPurpose.TEXT.name: (
        "AI 语义复核跳过：可疑灰区只能依据规则评分，伪装较好的站点可能漏判；"
        "其余检测与报告不受影响。"
    ),
    LlmPurpose.REPORT.name: "报告生成回落到内置规则模板：结构完整，但没有模型撰写的叙述。",
}

#: 依赖 AI 的功能清单（「模型」页据此引导用户配置）。
AI_FEATURES: tuple[dict[str, str], ...] = (
    {
        "key": "report",
        "label": "研判报告生成",
        "purpose": LlmPurpose.REPORT.name,
        "without_ai": AI_PURPOSE_DEGRADATION[LlmPurpose.REPORT.name],
    },
    {
        "key": "vision",
        "label": "视觉相似度研判",
        "purpose": LlmPurpose.VISION.name,
        "without_ai": AI_PURPOSE_DEGRADATION[LlmPurpose.VISION.name],
    },
    {
        "key": "source",
        "label": "页面源码线索抽取",
        "purpose": LlmPurpose.SOURCE.name,
        "without_ai": AI_PURPOSE_DEGRADATION[LlmPurpose.SOURCE.name],
    },
    {
        "key": "text",
        "label": "正文语义研判（可疑灰区复核）",
        "purpose": LlmPurpose.TEXT.name,
        "without_ai": AI_PURPOSE_DEGRADATION[LlmPurpose.TEXT.name],
    },
)


@dataclass(frozen=True, slots=True)
class PurposeGuide:
    """一个模型分工的用途说明（前端「分工说明」表直接渲染）。"""

    key: str
    label: str
    description: str
    #: 缺少它是否会导致**功能不可用**（当前所有 AI 都能降级，故均为 ``False``）。
    required: bool = False
    #: 是否强烈建议配置（缺了会明显影响研判质量）。
    recommended: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "label": self.label,
            "description": self.description,
            "required": self.required,
            "recommended": self.recommended,
        }


#: 分工说明。刻意写成「做什么 + 缺了会怎样」，而不是只给一个英文名。
PURPOSE_GUIDE: tuple[PurposeGuide, ...] = (
    PurposeGuide(
        key=LlmPurpose.VISION.name,
        label="图像识别（VISION）",
        description="看抓取到的页面截图：品牌 Logo、登录表单、诱导文案是否在冒充自家页面。",
        recommended=True,
    ),
    PurposeGuide(
        key=LlmPurpose.SOURCE.name,
        label="源码分析（SOURCE）",
        description="读页面 HTML/JS，抽取表单提交地址、外链跳转与品牌关键词等结构化线索。",
    ),
    PurposeGuide(
        key=LlmPurpose.TEXT.name,
        label="文本研判（TEXT）",
        description=(
            "对标题与正文做语义判断。规则评分落在可疑灰区（35–59 分）时做一次 AI 复核，"
            "识别规则词表漏掉的诱导话术与冒充声明；按置信度最多加 20 分，且只升不降。"
        ),
        recommended=True,
    ),
    PurposeGuide(
        key=LlmPurpose.REPORT.name,
        label="报告生成（REPORT）",
        description="把证据与评分因子写成可读的研判报告；未配置时自动回落到内置规则模板。",
        recommended=True,
    ),
    PurposeGuide(
        key=LlmPurpose.GENERAL.name,
        label="兜底分工（GENERAL）",
        description="所有没有显式配置分工的调用都会回退到它（兜底）；只想配一个模型时，配它最省事。",
        recommended=True,
    ),
)


def purpose_coverage(mappings: Sequence[Mapping[str, str]]) -> set[str]:
    """由若干份「分工 → 模型」映射推导出实际可用的核心分工集合。

    ``GENERAL`` 是兜底分工：只要配了它，所有核心分工都能被路由到，因此视为全覆盖。
    未知分工键与空模型名不参与计算（``LlmProviderConfig.model_for`` 同样不认）。
    """
    explicit: set[str] = set()
    for mapping in mappings:
        for key, value in (mapping or {}).items():
            name = str(key).strip().upper()
            if name in LlmPurpose.__members__ and str(value or "").strip():
                explicit.add(name)
    if LlmPurpose.GENERAL.name in explicit:
        return set(CORE_AI_PURPOSES)
    return {name for name in CORE_AI_PURPOSES if name in explicit}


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
    "AI_FEATURES",
    "AI_PURPOSE_DEGRADATION",
    "CORE_AI_PURPOSES",
    "DEFAULT_TIMEOUT_SECONDS",
    "NOTES",
    "PURPOSE_GUIDE",
    "LlmAssembly",
    "PurposeGuide",
    "SkippedProvider",
    "assemble_from_records",
    "assemble_registry",
    "decrypt_api_key",
    "encrypt_api_key",
    "provider_config_from_record",
    "purpose_coverage",
]
