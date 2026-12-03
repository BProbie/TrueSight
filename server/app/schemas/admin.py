"""本地管理后台的请求模型。

只定义**请求体**：响应体是各服务产出的视图字典（见
:mod:`app.services.admin` 的视图函数），字段随页面需要而变，强行套一层固定
响应模型只会带来无意义的复刻。请求体则必须校验 —— 那是外部输入进入系统的边界。

所有模型都禁止未声明字段（``extra="forbid"``）：管理后台的调用方是前端与脚本，
多传字段几乎总是拼错键名，早点报错比默默忽略好。
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.db.enums import AssetKind, ListEntryKind, ListType


class _Request(BaseModel):
    """请求体基类：未知字段直接报错。"""

    model_config = ConfigDict(extra="forbid")


# ---------------------------------------------------------------------------
# 服务与任务
# ---------------------------------------------------------------------------


class ServiceToggleRequest(_Request):
    """启用/停用一个服务开关。"""

    key: str = Field(
        description="开关名：goto_enabled / report_enabled / "
        "dashboard_enabled / abuse_channel_enabled / schedule_enabled"
    )
    enabled: bool = Field(description="目标状态")


class TaskRunRequest(_Request):
    """立即执行一次后台任务。"""

    kind: str = Field(description="任务类型，取值见 TaskKind")
    payload: dict[str, Any] = Field(default_factory=dict, description="任务参数（可选）")
    target_value: str = Field(default="", description="任务目标（可选，便于检索）")


# ---------------------------------------------------------------------------
# 模型供应商
# ---------------------------------------------------------------------------


class ProviderCreateRequest(_Request):
    """新增模型供应商。"""

    name: str = Field(min_length=1, max_length=64, description="供应商名称（唯一）")
    base_url: str = Field(min_length=1, max_length=255, description="OpenAI 兼容接口地址")
    api_key: str = Field(min_length=1, description="API 密钥（本地加密后入库，永不明文返回）")
    purpose_models: dict[str, str] = Field(
        default_factory=dict,
        description='分工 → 模型名，例如 {"REPORT": "Qwen/Qwen2.5-7B-Instruct"}',
    )
    enabled: bool = True
    priority: int = Field(default=0, ge=-100, le=100, description="路由优先级，越大越优先")
    notes: str = Field(default="", max_length=2000, description="备注（可选）")


class ProviderUpdateRequest(_Request):
    """更新模型供应商；``api_key`` 留空表示不轮换密钥。"""

    base_url: str | None = None
    api_key: str | None = None
    purpose_models: dict[str, str] | None = None
    enabled: bool | None = None
    priority: int | None = Field(default=None, ge=-100, le=100)
    notes: str | None = Field(default=None, max_length=2000)


# ---------------------------------------------------------------------------
# 品牌身份基线
# ---------------------------------------------------------------------------


class BrandProfileCaptureRequest(_Request):
    """采集（或重新采集）某受保护域名的官方身份基线。"""

    domain: str = Field(min_length=1, max_length=255, description="受保护域名，例如 example.com")
    source_url: str = Field(
        default="",
        max_length=1024,
        description="采集页面；留空默认使用 https://域名/，必须是该资产或其子域",
    )
    aliases: list[str] = Field(
        default_factory=list,
        max_length=20,
        description="补充的品牌别名（选填；资产展示名与关键词会自动合并）",
    )


# ---------------------------------------------------------------------------
# 名单
# ---------------------------------------------------------------------------


class AssetCreateRequest(_Request):
    """新增受保护资产（自动进入白名单）。"""

    value: str = Field(min_length=1, max_length=512, description="域名或 URL")
    kind: AssetKind = AssetKind.DOMAIN
    label: str = Field(default="", max_length=128, description="品牌名（人可读）")
    brand_keywords: list[str] = Field(default_factory=list, description="品牌关键词")
    notes: str = Field(default="", max_length=2000)


class AssetUpdateRequest(_Request):
    """更新受保护资产（域名也允许修改）。"""

    value: str | None = Field(
        default=None, min_length=1, max_length=512, description="新的域名或 URL；留空表示不改"
    )
    label: str | None = Field(default=None, max_length=128)
    brand_keywords: list[str] | None = None
    enabled: bool | None = None
    notes: str | None = Field(default=None, max_length=2000)


class ListEntryCreateRequest(_Request):
    """新增名单条目。"""

    list_type: ListType = Field(description="whitelist / blacklist / dictionary")
    kind: ListEntryKind = Field(default=ListEntryKind.DOMAIN, description="条目形态")
    value: str = Field(min_length=1, max_length=512)
    reason: str = Field(default="", max_length=255)
    expires_at: datetime | None = Field(default=None, description="过期时间（可选）")


class ListEntryUpdateRequest(_Request):
    """更新名单条目。"""

    value: str | None = Field(default=None, min_length=1, max_length=512)
    enabled: bool | None = None
    reason: str | None = Field(default=None, max_length=255)
    expires_at: datetime | None = None


class ListBatchCreateRequest(_Request):
    """批量新增名单 / 字典条目。"""

    list_type: ListType
    kind: ListEntryKind | None = Field(
        default=None, description="省略时：字典集=keyword，其他=domain"
    )
    values: list[str] = Field(min_length=1, max_length=1000)
    reason: str = Field(default="", max_length=255)
    expires_at: datetime | None = None


class ListBatchDeleteRequest(_Request):
    """批量删除名单条目（只接受真实条目 id）。"""

    ids: list[int] = Field(min_length=1, max_length=1000)


# ---------------------------------------------------------------------------
# 设置
# ---------------------------------------------------------------------------


class SettingsUpdateRequest(_Request):
    """批量更新白名单设置项（只接受 ``MUTABLE_SETTINGS`` 里的键）。"""

    values: dict[str, Any] = Field(description="键 → 目标值")


class IntelClientCreateRequest(_Request):
    """创建对外开放情报接口的调用方。"""

    name: str = Field(min_length=1, max_length=64, description="客户端名称（唯一）")
    scopes: list[Literal["intel.confirmed", "intel.processed"]] = Field(
        default_factory=lambda: ["intel.confirmed", "intel.processed"],
        description="允许访问的 feed",
    )
    rate_limit_per_minute: int = Field(default=60, ge=1, le=600)
    notes: str = Field(default="", max_length=500)


# ---------------------------------------------------------------------------
# 存储
# ---------------------------------------------------------------------------


class StorageTargetRequest(_Request):
    """存储页的目录操作目标（取值由服务端白名单二次校验）。"""

    target: str = Field(
        min_length=1,
        max_length=32,
        description="data / db / evidence / logs / runtime",
    )


# ---------------------------------------------------------------------------
# 命中处置
# ---------------------------------------------------------------------------


class FindingReviewRequest(_Request):
    """人工审核结论。"""

    decision: Literal["confirmed", "dismissed"] = Field(
        description="confirmed=确认仿冒，dismissed=排除"
    )
    generate_abuse_trace: bool = Field(
        default=True,
        description="确认仿冒时是否同步生成举报留痕（默认 true；排除时忽略）",
    )


class SubmissionReviewRequest(_Request):
    """举报投稿的人工审核结论。"""

    decision: Literal["accepted", "rejected"] = Field(
        description="accepted=确认仿冒并采纳投稿，rejected=排除"
    )


class DispositionRequest(_Request):
    """重新执行命中处置的开关。"""

    collect_evidence: bool = True
    create_report: bool = True
    submit_abuse: bool = False
    confirm_abuse: bool = Field(default=False, description="是否已人工确认对外发送（默认否）")


__all__ = [
    "AssetCreateRequest",
    "AssetUpdateRequest",
    "DispositionRequest",
    "FindingReviewRequest",
    "ListEntryCreateRequest",
    "ListEntryUpdateRequest",
    "ProviderCreateRequest",
    "ProviderUpdateRequest",
    "ServiceToggleRequest",
    "SettingsUpdateRequest",
    "StorageTargetRequest",
    "SubmissionReviewRequest",
    "TaskRunRequest",
]
