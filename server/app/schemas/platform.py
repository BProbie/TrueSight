"""A 端平台接口的请求体模型。"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from app.db.enums import (
    AnnouncementAudience,
    AnnouncementKind,
    TenantStatus,
    UserRole,
    UserStatus,
)


class PlatformLoginRequest(BaseModel):
    """平台登录；用户名可填邮箱或手机号。"""

    username: str = Field(min_length=1, max_length=320)
    password: str = Field(min_length=1, max_length=128)


class PlatformRegisterRequest(BaseModel):
    """平台账号注册（令牌为可选的部署加固项）。"""

    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=128)
    email: str = Field(min_length=3, max_length=255)
    email_code: str = Field(min_length=1, max_length=32)
    phone: str = Field(min_length=11, max_length=32)
    phone_code: str = Field(min_length=1, max_length=32)
    token: str = Field(default="", max_length=256)


class TenantCreateRequest(BaseModel):
    slug: str = Field(min_length=3, max_length=64)
    name: str = Field(min_length=1, max_length=128)
    owner_username: str = Field(min_length=3, max_length=64)
    owner_password: str = Field(min_length=8, max_length=128)


class TenantUpdateRequest(BaseModel):
    name: str | None = Field(default=None, max_length=128)
    status: TenantStatus | None = None
    max_sessions: int | None = Field(default=None, ge=1, le=50)
    plan_code: str | None = Field(default=None, max_length=32)


class TenantSubscriptionRequest(BaseModel):
    plan_code: str = Field(min_length=1, max_length=32)
    duration_hours: int = Field(gt=0, le=87_600)


class TenantOverrideRequest(BaseModel):
    key: str = Field(default="quota.assets", min_length=1, max_length=64)
    value: Any
    effective_from: datetime | None = None
    expires_at: datetime | None = None
    note: str = Field(default="", max_length=2000)


class PlatformUserUpdateRequest(BaseModel):
    role: UserRole | None = None
    status: UserStatus | None = None
    display_name: str | None = Field(default=None, max_length=64)
    email: str | None = Field(default=None, max_length=255)
    new_password: str | None = Field(default=None, min_length=8, max_length=128)
    max_sessions: int | None = Field(default=None, ge=1, le=50)


class PlanEntitlementRequest(BaseModel):
    quota_assets: int = Field(ge=-1, le=1_000_000)
    effective_from: datetime | None = None
    features: dict[str, Any] | None = None
    note: str = Field(default="", max_length=2000)


class TestModeUpdateRequest(BaseModel):
    """服务形态切换：两个字段至少提供一个。"""

    enabled: bool | None = None
    default_enabled: bool | None = None


class AnnouncementCreateRequest(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    body: str = Field(default="", max_length=20_000)
    kind: AnnouncementKind = AnnouncementKind.NOTICE
    audience: AnnouncementAudience = AnnouncementAudience.ALL
    tenant_id: int | None = None
    effective_from: datetime | None = None
    expires_at: datetime | None = None
    published: bool = True


class AnnouncementUpdateRequest(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    body: str | None = Field(default=None, max_length=20_000)
    kind: AnnouncementKind | None = None
    published: bool | None = None
    effective_from: datetime | None = None
    expires_at: datetime | None = None


__all__ = [
    "AnnouncementCreateRequest",
    "AnnouncementUpdateRequest",
    "PlanEntitlementRequest",
    "PlatformLoginRequest",
    "PlatformRegisterRequest",
    "PlatformUserUpdateRequest",
    "TenantCreateRequest",
    "TenantOverrideRequest",
    "TenantSubscriptionRequest",
    "TenantUpdateRequest",
    "TestModeUpdateRequest",
]
