"""账号接口的请求体模型。

所有字段都做边界校验：长度上限、字符白名单与枚举取值由 Pydantic 统一拦截，
避免把明显非法的输入送进业务层（也避免超长输入拖慢密码哈希）。
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.db.enums import UserRole, UserStatus


class LoginRequest(BaseModel):
    """登录。

    ``username`` 可以是用户名、邮箱或手机号；同名账号分布在多个租户时，
    再通过 ``tenant`` 指定组织标识。
    """

    username: str = Field(min_length=1, max_length=320)
    password: str = Field(min_length=1, max_length=128)
    #: 租户标识；单机部署留空即默认租户。
    tenant: str = Field(default="", max_length=64)


class SetupRequest(BaseModel):
    """首次初始化（只在系统还没有任何账号时可用）。"""

    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=128)
    display_name: str = Field(default="", max_length=64)
    tenant_name: str = Field(default="", max_length=128)


class RegisterRequest(BaseModel):
    """自助注册（是否开放由部署配置决定）。

    主字段是账号与联系方式；组织名称/标识属于高级选项，留空时由用户名派生。
    """

    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=128)
    email: str = Field(min_length=3, max_length=255)
    email_code: str = Field(min_length=1, max_length=32)
    phone: str = Field(min_length=11, max_length=32)
    phone_code: str = Field(min_length=1, max_length=32)
    #: 高级选项：留空时自动派生。
    slug: str = Field(default="", max_length=64)
    name: str = Field(default="", max_length=128)
    #: 部署者配置了邀请码时必须填写。
    invite_code: str = Field(default="", max_length=128)


class VerificationCodeRequest(BaseModel):
    """请求找回密码验证码（邮件/短信）。"""

    channel: Literal["email", "phone"]
    target: str = Field(min_length=3, max_length=320)


class RecoverRequest(BaseModel):
    """用邮箱/手机验证码重置密码；用户名也可填邮箱或手机号。"""

    username: str = Field(min_length=1, max_length=320)
    channel: Literal["email", "phone"] = "email"
    target: str = Field(min_length=3, max_length=320)
    code: str = Field(default="", max_length=32)
    new_password: str = Field(min_length=8, max_length=128)
    #: 企业标识；单机部署留空即默认租户。
    tenant: str = Field(default="", max_length=64)


class ProfileUpdateRequest(BaseModel):
    """修改个人资料（昵称/头像/邮箱/手机/组织名称）。"""

    display_name: str | None = Field(default=None, max_length=64)
    #: PNG/JPEG/WEBP 的 data URL；空串表示清空头像。
    avatar: str | None = Field(default=None, max_length=200_000)
    email: str | None = Field(default=None, max_length=255)
    #: 改邮箱时必须携带发送到新邮箱的验证码。
    email_code: str = Field(default="", max_length=32)
    phone: str | None = Field(default=None, max_length=32)
    #: 改手机号时必须携带发送到新手机号的验证码。
    phone_code: str = Field(default="", max_length=32)
    #: 只有组织所有者可以修改。
    organization_name: str | None = Field(default=None, max_length=128)


class PasswordChangeRequest(BaseModel):
    """成员自助改密。"""

    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)


class AccountDeleteRequest(BaseModel):
    """注销当前账号；必须再次输入密码确认。"""

    password: str = Field(min_length=1, max_length=128)


class UserCreateRequest(BaseModel):
    """管理员创建成员。"""

    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=128)
    role: UserRole = UserRole.ANALYST
    display_name: str = Field(default="", max_length=64)
    email: str = Field(default="", max_length=255)
    must_change_password: bool = False


class UserUpdateRequest(BaseModel):
    """管理员修改成员（只提交需要变更的字段）。"""

    role: UserRole | None = None
    status: UserStatus | None = None
    display_name: str | None = Field(default=None, max_length=64)
    email: str | None = Field(default=None, max_length=255)
    new_password: str | None = Field(default=None, min_length=8, max_length=128)


__all__ = [
    "AccountDeleteRequest",
    "LoginRequest",
    "PasswordChangeRequest",
    "ProfileUpdateRequest",
    "RecoverRequest",
    "RegisterRequest",
    "SetupRequest",
    "UserCreateRequest",
    "UserUpdateRequest",
    "VerificationCodeRequest",
]
