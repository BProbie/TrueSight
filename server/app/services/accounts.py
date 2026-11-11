"""B 端账号、登录与会话（二期「注册登录」底座）。

设计目标
--------
1. **密码只以派生值落库**：scrypt（N=2^14, r=8, p=1）+ 每条记录独立随机盐，
   格式自描述，便于未来提高参数后自动重算（``password_needs_rehash``）。
2. **会话令牌只存哈希**：Cookie 里的明文令牌不落库，拖库也无法直接复用。
3. **一个账号一台设备**（默认）：新登录会把超出上限的旧会话撤销；上限可按
   租户覆盖（A 端可调），但永远由服务端裁决，客户端无法绕过。
4. **防爆破**：登录接口按客户端指纹限流（第一道），账号连续失败锁定
   （第二道，计数落库、重启不清零），错误信息不区分「用户不存在 / 密码错误」。
5. **CSRF 双提交**：会话绑定一个随机 CSRF 令牌，写操作必须带
   ``X-CSRF-Token`` 请求头；跨站表单无法读取该值。

时间与随机性
------------
时钟与限流器都可注入，测试不依赖 ``sleep``；令牌与盐一律用
``secrets`` 生成，不使用可预测的随机源。
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select, update

from app.core.config import Settings
from app.core.errors import (
    AccountLockedError,
    AuthenticationError,
    ConflictError,
    ForbiddenError,
    InputError,
    NotFoundError,
    TenantSuspendedError,
)
from app.core.logging import get_logger, log_event
from app.core.security import TokenBucketRateLimiter
from app.db.base import utcnow
from app.db.enums import TenantStatus, UserRole, UserStatus
from app.db.models import AuthSession, Tenant, User
from app.db.session import Database
from app.services.test_mode import ServiceModeService
from app.services.verification import VerificationService, normalize_target, parse_channel

logger = get_logger(__name__)

#: 单机部署的默认租户标识。
DEFAULT_TENANT_SLUG = "default"
DEFAULT_TENANT_NAME = "本地部署"

#: scrypt 参数。提高 N 会让暴力破解更慢，同时也会让登录更慢；
#: 2^14 在普通笔记本上约 30–60ms，是「安全」与「体验」的常用折中。
SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SCRYPT_MAXMEM = 64 * 1024 * 1024

#: 角色权限排序（数值越大权限越高）。
ROLE_RANK: dict[UserRole, int] = {
    UserRole.OWNER: 4,
    UserRole.ADMIN: 3,
    UserRole.ANALYST: 2,
    UserRole.VIEWER: 1,
}

#: 保留的租户标识：企业自助注册永远不能占用它们。
#:
#: ``platform`` 是 A 端平台租户；其余是常见入口名，占用后容易制造钓鱼式混淆。
RESERVED_TENANT_SLUGS = frozenset(
    {"default", "platform", "root", "admin", "www", "api", "system", "support"}
)

#: 用户名规则：小写字母/数字开头，允许 ``. _ -``，长度 3–64。
#: 限制为 ASCII 是为了避免同形字符冒充（例如西里尔字母 ``а`` 与拉丁 ``a``）。
_USERNAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")

#: 常见的弱口令片段；命中直接拒绝（不是完整字典，只拦截最危险的几类）。
_WEAK_PASSWORD_MARKERS = (
    "password",
    "123456",
    "qwerty",
    "admin",
    "letmein",
    "truesight",
)

#: 头像 data URL 规则：只接受三种浏览器通用格式。
_AVATAR_PATTERN = re.compile(r"^data:image/(png|jpeg|webp);base64,([A-Za-z0-9+/=]+)$")

#: 头像 data URL 字符上限与解码后字节上限（前端压缩到 128×128 后通常 <20KB）。
_AVATAR_MAX_CHARS = 200_000
_AVATAR_MAX_BYTES = 150_000


# ---------------------------------------------------------------------------
# 密码派生
# ---------------------------------------------------------------------------


def hash_password(
    password: str,
    *,
    n: int = SCRYPT_N,
    r: int = SCRYPT_R,
    p: int = SCRYPT_P,
) -> str:
    """把明文密码派生为可入库的自描述字符串。

    格式：``scrypt$<n>$<r>$<p>$<salt_b64>$<digest_b64>``。
    参数写入字符串而不是写死在代码里，未来提高强度时旧密码仍可校验，
    登录成功后再按新参数重算即可平滑升级。
    """
    if not password:
        raise InputError("密码不能为空")
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=SCRYPT_DKLEN,
        maxmem=SCRYPT_MAXMEM,
    )
    return "$".join(
        (
            "scrypt",
            str(n),
            str(r),
            str(p),
            _b64(salt),
            _b64(digest),
        )
    )


def verify_password(password: str, encoded: str) -> bool:
    """校验密码；任何格式异常都返回 ``False``（绝不抛异常给调用方）。"""
    if not password or not encoded:
        return False
    try:
        scheme, raw_n, raw_r, raw_p, raw_salt, raw_digest = encoded.split("$")
        if scheme != "scrypt":
            return False
        n, r, p = int(raw_n), int(raw_r), int(raw_p)
        salt = _unb64(raw_salt)
        expected = _unb64(raw_digest)
    except (ValueError, TypeError):
        return False

    try:
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=len(expected),
            maxmem=SCRYPT_MAXMEM,
        )
    except (ValueError, MemoryError):
        return False
    return hmac.compare_digest(actual, expected)


def password_needs_rehash(encoded: str) -> bool:
    """判断存量哈希是否使用了更弱的参数（登录成功后据此静默升级）。"""
    try:
        scheme, raw_n, raw_r, raw_p, _, _ = encoded.split("$")
    except ValueError:
        return True
    if scheme != "scrypt":
        return True
    try:
        return (int(raw_n), int(raw_r), int(raw_p)) < (SCRYPT_N, SCRYPT_R, SCRYPT_P)
    except ValueError:
        return True


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64(value: str) -> bytes:
    padded = value + "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


#: 惰性生成的哑哈希（登录失败时用于等时比较，避免拖慢模块导入）。
_DUMMY_HASH: str | None = None


def _dummy_hash() -> str:
    """登录失败时用于「等时比较」的哑哈希。"""
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password(secrets.token_urlsafe(24))
    return _DUMMY_HASH


# ---------------------------------------------------------------------------
# 头像
# ---------------------------------------------------------------------------


def validate_avatar(value: str | None) -> str:
    """校验头像 data URL。

    * 空值表示清空头像（前端回退到首字母占位）；
    * 只接受 PNG/JPEG/WEBP 的 base64 data URL；
    * 字符与解码后体积双重限制，防止把数据库当图床。
    """
    raw = (value or "").strip()
    if not raw:
        return ""
    if len(raw) > _AVATAR_MAX_CHARS:
        raise InputError("头像文件过大，请压缩后再上传")
    matched = _AVATAR_PATTERN.match(raw)
    if matched is None:
        raise InputError("头像格式不支持，请使用 PNG/JPEG/WEBP 图片")
    try:
        decoded = base64.b64decode(matched.group(2), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise InputError("头像内容不是合法的 base64", cause=exc) from exc
    if len(decoded) > _AVATAR_MAX_BYTES:
        raise InputError("头像文件过大，请压缩后再上传")
    return raw


# ---------------------------------------------------------------------------
# 值对象
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Principal:
    """已认证主体（一次请求内的身份快照）。"""

    user_id: int
    tenant_id: int
    username: str
    display_name: str
    role: UserRole
    tenant_slug: str
    tenant_name: str
    plan_code: str
    plan_expires_at: datetime | None
    session_id: int
    csrf_token: str
    must_change_password: bool
    avatar: str = ""
    email: str = ""
    phone: str = ""

    def has_role(self, minimum: UserRole) -> bool:
        return ROLE_RANK[self.role] >= ROLE_RANK[minimum]

    def as_dict(self) -> dict[str, Any]:
        return {
            "user_id": self.user_id,
            "tenant_id": self.tenant_id,
            "username": self.username,
            "display_name": self.display_name,
            "avatar": self.avatar,
            "email": self.email,
            "phone": self.phone,
            "role": self.role.value,
            "tenant": {
                "id": self.tenant_id,
                "slug": self.tenant_slug,
                "name": self.tenant_name,
                "plan_code": self.plan_code,
                "plan_expires_at": (
                    self.plan_expires_at.isoformat() + "Z" if self.plan_expires_at else None
                ),
            },
            "csrf_token": self.csrf_token,
            "must_change_password": self.must_change_password,
        }


@dataclass(frozen=True, slots=True)
class LoginResult:
    """登录成功后的会话材料（明文令牌只在此刻返回一次）。"""

    principal: Principal
    session_token: str
    expires_at: datetime


# ---------------------------------------------------------------------------
# 账号服务
# ---------------------------------------------------------------------------


class AccountService:
    """租户成员、认证与会话管理的唯一入口。"""

    def __init__(
        self,
        *,
        settings: Settings,
        database: Database,
        clock: Callable[[], datetime] = utcnow,
        monotonic_clock: Callable[[], float] | None = None,
        verification: VerificationService | None = None,
        test_mode: ServiceModeService | None = None,
    ) -> None:
        self._settings = settings
        self._database = database
        self._clock = clock
        self._limiter = TokenBucketRateLimiter(
            rate_per_minute=settings.auth.login_rate_per_minute,
            burst=settings.auth.login_burst,
            **({"clock": monotonic_clock} if monotonic_clock is not None else {}),
        )
        # 找回密码的验证码服务（默认演示模式，可注入真实发送渠道）。
        # 测试模式关闭时 stub 会被强制提升为 strict（见 VerificationService.stub）。
        self._verification = verification or VerificationService(
            settings=settings,
            clock=monotonic_clock or time.monotonic,
            test_mode_enabled=(test_mode.is_enabled if test_mode is not None else None),
        )

    @property
    def verification(self) -> VerificationService:
        """暴露验证码服务，供 API 层请求/校验验证码。"""
        return self._verification

    # -- 租户 -------------------------------------------------------------

    def ensure_default_tenant(self) -> dict[str, Any]:
        """幂等地确保默认租户存在（启动期调用）。"""
        return self.ensure_tenant(
            DEFAULT_TENANT_SLUG,
            DEFAULT_TENANT_NAME,
            plan_code="internal",
            allow_reserved=True,
        )

    def ensure_tenant(
        self,
        slug: str,
        name: str,
        *,
        plan_code: str = "free",
        allow_reserved: bool = True,
    ) -> dict[str, Any]:
        """幂等地确保某个租户存在（平台租户、默认租户共用）。

        :param allow_reserved: 内部创建默认租户/平台租户时允许保留字；
            企业自助注册走 :meth:`register_tenant`，不经过这里。
        """
        normalized = normalize_tenant_slug(slug, allow_reserved=allow_reserved)
        with self._database.session_scope() as session:
            tenant = session.scalars(select(Tenant).where(Tenant.slug == normalized)).first()
            if tenant is None:
                tenant = Tenant(
                    slug=normalized,
                    name=(name or normalized).strip()[:128],
                    status=TenantStatus.ACTIVE,
                    plan_code=plan_code,
                )
                session.add(tenant)
                session.flush()
                log_event(logger, 20, "已创建租户", tenant=tenant.slug, plan=plan_code)
            return _tenant_snapshot(tenant)

    def ensure_platform_admin(
        self,
        username: str,
        password: str,
        *,
        tenant_slug: str,
        tenant_name: str,
    ) -> dict[str, Any] | None:
        """幂等地创建平台租户的首个 owner。

        只在平台租户**没有任何账号**时创建；已有账号则原样返回 ``None``，
        绝不覆盖现有管理员（否则每次重启都会重置口令，等于后门）。
        """
        tenant = self.ensure_tenant(
            tenant_slug,
            tenant_name,
            plan_code="internal",
            allow_reserved=True,
        )
        with self._database.session_scope() as session:
            existing = session.scalar(
                select(func.count()).select_from(User).where(User.tenant_id == int(tenant["id"]))
            )
        if existing:
            return None
        try:
            user = self.create_user(
                tenant_id=int(tenant["id"]),
                username=username,
                password=password,
                role=UserRole.OWNER,
                display_name=username,
                allow_weak_password=True,
            )
        except ConflictError:
            # 并发启动时另一个进程已创建，视为成功。
            return None
        log_event(logger, 30, "已创建平台初始管理员", username=user["username"])
        return user

    def ensure_platform_full_access(self, tenant_slug: str) -> int:
        """把平台租户内的所有账号提升为 ``OWNER``。

        为什么平台普通账号也拥有最高权限
        --------------------------------
        ``/root/`` 是内部运营控制台，不是面向客户的多租户产品；运维同学
        使用同一个控制台时不应再区分「只读分析员」与「所有者」。这里在启动
        时幂等提升，保证历史 ANALYST 账号在新版本也会获得套餐、租户与公告
        的完整操作权限。企业租户不受影响。
        """
        with self._database.session_scope() as session:
            tenant = session.scalars(select(Tenant).where(Tenant.slug == tenant_slug)).first()
            if tenant is None:
                return 0
            result = session.execute(
                update(User)
                .where(User.tenant_id == tenant.id, User.role != UserRole.OWNER)
                .values(role=UserRole.OWNER)
            )
            promoted = int(result.rowcount or 0)
        if promoted:
            log_event(logger, 20, "平台账号已提升为所有者", count=promoted)
        return promoted

    def default_tenant(self) -> dict[str, Any]:
        """读取默认租户；不存在时自动创建（兼容直接调用服务的测试）。"""
        return self.ensure_default_tenant()

    def tenant_snapshot(self, tenant_id: int) -> dict[str, Any]:
        with self._database.session_scope() as session:
            tenant = session.get(Tenant, tenant_id)
            if tenant is None:
                raise NotFoundError("租户不存在")
            return _tenant_snapshot(tenant)

    def setup_required(self) -> bool:
        """默认租户是否还没有任何账号（决定前端是否展示「初始化」）。"""
        with self._database.session_scope() as session:
            tenant = session.scalars(
                select(Tenant).where(Tenant.slug == DEFAULT_TENANT_SLUG)
            ).first()
            if tenant is None:
                return True
            count = session.scalar(
                select(func.count()).select_from(User).where(User.tenant_id == tenant.id)
            )
            return not bool(count)

    # -- 注册与账号创建 ---------------------------------------------------

    def bootstrap_owner(
        self,
        username: str,
        password: str,
        *,
        tenant_name: str = "",
    ) -> dict[str, Any]:
        """首次初始化：创建默认租户的 owner。

        只允许在「默认租户没有任何账号」时执行一次；否则任何能访问接口的人
        都能再造一个 owner（典型的初始化接口被重复利用漏洞）。
        """
        tenant = self.ensure_default_tenant()
        if not self.setup_required():
            raise ConflictError("系统已完成初始化，请直接登录")

        user = self.create_user(
            tenant_id=int(tenant["id"]),
            username=username,
            password=password,
            role=UserRole.OWNER,
            display_name=username,
        )
        if tenant_name.strip() and tenant["name"] == DEFAULT_TENANT_NAME:
            self.rename_tenant(int(tenant["id"]), tenant_name.strip())
        log_event(logger, 20, "已完成首次初始化", tenant=tenant["slug"], username=user["username"])
        return user

    def register_tenant(
        self,
        *,
        slug: str,
        name: str,
        username: str,
        password: str,
        email: str = "",
        email_code: str = "",
        phone: str = "",
        phone_code: str = "",
        invite_code: str = "",
        client_hash: str = "",
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """自助注册：创建租户与 owner。

        安全约束
        --------
        * 受 ``auth.allow_registration`` 总开关控制；
        * 若配置了 ``auth.registration_invite_code``，必须携带且常量时间比对一致；
        * 按客户端指纹限流，防止脚本批量建租户；
        * 邮箱与手机号都必须通过验证码校验，且全局唯一（登录可直接用它们）；
        * ``stub`` 演示模式下验证码内容不校验，只校验联系方式格式。
        """
        if not self._settings.auth.allow_registration:
            raise ForbiddenError("当前部署未开放自助注册")
        if client_hash:
            self._limiter.check(f"register:{client_hash}")
        expected_invite = self._settings.auth.registration_invite_code.strip()
        if expected_invite and not hmac.compare_digest(
            (invite_code or "").strip(), expected_invite
        ):
            raise ForbiddenError("注册邀请码不正确")

        normalized_slug = normalize_tenant_slug(slug)
        if not name.strip():
            raise InputError("组织名称不能为空")
        self._validate_password(password, username)

        normalized_email = normalize_target(parse_channel("email"), email)
        normalized_phone = normalize_target(parse_channel("phone"), phone)
        if not (email_code or "").strip() or not self._verification.verify_code(
            "email", normalized_email, email_code
        ):
            raise InputError("邮箱验证码不正确或已过期")
        if not (phone_code or "").strip() or not self._verification.verify_code(
            "phone", normalized_phone, phone_code
        ):
            raise InputError("手机号验证码不正确或已过期")

        with self._database.session_scope() as session:
            exists = session.scalars(select(Tenant).where(Tenant.slug == normalized_slug)).first()
            if exists is not None:
                raise ConflictError("该组织标识已被使用")
            _ensure_contact_available(
                session,
                email=normalized_email,
                phone=normalized_phone,
                platform=False,
                platform_slug=self._settings.platform.tenant_slug,
            )
            tenant = Tenant(
                slug=normalized_slug,
                name=name.strip()[:128],
                status=TenantStatus.ACTIVE,
                # 免费版是真实存在的套餐代码；测试权益由 grant_trial 另建订阅，
                # 不再把 "trial" 写进 tenants.plan_code（否则试用到期后会留下
                # 一个无法解析的套餐代码）。
                plan_code="free",
            )
            session.add(tenant)
            session.flush()
            user = User(
                tenant_id=tenant.id,
                username=normalize_username(username),
                display_name=username.strip()[:64],
                email=normalized_email,
                phone=normalized_phone,
                password_hash=hash_password(password),
                role=UserRole.OWNER,
                status=UserStatus.ACTIVE,
                password_changed_at=self._clock(),
            )
            session.add(user)
            session.flush()
            tenant_snapshot = _tenant_snapshot(tenant)
            user_snapshot = _user_snapshot(user)
        log_event(
            logger, 20, "新租户已注册", tenant=normalized_slug, username=user_snapshot["username"]
        )
        return tenant_snapshot, user_snapshot

    def create_user(
        self,
        *,
        tenant_id: int,
        username: str,
        password: str,
        role: UserRole = UserRole.ANALYST,
        display_name: str = "",
        email: str = "",
        phone: str = "",
        must_change_password: bool = False,
        allow_weak_password: bool = False,
    ) -> dict[str, Any]:
        """在指定租户下创建账号。

        :param allow_weak_password: 仅供平台初始管理员使用：允许 ``123456``
            这类部署默认口令通过策略校验。普通注册/成员创建一律保持严格校验。
        """
        normalized = normalize_username(username)
        if allow_weak_password:
            if not password:
                raise InputError("密码不能为空")
            if len(password) > 128:
                raise InputError("密码不能超过 128 个字符")
        else:
            self._validate_password(password, normalized)
        normalized_email = normalize_target(parse_channel("email"), email) if email.strip() else ""
        normalized_phone = normalize_target(parse_channel("phone"), phone) if phone.strip() else ""

        with self._database.session_scope() as session:
            tenant = session.get(Tenant, tenant_id)
            if tenant is None:
                raise NotFoundError("租户不存在")
            duplicate = session.scalars(
                select(User).where(User.tenant_id == tenant_id, User.username == normalized)
            ).first()
            if duplicate is not None:
                raise ConflictError("账号已被注册")
            _ensure_contact_available(
                session,
                email=normalized_email,
                phone=normalized_phone,
                platform=tenant.slug == self._settings.platform.tenant_slug,
                platform_slug=self._settings.platform.tenant_slug,
            )
            user = User(
                tenant_id=tenant_id,
                username=normalized,
                display_name=(display_name or username).strip()[:64],
                email=normalized_email,
                phone=normalized_phone,
                password_hash=hash_password(password),
                role=role,
                status=UserStatus.ACTIVE,
                password_changed_at=self._clock(),
                must_change_password=must_change_password,
            )
            session.add(user)
            session.flush()
            return _user_snapshot(user)

    # -- 认证 -------------------------------------------------------------

    def check_action_rate(self, client_hash: str, action: str) -> None:
        """按客户端指纹限制某个敏感动作的频率（注册/恢复等）。"""
        if client_hash:
            self._limiter.check(f"{action}:{client_hash}")

    def authenticate(
        self,
        username: str,
        password: str,
        *,
        tenant_slug: str = "",
        client_hash: str = "",
    ) -> LoginResult:
        """校验账号密码并签发会话。

        失败语义
        --------
        * 账号不存在 / 密码错误 / 账号停用 → 统一的 :class:`AuthenticationError`；
        * 连续失败达到阈值 → :class:`AccountLockedError`（带剩余秒数）；
        * 登录过于频繁 → :class:`RateLimitedError`（由限流器给出）。
        """
        if not self._settings.auth.enabled:
            raise ForbiddenError("账号体系未启用")
        if client_hash:
            self._limiter.check(f"login:{client_hash}")

        slug = (tenant_slug or "").strip().lower()
        now = self._clock()

        # 第一阶段：只读。校验失败时不能把「失败计数 +1」写进同一个事务 ——
        # 异常会让事务回滚，锁定永远不生效（这是一个真实踩过的坑）。
        with self._database.session_scope() as session:
            user = _resolve_login_user(
                session,
                username,
                slug,
                platform_slug=self._settings.platform.tenant_slug,
            )
            tenant = session.get(Tenant, user.tenant_id) if user is not None else None
            if user is None or tenant is None:
                # 等时比较：让「账号不存在」与「密码错误」耗时接近，减少枚举信号。
                verify_password(password, _dummy_hash())
                raise AuthenticationError("账号或密码不正确")

            user_id = user.id
            password_hash = user.password_hash
            user_status = user.status
            tenant_status = tenant.status
            locked_until = user.locked_until

        if locked_until is not None and locked_until > now:
            remaining = max(1, int((locked_until - now).total_seconds()))
            raise AccountLockedError("账号已临时锁定", detail={"retry_after_seconds": remaining})

        if not verify_password(password, password_hash):
            self._record_failure(user_id, now)
            raise AuthenticationError("账号或密码不正确")

        if user_status is not UserStatus.ACTIVE:
            raise AuthenticationError("账号或密码不正确")
        if tenant_status is not TenantStatus.ACTIVE:
            raise TenantSuspendedError("所属组织已停用")

        # 第二阶段：写。到这里密码已确认，才允许重置计数、签发会话。
        with self._database.session_scope() as session:
            user = session.get(User, user_id)
            if user is None:
                raise AuthenticationError("账号或密码不正确")
            tenant = session.get(Tenant, user.tenant_id)
            if tenant is None:
                raise AuthenticationError("账号或密码不正确")

            # 密码参数升级：登录成功且哈希偏弱时静默重算，不打扰用户。
            if password_needs_rehash(user.password_hash):
                user.password_hash = hash_password(password)

            user.failed_login_count = 0
            user.locked_until = None
            user.last_login_at = now

            session_limit = tenant.max_sessions or self._settings.auth.max_sessions_per_user
            token, auth_session = self._issue_session(
                session, user, client_hash, now, session_limit
            )
            session.flush()

            principal = Principal(
                user_id=user.id,
                tenant_id=tenant.id,
                username=user.username,
                display_name=user.display_name,
                role=user.role,
                tenant_slug=tenant.slug,
                tenant_name=tenant.name,
                plan_code=tenant.plan_code,
                plan_expires_at=tenant.plan_expires_at,
                session_id=auth_session.id,
                csrf_token=auth_session.csrf_token,
                must_change_password=user.must_change_password,
                avatar=user.avatar or "",
                email=user.email,
                phone=user.phone or "",
            )
            return LoginResult(
                principal=principal,
                session_token=token,
                expires_at=auth_session.expires_at,
            )

    def _record_failure(self, user_id: int, now: datetime) -> None:
        """在独立事务里累计失败次数，达到阈值即锁定。

        必须独立事务：登录失败会向调用方抛异常，若与认证读取共用事务，
        计数会被回滚，锁定形同虚设。
        """
        with self._database.session_scope() as session:
            user = session.get(User, user_id)
            if user is None:
                return
            user.failed_login_count = int(user.failed_login_count or 0) + 1
            if user.failed_login_count >= self._settings.auth.max_failed_attempts:
                user.locked_until = now + timedelta(seconds=self._settings.auth.lockout_seconds)
                log_event(
                    logger,
                    30,
                    "账号因连续登录失败被锁定",
                    username=user.username,
                    tenant_id=user.tenant_id,
                )

    def _issue_session(
        self,
        session: Any,
        user: User,
        client_hash: str,
        now: datetime,
        session_limit: int,
    ) -> tuple[str, AuthSession]:
        """签发新会话，并保证「单账号同时在线数」不超过上限。"""
        token = secrets.token_urlsafe(32)
        auth_session = AuthSession(
            token_hash=_token_hash(token),
            csrf_token=secrets.token_urlsafe(32),
            user_id=user.id,
            tenant_id=user.tenant_id,
            client_hash=client_hash[:64],
            expires_at=now + timedelta(seconds=self._settings.auth.session_ttl_seconds),
            last_seen_at=now,
        )
        session.add(auth_session)
        session.flush()

        # 撤销超出上限的旧会话：保留最近签发的 ``session_limit - 1`` 个。
        active = list(
            session.scalars(
                select(AuthSession)
                .where(
                    AuthSession.user_id == user.id,
                    AuthSession.revoked_at.is_(None),
                    AuthSession.id != auth_session.id,
                )
                .order_by(AuthSession.created_at.desc(), AuthSession.id.desc())
            )
        )
        keep = max(0, session_limit - 1)
        for stale in active[keep:]:
            stale.revoked_at = now
        return token, auth_session

    # -- 会话 -------------------------------------------------------------

    def resolve_session(self, token: str, *, touch: bool = True) -> Principal | None:
        """把会话令牌换成主体；无效、过期、空闲超时一律返回 ``None``。

        租户被停用时抛 :class:`TenantSuspendedError`：这不是「没登录」，
        而是「登录了但不允许继续」，必须让用户看到明确原因。
        """
        if not token:
            return None
        now = self._clock()
        with self._database.session_scope() as session:
            auth_session = session.scalars(
                select(AuthSession).where(AuthSession.token_hash == _token_hash(token))
            ).first()
            if auth_session is None or auth_session.revoked_at is not None:
                return None
            if auth_session.expires_at <= now:
                auth_session.revoked_at = now
                return None
            if (now - auth_session.last_seen_at).total_seconds() > (
                self._settings.auth.session_idle_seconds
            ):
                auth_session.revoked_at = now
                return None

            user = session.get(User, auth_session.user_id)
            tenant = session.get(Tenant, auth_session.tenant_id)
            if user is None or tenant is None or user.status is not UserStatus.ACTIVE:
                auth_session.revoked_at = now
                return None
            if tenant.status is not TenantStatus.ACTIVE:
                raise TenantSuspendedError("所属组织已停用")

            # 低频回写：每个请求都写 last_seen_at 会把 SQLite 变成写热点。
            if touch and (now - auth_session.last_seen_at).total_seconds() >= 60:
                auth_session.last_seen_at = now
                session.flush()

            return Principal(
                user_id=user.id,
                tenant_id=tenant.id,
                username=user.username,
                display_name=user.display_name,
                role=user.role,
                tenant_slug=tenant.slug,
                tenant_name=tenant.name,
                plan_code=tenant.plan_code,
                plan_expires_at=tenant.plan_expires_at,
                session_id=auth_session.id,
                csrf_token=auth_session.csrf_token,
                must_change_password=user.must_change_password,
                avatar=user.avatar or "",
                email=user.email,
                phone=user.phone or "",
            )

    def revoke_session(self, token: str) -> bool:
        """撤销单个会话（登出）。"""
        if not token:
            return False
        now = self._clock()
        with self._database.session_scope() as session:
            auth_session = session.scalars(
                select(AuthSession).where(AuthSession.token_hash == _token_hash(token))
            ).first()
            if auth_session is None or auth_session.revoked_at is not None:
                return False
            auth_session.revoked_at = now
            return True

    def revoke_other_sessions(self, user_id: int, *, keep_session_id: int) -> int:
        """撤销除当前会话外的全部会话（改密后强制其他设备下线）。"""
        now = self._clock()
        with self._database.session_scope() as session:
            result = session.execute(
                update(AuthSession)
                .where(
                    AuthSession.user_id == user_id,
                    AuthSession.id != keep_session_id,
                    AuthSession.revoked_at.is_(None),
                )
                .values(revoked_at=now)
            )
            return int(result.rowcount or 0)

    # -- 成员管理 ---------------------------------------------------------

    def list_users(self, tenant_id: int) -> list[dict[str, Any]]:
        """列出某租户的成员（不含任何密码材料）。"""
        with self._database.session_scope() as session:
            users = list(
                session.scalars(
                    select(User).where(User.tenant_id == tenant_id).order_by(User.id.asc())
                )
            )
            return [_user_snapshot(user) for user in users]

    def update_user(
        self,
        actor: Principal,
        user_id: int,
        *,
        role: UserRole | None = None,
        status: UserStatus | None = None,
        display_name: str | None = None,
        email: str | None = None,
        new_password: str | None = None,
    ) -> dict[str, Any]:
        """管理员修改成员。

        权限与安全约束
        --------------
        * 只能操作本租户成员；
        * ``ADMIN`` 不能授予或剥夺 ``ADMIN`` / ``OWNER``（防止横向提权）；
        * 不能停用或降级自己（避免把自己锁在门外）；
        * 不能移除最后一个 ``OWNER``（否则组织永远失去最高权限）。
        """
        if not actor.has_role(UserRole.ADMIN):
            raise ForbiddenError("需要管理员权限")

        with self._database.session_scope() as session:
            user = session.get(User, user_id)
            if user is None or user.tenant_id != actor.tenant_id:
                raise NotFoundError("成员不存在")

            if user.id == actor.user_id and (
                (status is not None and status is not UserStatus.ACTIVE)
                or (role is not None and role is not actor.role)
            ):
                raise ForbiddenError("不能停用或降级当前登录账号")

            if role is not None:
                if not actor.has_role(UserRole.OWNER) and (
                    role in {UserRole.OWNER, UserRole.ADMIN}
                    or user.role in {UserRole.OWNER, UserRole.ADMIN}
                ):
                    raise ForbiddenError("只有所有者可以调整管理员与所有者角色")
                if user.role is UserRole.OWNER and role is not UserRole.OWNER:
                    self._ensure_not_last_owner(session, user)
                user.role = role

            if status is not None:
                if user.role is UserRole.OWNER and status is not UserStatus.ACTIVE:
                    self._ensure_not_last_owner(session, user)
                user.status = status

            if display_name is not None:
                user.display_name = display_name.strip()[:64]
            if email is not None:
                new_email = normalize_target(parse_channel("email"), email) if email.strip() else ""
                _ensure_contact_available(
                    session,
                    email=new_email,
                    phone="",
                    exclude_user_id=user.id,
                    platform=actor.tenant_slug == self._settings.platform.tenant_slug,
                    platform_slug=self._settings.platform.tenant_slug,
                )
                user.email = new_email

            if new_password is not None:
                self._validate_password(new_password, user.username)
                user.password_hash = hash_password(new_password)
                user.must_change_password = True
                user.password_changed_at = self._clock()
                user.failed_login_count = 0
                user.locked_until = None
                # 重置密码后必须让所有旧会话立即失效。
                session.execute(
                    update(AuthSession)
                    .where(
                        AuthSession.user_id == user.id,
                        AuthSession.revoked_at.is_(None),
                    )
                    .values(revoked_at=self._clock())
                )

            session.flush()
            return _user_snapshot(user)

    def _ensure_not_last_owner(self, session: Any, user: User) -> None:
        count = session.scalar(
            select(func.count())
            .select_from(User)
            .where(
                User.tenant_id == user.tenant_id,
                User.role == UserRole.OWNER,
                User.status == UserStatus.ACTIVE,
            )
        )
        if int(count or 0) <= 1:
            raise ConflictError("组织至少需要保留一个可用的所有者")

    def change_password(
        self,
        principal: Principal,
        current_password: str,
        new_password: str,
    ) -> None:
        """成员自助改密：校验旧密码，成功后其他设备立即下线。"""
        with self._database.session_scope() as session:
            user = session.get(User, principal.user_id)
            if user is None:
                raise AuthenticationError("账号不存在")
            if not verify_password(current_password, user.password_hash):
                raise AuthenticationError("当前密码不正确")
            self._validate_password(new_password, user.username)
            if verify_password(new_password, user.password_hash):
                raise InputError("新密码不能与当前密码相同")

            user.password_hash = hash_password(new_password)
            user.password_changed_at = self._clock()
            user.must_change_password = False
            session.execute(
                update(AuthSession)
                .where(
                    AuthSession.user_id == user.id,
                    AuthSession.id != principal.session_id,
                    AuthSession.revoked_at.is_(None),
                )
                .values(revoked_at=self._clock())
            )

    def recover_password(
        self,
        username: str,
        new_password: str,
        *,
        channel: str,
        target: str,
        code: str,
        tenant_slug: str = "",
        client_hash: str = "",
    ) -> dict[str, Any]:
        """通过邮箱/手机验证码重置密码。

        当前默认 ``stub`` 模式：验证码内容不校验（便于尚未接入邮件/短信时联调）；
        ``strict`` 模式会校验验证码、过期时间，并要求目标与账号资料一致。
        无论哪种模式，失败都返回同一个 ``AuthenticationError``，不泄露账号是否存在。
        """
        if client_hash:
            self._limiter.check(f"recover:{client_hash}")
        if not self._verification.verify_code(channel, target, code):
            raise AuthenticationError("验证码不正确或已过期")

        slug = (tenant_slug or "").strip().lower()
        now = self._clock()

        with self._database.session_scope() as session:
            user = _resolve_login_user(
                session,
                username,
                slug,
                platform_slug=self._settings.platform.tenant_slug,
            )
            tenant = session.get(Tenant, user.tenant_id) if user is not None else None
            if user is None or tenant is None:
                raise AuthenticationError("账号或验证信息不正确")
            if user.status is not UserStatus.ACTIVE or tenant.status is not TenantStatus.ACTIVE:
                raise AuthenticationError("账号或验证信息不正确")

            # strict 模式必须证明「能访问账号绑定的邮箱/手机」，否则等同于任意重置。
            if not self._verification.stub:
                normalized = normalize_target(parse_channel(channel), target)
                bound = {
                    "email": (user.email or "").strip().lower(),
                    "phone": re.sub(r"[^\d]", "", user.phone or ""),
                }
                if not bound.get(channel) or not hmac.compare_digest(bound[channel], normalized):
                    raise AuthenticationError("账号或验证信息不正确")

            self._validate_password(new_password, user.username)
            user.password_hash = hash_password(new_password)
            user.password_changed_at = now
            user.must_change_password = False
            user.failed_login_count = 0
            user.locked_until = None
            session.execute(
                update(AuthSession)
                .where(AuthSession.user_id == user.id, AuthSession.revoked_at.is_(None))
                .values(revoked_at=now)
            )
            snapshot = _user_snapshot(user)
            log_event(
                logger,
                30,
                "账号已通过验证码重置密码",
                username=user.username,
                channel=channel,
            )
            return snapshot

    def delete_account(self, principal: Principal, password: str) -> dict[str, Any]:
        """注销当前账号。

        安全约束
        --------
        * 必须再次输入密码，避免会话被借用时一键删号；
        * 租户最后一个 ``OWNER`` 不能直接注销，必须先转让所有权；
        * 会话记录随账号删除，已登录的其他设备立即失效。
        """
        with self._database.session_scope() as session:
            user = session.get(User, principal.user_id)
            if user is None:
                raise AuthenticationError("账号不存在")
            if not verify_password(password, user.password_hash):
                raise InputError("密码不正确")
            if user.role is UserRole.OWNER:
                owners = int(
                    session.scalar(
                        select(func.count())
                        .select_from(User)
                        .where(
                            User.tenant_id == user.tenant_id,
                            User.role == UserRole.OWNER,
                            User.status == UserStatus.ACTIVE,
                        )
                    )
                    or 0
                )
                if owners <= 1:
                    raise ForbiddenError("请先转让组织所有者，再注销账号")
            now = self._clock()
            session.execute(
                update(AuthSession)
                .where(AuthSession.user_id == user.id, AuthSession.revoked_at.is_(None))
                .values(revoked_at=now)
            )
            username = user.username
            session.delete(user)
            session.flush()
        log_event(logger, 30, "账号已注销", username=username, tenant_id=principal.tenant_id)
        return {"deleted": True, "username": username}

    def update_profile(
        self,
        principal: Principal,
        *,
        display_name: str | None = None,
        avatar: str | None = None,
        email: str | None = None,
        email_code: str = "",
        phone: str | None = None,
        phone_code: str = "",
        organization_name: str | None = None,
    ) -> dict[str, Any]:
        """修改个人资料（昵称/头像/邮箱/手机）与组织名称。

        * 昵称（``display_name``）与登录用户名分离，可自由修改；
        * 修改邮箱/手机号必须携带发送到新目标的验证码，并保证全局唯一；
        * 组织名称只有 ``OWNER`` 能改，避免普通成员改掉整个企业的展示名；
        * 头像只接受受限体积的 PNG/JPEG/WEBP data URL。
        """
        with self._database.session_scope() as session:
            user = session.get(User, principal.user_id)
            tenant = session.get(Tenant, principal.tenant_id)
            if user is None or tenant is None:
                raise AuthenticationError("账号不存在")

            if display_name is not None:
                nickname = display_name.strip()[:64]
                user.display_name = nickname or user.username
            if avatar is not None:
                user.avatar = validate_avatar(avatar)
            if email is not None:
                new_email = normalize_target(parse_channel("email"), email) if email.strip() else ""
                old_email = (user.email or "").strip().lower()
                if new_email != old_email:
                    if not new_email:
                        raise InputError("邮箱不能为空")
                    if not (email_code or "").strip() or not self._verification.verify_code(
                        "email", new_email, email_code
                    ):
                        raise InputError("邮箱验证码不正确或已过期")
                    _ensure_contact_available(
                        session,
                        email=new_email,
                        phone="",
                        exclude_user_id=user.id,
                        platform=principal.tenant_slug == self._settings.platform.tenant_slug,
                        platform_slug=self._settings.platform.tenant_slug,
                    )
                    user.email = new_email
            if phone is not None:
                new_phone = normalize_target(parse_channel("phone"), phone) if phone.strip() else ""
                old_phone = re.sub(r"[^\d]", "", user.phone or "")
                if new_phone != old_phone:
                    if not new_phone:
                        raise InputError("手机号不能为空")
                    if not (phone_code or "").strip() or not self._verification.verify_code(
                        "phone", new_phone, phone_code
                    ):
                        raise InputError("手机号验证码不正确或已过期")
                    _ensure_contact_available(
                        session,
                        email="",
                        phone=new_phone,
                        exclude_user_id=user.id,
                        platform=principal.tenant_slug == self._settings.platform.tenant_slug,
                        platform_slug=self._settings.platform.tenant_slug,
                    )
                    user.phone = new_phone
            if organization_name is not None:
                if not principal.has_role(UserRole.OWNER):
                    raise ForbiddenError("只有组织所有者可以修改组织信息")
                if not organization_name.strip():
                    raise InputError("组织名称不能为空")
                tenant.name = organization_name.strip()[:128]

            session.flush()
            updated = principal.as_dict()
            updated.update(
                {
                    "display_name": user.display_name,
                    "avatar": user.avatar or "",
                    "email": user.email,
                    "phone": user.phone or "",
                    "tenant": {
                        **updated["tenant"],
                        "name": tenant.name,
                    },
                }
            )
            return updated

    def rename_tenant(self, tenant_id: int, name: str) -> dict[str, Any]:
        with self._database.session_scope() as session:
            tenant = session.get(Tenant, tenant_id)
            if tenant is None:
                raise NotFoundError("租户不存在")
            tenant.name = name.strip()[:128]
            return _tenant_snapshot(tenant)

    # -- 密码策略 ---------------------------------------------------------

    def validate_password(self, password: str, username: str) -> None:
        """公开的密码策略校验（平台建号/重置口令时复用同一套规则）。"""
        self._validate_password(password, username)

    def _validate_password(self, password: str, username: str) -> None:
        """密码策略：长度、与用户名相关性、常见弱口令。"""
        minimum = self._settings.auth.password_min_length
        if len(password) < minimum:
            raise InputError(f"密码至少需要 {minimum} 个字符")
        if len(password) > 128:
            raise InputError("密码不能超过 128 个字符")
        lowered = password.lower()
        normalized_user = normalize_username_or_empty(username)
        if normalized_user and normalized_user in lowered:
            raise InputError("密码不能包含用户名")
        if any(marker in lowered for marker in _WEAK_PASSWORD_MARKERS):
            raise InputError("密码包含常见弱口令片段，请更换")


# ---------------------------------------------------------------------------
# 规范化与快照
# ---------------------------------------------------------------------------


def normalize_username(username: str) -> str:
    """规范化并校验用户名。

    :raises InputError: 为空或不符合白名单规则。
    """
    normalized = (username or "").strip().lower()
    if not _USERNAME_PATTERN.match(normalized):
        raise InputError("用户名只能包含小写字母、数字与 . _ -，长度 3–64")
    return normalized


def normalize_username_or_empty(username: str) -> str:
    """宽松规范化（只用于查询，不校验规则）。"""
    return (username or "").strip().lower()


def normalize_tenant_slug(slug: str, *, allow_reserved: bool = False) -> str:
    """规范化租户标识：小写字母/数字/连字符，3–64 且不以连字符开头结尾。

    :param allow_reserved: 仅平台/默认租户的内部创建允许占用保留字；
        企业自助注册必须使用默认值 ``False``。
    """
    normalized = (slug or "").strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,62}[a-z0-9]", normalized):
        raise InputError("组织标识只能包含小写字母、数字与连字符，长度 3–64")
    if not allow_reserved and normalized in RESERVED_TENANT_SLUGS:
        raise InputError("该组织标识为系统保留字，请更换")
    return normalized


def derive_tenant_slug(username: str) -> str:
    """注册未填组织标识时，用用户名派生一个合法 slug。"""
    raw = re.sub(r"[^a-z0-9-]+", "-", (username or "").strip().lower()).strip("-")
    if len(raw) < 3:
        raw = f"{raw}-org".strip("-")
    return raw[:64].strip("-") or "organization"


def _login_keys(identifier: str) -> tuple[str, str, str]:
    """把登录标识拆成用户名、邮箱、手机号三种候选（都可为空）。"""
    raw = (identifier or "").strip()
    username = normalize_username_or_empty(raw)
    email = raw.lower() if "@" in raw else ""
    digits = re.sub(r"[^\d]", "", raw)
    if digits.startswith("86") and len(digits) == 13:
        digits = digits[2:]
    phone = digits if re.fullmatch(r"1[3-9]\d{9}", digits) else ""
    return username, email, phone


def _prefer_user(users: list[User], username: str, email: str, phone: str) -> User | None:
    """同一租户内按「用户名 → 邮箱 → 手机号」优先级取匹配账号。"""
    if username:
        for user in users:
            if user.username == username:
                return user
    if email:
        for user in users:
            if (user.email or "").strip().lower() == email:
                return user
    if phone:
        for user in users:
            if (user.phone or "") == phone:
                return user
    return None


def _resolve_login_user(
    session: Any,
    identifier: str,
    slug: str,
    *,
    platform_slug: str,
) -> User | None:
    """解析登录标识（默认只在 B 端账号空间内查找）。

    未指定组织标识时的顺序：
    1. 默认租户内的同名用户名（兼容单机旧行为）；
    2. B 端账号空间内唯一的邮箱或手机号；
    3. B 端账号空间内唯一的用户名。

    未指定租户时**不会命中平台租户**：企业登录页不能登入 A 端账号，
    反之平台登录会显式传入 ``slug=platform``。同名账号分布在多个企业租户
    且未指定组织时返回 ``None``，由上层统一给出「账号或密码不正确」。
    """
    username, email, phone = _login_keys(identifier)

    if slug:
        tenant = session.scalars(select(Tenant).where(Tenant.slug == slug)).first()
        if tenant is None:
            return None
        users = list(session.scalars(select(User).where(User.tenant_id == tenant.id)).all())
        return _prefer_user(users, username, email, phone)

    default_tenant = session.scalars(
        select(Tenant).where(Tenant.slug == DEFAULT_TENANT_SLUG)
    ).first()
    if default_tenant is not None and username:
        user = session.scalars(
            select(User).where(
                User.tenant_id == default_tenant.id,
                User.username == username,
            )
        ).first()
        if user is not None:
            return user

    if email:
        found = list(
            session.scalars(
                select(User)
                .join(Tenant, User.tenant_id == Tenant.id)
                .where(func.lower(User.email) == email, Tenant.slug != platform_slug)
            ).all()
        )
        if len(found) == 1:
            return found[0]
        if len(found) > 1:
            return None
    if phone:
        found = list(
            session.scalars(
                select(User)
                .join(Tenant, User.tenant_id == Tenant.id)
                .where(User.phone == phone, Tenant.slug != platform_slug)
            ).all()
        )
        if len(found) == 1:
            return found[0]
        if len(found) > 1:
            return None

    if username:
        found = list(
            session.scalars(
                select(User)
                .join(Tenant, User.tenant_id == Tenant.id)
                .where(User.username == username, Tenant.slug != platform_slug)
            ).all()
        )
        if len(found) == 1:
            return found[0]
    return None


def _contact_scope(statement: Any, *, platform: bool, platform_slug: str) -> Any:
    """把联系方式唯一性限定在 A 端或 B 端自己的账号空间内。

    A/B 两套控制台是独立产品：同一个邮箱/手机号允许同时注册平台账号与企业账号，
    但各自空间内必须唯一，否则邮箱登录无法判断归属。
    """
    statement = statement.join(Tenant, User.tenant_id == Tenant.id)
    if platform:
        return statement.where(Tenant.slug == platform_slug)
    return statement.where(Tenant.slug != platform_slug)


def _ensure_contact_available(
    session: Any,
    *,
    email: str,
    phone: str,
    exclude_user_id: int | None = None,
    platform: bool,
    platform_slug: str,
) -> None:
    """邮箱/手机号在同一账号空间内唯一：A 端与 B 端互不影响。"""
    if email:
        statement = _contact_scope(
            select(User.id).where(func.lower(User.email) == email),
            platform=platform,
            platform_slug=platform_slug,
        )
        if exclude_user_id is not None:
            statement = statement.where(User.id != exclude_user_id)
        if session.scalars(statement).first() is not None:
            raise ConflictError("邮箱已被绑定")
    if phone:
        statement = _contact_scope(
            select(User.id).where(User.phone == phone),
            platform=platform,
            platform_slug=platform_slug,
        )
        if exclude_user_id is not None:
            statement = statement.where(User.id != exclude_user_id)
        if session.scalars(statement).first() is not None:
            raise ConflictError("手机号已被绑定")


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _user_snapshot(user: User) -> dict[str, Any]:
    return {
        "id": user.id,
        "tenant_id": user.tenant_id,
        "username": user.username,
        "display_name": user.display_name,
        "email": user.email,
        "phone": user.phone or "",
        "role": user.role.value,
        "status": user.status.value,
        "locked_until": user.locked_until.isoformat() + "Z" if user.locked_until else None,
        "last_login_at": user.last_login_at.isoformat() + "Z" if user.last_login_at else None,
        "must_change_password": user.must_change_password,
        "created_at": user.created_at.isoformat() + "Z",
    }


def _tenant_snapshot(tenant: Tenant) -> dict[str, Any]:
    return {
        "id": tenant.id,
        "slug": tenant.slug,
        "name": tenant.name,
        "status": tenant.status.value,
        "plan_code": tenant.plan_code,
        "plan_expires_at": (
            tenant.plan_expires_at.isoformat() + "Z" if tenant.plan_expires_at else None
        ),
        "max_sessions": tenant.max_sessions,
    }


__all__ = [
    "DEFAULT_TENANT_NAME",
    "DEFAULT_TENANT_SLUG",
    "ROLE_RANK",
    "AccountService",
    "LoginResult",
    "Principal",
    "derive_tenant_slug",
    "hash_password",
    "normalize_tenant_slug",
    "normalize_username",
    "password_needs_rehash",
    "verify_password",
]
