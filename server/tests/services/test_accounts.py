"""账号服务测试：密码派生、锁定、会话、单设备与租户隔离。

全部使用内存 SQLite 与可注入时钟，不访问网络、不 ``sleep``。
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from app.core.config import Settings
from app.core.errors import (
    AccountLockedError,
    AuthenticationError,
    ConflictError,
    ForbiddenError,
    InputError,
    NotFoundError,
    RateLimitedError,
    TenantSuspendedError,
)
from app.db.enums import TenantStatus, UserRole, UserStatus
from app.db.models import AuthSession, Tenant, User
from app.db.session import Database
from app.services.accounts import (
    AccountService,
    hash_password,
    normalize_tenant_slug,
    normalize_username,
    password_needs_rehash,
    verify_password,
)
from app.services.verification import VerificationService

#: 测试统一密码（刻意不包含任何测试用户名，避免撞上「密码不能包含用户名」策略）。
STRONG_PASSWORD = "S3cure-Passw0rd!2026"


class FakeClock:
    """可手动推进的 UTC 时钟。"""

    def __init__(self) -> None:
        self.now = datetime(2026, 1, 1, 8, 0, 0)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)

    def monotonic(self) -> float:
        return self.now.replace(tzinfo=UTC).timestamp()


@pytest.fixture()
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture()
def service(settings: Settings, database: Database, clock: FakeClock) -> AccountService:
    return AccountService(
        settings=settings,
        database=database,
        clock=clock,
        monotonic_clock=clock.monotonic,
    )


@pytest.fixture()
def owner(service: AccountService) -> dict[str, object]:
    service.ensure_default_tenant()
    return service.bootstrap_owner("owner", STRONG_PASSWORD)


# ---------------------------------------------------------------------------
# 密码派生
# ---------------------------------------------------------------------------


def test_password_hash_roundtrip_and_salt_is_random() -> None:
    first = hash_password("S3cure-Passw0rd")
    second = hash_password("S3cure-Passw0rd")

    assert first.startswith("scrypt$")
    assert first != second  # 每次都有独立随机盐
    assert verify_password("S3cure-Passw0rd", first) is True
    assert verify_password("wrong-password", first) is False


def test_verify_password_rejects_malformed_values() -> None:
    assert verify_password("x", "") is False
    assert verify_password("x", "plain-text") is False
    assert verify_password("x", "scrypt$bad$params") is False
    assert verify_password("x", "bcrypt$1$2$3$4$5") is False


def test_password_needs_rehash_detects_weaker_parameters() -> None:
    weaker = hash_password("S3cure-Passw0rd", n=2**13)
    current = hash_password("S3cure-Passw0rd")

    assert password_needs_rehash(weaker) is True
    assert password_needs_rehash(current) is False
    assert password_needs_rehash("not-a-hash") is True


# ---------------------------------------------------------------------------
# 租户与初始化
# ---------------------------------------------------------------------------


def test_default_tenant_is_created_once(service: AccountService) -> None:
    first = service.ensure_default_tenant()
    second = service.ensure_default_tenant()

    assert first["id"] == second["id"]
    assert first["slug"] == "default"
    assert service.setup_required() is True


def test_bootstrap_owner_can_only_run_once(service: AccountService) -> None:
    service.ensure_default_tenant()
    service.bootstrap_owner("owner", STRONG_PASSWORD)

    assert service.setup_required() is False
    with pytest.raises(ConflictError):
        service.bootstrap_owner("another", "An0ther-Passw0rd!2026")


def test_bootstrap_rejects_weak_password(service: AccountService) -> None:
    service.ensure_default_tenant()
    with pytest.raises(InputError):
        service.bootstrap_owner("owner", "short")


def test_username_and_slug_normalization() -> None:
    assert normalize_username("  Owner.User  ") == "owner.user"
    with pytest.raises(InputError):
        normalize_username("ab")
    with pytest.raises(InputError):
        normalize_username("管理员")
    assert normalize_tenant_slug("ACME-Corp") == "acme-corp"
    with pytest.raises(InputError):
        normalize_tenant_slug("-bad-")


# ---------------------------------------------------------------------------
# 登录与会话
# ---------------------------------------------------------------------------


def test_authenticate_issues_hashed_session(service: AccountService, database: Database) -> None:
    service.ensure_default_tenant()
    service.bootstrap_owner("owner", STRONG_PASSWORD)

    result = service.authenticate("owner", STRONG_PASSWORD)

    assert result.principal.username == "owner"
    assert result.principal.role is UserRole.OWNER
    assert result.principal.csrf_token
    assert service.resolve_session(result.session_token) is not None

    with database.session_scope() as session:
        stored = session.query(AuthSession).one()
        assert stored.token_hash != result.session_token
        assert len(stored.token_hash) == 64


def test_authenticate_rejects_wrong_password_with_generic_error(
    service: AccountService, database: Database
) -> None:
    service.ensure_default_tenant()
    service.bootstrap_owner("owner", STRONG_PASSWORD)

    with pytest.raises(AuthenticationError) as excinfo:
        service.authenticate("owner", "wrong-password")
    assert excinfo.value.code.value == "auth_failed"

    with database.session_scope() as session:
        user = session.query(User).filter_by(username="owner").one()
        assert user.failed_login_count == 1
        assert user.locked_until is None


def test_unknown_user_and_unknown_tenant_share_the_same_error(
    service: AccountService,
) -> None:
    service.ensure_default_tenant()
    service.bootstrap_owner("owner", STRONG_PASSWORD)

    with pytest.raises(AuthenticationError):
        service.authenticate("nobody", "whatever")
    with pytest.raises(AuthenticationError):
        service.authenticate("owner", STRONG_PASSWORD, tenant_slug="missing")


def test_account_locks_after_repeated_failures_and_recovers(
    settings: Settings, database: Database, clock: FakeClock
) -> None:
    settings.auth.max_failed_attempts = 3
    service = AccountService(
        settings=settings, database=database, clock=clock, monotonic_clock=clock.monotonic
    )
    service.ensure_default_tenant()
    service.bootstrap_owner("owner", STRONG_PASSWORD)

    for _ in range(3):
        with pytest.raises(AuthenticationError):
            service.authenticate("owner", "wrong-password")

    with pytest.raises(AccountLockedError):
        service.authenticate("owner", STRONG_PASSWORD)

    clock.advance(settings.auth.lockout_seconds + 1)
    result = service.authenticate("owner", STRONG_PASSWORD)
    assert result.principal.username == "owner"


def test_session_expires_and_idle_timeout(service: AccountService, clock: FakeClock) -> None:
    service.ensure_default_tenant()
    service.bootstrap_owner("owner", STRONG_PASSWORD)
    result = service.authenticate("owner", STRONG_PASSWORD)

    clock.advance(60)
    assert service.resolve_session(result.session_token) is not None

    # 空闲超时（默认 2 小时）先于绝对有效期（默认 12 小时）生效。
    clock.advance(7201)
    assert service.resolve_session(result.session_token) is None


def test_only_one_device_can_stay_online(service: AccountService) -> None:
    service.ensure_default_tenant()
    service.bootstrap_owner("owner", STRONG_PASSWORD)

    first = service.authenticate("owner", STRONG_PASSWORD)
    second = service.authenticate("owner", STRONG_PASSWORD)

    assert service.resolve_session(first.session_token) is None
    assert service.resolve_session(second.session_token) is not None


def test_tenant_can_override_session_limit(service: AccountService, database: Database) -> None:
    tenant = service.ensure_default_tenant()
    service.bootstrap_owner("owner", STRONG_PASSWORD)
    with database.session_scope() as session:
        record = session.get(Tenant, tenant["id"])
        assert record is not None
        record.max_sessions = 2

    first = service.authenticate("owner", STRONG_PASSWORD)
    second = service.authenticate("owner", STRONG_PASSWORD)
    assert service.resolve_session(first.session_token) is not None
    assert service.resolve_session(second.session_token) is not None

    third = service.authenticate("owner", STRONG_PASSWORD)
    assert service.resolve_session(first.session_token) is None
    assert service.resolve_session(second.session_token) is not None
    assert service.resolve_session(third.session_token) is not None


def test_revoke_session_is_idempotent(service: AccountService) -> None:
    service.ensure_default_tenant()
    service.bootstrap_owner("owner", STRONG_PASSWORD)
    result = service.authenticate("owner", STRONG_PASSWORD)

    assert service.revoke_session(result.session_token) is True
    assert service.revoke_session(result.session_token) is False
    assert service.resolve_session(result.session_token) is None


def test_disabled_user_and_suspended_tenant_are_rejected(
    service: AccountService, database: Database
) -> None:
    tenant = service.ensure_default_tenant()
    service.bootstrap_owner("owner", STRONG_PASSWORD)
    result = service.authenticate("owner", STRONG_PASSWORD)

    with database.session_scope() as session:
        user = session.query(User).filter_by(username="owner").one()
        user.status = UserStatus.DISABLED
    with pytest.raises(AuthenticationError):
        service.authenticate("owner", STRONG_PASSWORD)
    assert service.resolve_session(result.session_token) is None

    with database.session_scope() as session:
        user = session.query(User).filter_by(username="owner").one()
        user.status = UserStatus.ACTIVE
        record = session.get(Tenant, tenant["id"])
        assert record is not None
        record.status = TenantStatus.SUSPENDED
    with pytest.raises(TenantSuspendedError):
        service.authenticate("owner", STRONG_PASSWORD)


def test_login_is_rate_limited_per_client(
    settings: Settings, database: Database, clock: FakeClock
) -> None:
    settings.auth.login_rate_per_minute = 1
    settings.auth.login_burst = 1
    service = AccountService(
        settings=settings, database=database, clock=clock, monotonic_clock=clock.monotonic
    )
    service.ensure_default_tenant()
    service.bootstrap_owner("owner", STRONG_PASSWORD)

    service.authenticate("owner", STRONG_PASSWORD, client_hash="device-a")
    with pytest.raises(RateLimitedError):
        service.authenticate("owner", STRONG_PASSWORD, client_hash="device-a")

    # 另一个设备不受影响（限流键是客户端指纹，不是全局）。
    assert service.authenticate("owner", STRONG_PASSWORD, client_hash="device-b")


def test_change_password_revokes_other_sessions(
    service: AccountService, database: Database
) -> None:
    tenant = service.ensure_default_tenant()
    service.bootstrap_owner("owner", STRONG_PASSWORD)
    with database.session_scope() as session:
        record = session.get(Tenant, tenant["id"])
        assert record is not None
        record.max_sessions = 2

    first = service.authenticate("owner", STRONG_PASSWORD)
    second = service.authenticate("owner", STRONG_PASSWORD)

    service.change_password(first.principal, STRONG_PASSWORD, "N3w-Passw0rd!2027")

    assert service.resolve_session(second.session_token) is None
    assert service.resolve_session(first.session_token) is not None
    with pytest.raises(AuthenticationError):
        service.authenticate("owner", STRONG_PASSWORD)
    assert service.authenticate("owner", "N3w-Passw0rd!2027").principal.username == "owner"


# ---------------------------------------------------------------------------
# 成员管理
# ---------------------------------------------------------------------------


def test_registration_creates_isolated_tenant(
    settings: Settings, database: Database, clock: FakeClock
) -> None:
    settings.auth.allow_registration = True
    service = AccountService(
        settings=settings, database=database, clock=clock, monotonic_clock=clock.monotonic
    )
    service.ensure_default_tenant()
    service.bootstrap_owner("owner", STRONG_PASSWORD)

    tenant, owner_user = service.register_tenant(
        slug="acme",
        name="Acme 集团",
        username="owner",
        password="An0ther-Passw0rd!2026",
        email="acme-owner@example.com",
        email_code="000000",
        phone="13800138001",
        phone_code="000000",
    )
    assert tenant["slug"] == "acme"
    assert tenant["plan_code"] == "free"  # 测试权益由订阅提供，租户默认值必须是真实套餐
    assert owner_user["role"] == "owner"

    with pytest.raises(ConflictError):
        service.register_tenant(
            slug="acme",
            name="Acme 2",
            username="other",
            password="An0ther-Passw0rd!2026",
            email="other-owner@example.com",
            email_code="000000",
            phone="13800138002",
            phone_code="000000",
        )

    # 同名账号在不同租户下互不影响。
    default_login = service.authenticate("owner", STRONG_PASSWORD)
    acme_login = service.authenticate("owner", "An0ther-Passw0rd!2026", tenant_slug="acme")
    assert default_login.principal.tenant_id != acme_login.principal.tenant_id
    assert acme_login.principal.tenant_slug == "acme"

    # 恢复必须按租户解析：验证码演示模式下任意验证码通过，但仍需正确的租户标识。
    recovered = service.recover_password(
        "owner",
        "R3covered-Passw0rd!2027",
        channel="email",
        target="owner@example.com",
        code="000000",
        tenant_slug="acme",
    )
    assert recovered["username"] == "owner"
    assert (
        service.authenticate(
            "owner", "R3covered-Passw0rd!2027", tenant_slug="acme"
        ).principal.tenant_slug
        == "acme"
    )


def test_registration_requires_valid_contact_codes_in_strict_mode(
    settings: Settings, database: Database, clock: FakeClock
) -> None:
    settings.auth.allow_registration = True
    settings.auth.verification_mode = "strict"
    sent: list[tuple[str, str, str]] = []

    def sender(channel: object, target: str, code: str) -> None:
        sent.append((str(channel), target, code))

    verifier = VerificationService(settings=settings, clock=clock.monotonic, sender=sender)
    service = AccountService(
        settings=settings,
        database=database,
        clock=clock,
        monotonic_clock=clock.monotonic,
        verification=verifier,
    )
    service.ensure_default_tenant()
    verifier.request_code("email", "strict-owner@example.com")
    email_code = sent[-1][2]
    verifier.request_code("phone", "13800138009")
    phone_code = sent[-1][2]

    with pytest.raises(InputError):
        service.register_tenant(
            slug="strict",
            name="Strict",
            username="strictowner",
            password="Str1ct-Passw0rd!2026",
            email="strict-owner@example.com",
            email_code="000000",
            phone="13800138009",
            phone_code=phone_code,
        )

    # 错误验证码只累计尝试次数、不消费；正确验证码仍可完成注册。
    tenant, owner = service.register_tenant(
        slug="strict",
        name="Strict",
        username="strictowner",
        password="Str1ct-Passw0rd!2026",
        email="strict-owner@example.com",
        email_code=email_code,
        phone="13800138009",
        phone_code=phone_code,
    )
    assert tenant["slug"] == "strict"
    assert owner["email"] == "strict-owner@example.com"
    assert owner["phone"] == "13800138009"


def test_login_accepts_email_and_phone_without_tenant(
    settings: Settings, database: Database, clock: FakeClock
) -> None:
    settings.auth.allow_registration = True
    service = AccountService(
        settings=settings, database=database, clock=clock, monotonic_clock=clock.monotonic
    )
    service.ensure_default_tenant()
    service.register_tenant(
        slug="loginacme",
        name="Login Acme",
        username="loginowner",
        password="L0gin-Passw0rd!2026",
        email="login-owner@example.com",
        email_code="000000",
        phone="13900139001",
        phone_code="000000",
    )

    for identifier in ("loginowner", "login-owner@example.com", "13900139001"):
        result = service.authenticate(identifier, "L0gin-Passw0rd!2026")
        assert result.principal.username == "loginowner"
        service.revoke_session(result.session_token)


def test_profile_contact_change_requires_code_and_unique(service: AccountService) -> None:
    service.ensure_default_tenant()
    service.bootstrap_owner("owner", STRONG_PASSWORD)
    owner = service.authenticate("owner", STRONG_PASSWORD).principal

    with pytest.raises(InputError):
        service.update_profile(owner, email="owner@example.com")

    updated = service.update_profile(owner, email="owner@example.com", email_code="000000")
    assert updated["email"] == "owner@example.com"

    # 只改昵称不再要求验证码。
    renamed = service.update_profile(owner, display_name="新昵称")
    assert renamed["display_name"] == "新昵称"

    service.create_user(
        tenant_id=owner.tenant_id,
        username="analyst",
        password="Ana-Passw0rd!2026",
        email="analyst@example.com",
    )
    with pytest.raises(ConflictError):
        service.update_profile(owner, email="analyst@example.com", email_code="000000")


def test_registration_is_forbidden_when_disabled(
    service: AccountService, settings: Settings
) -> None:
    settings.auth.allow_registration = False
    service.ensure_default_tenant()
    with pytest.raises(ForbiddenError):
        service.register_tenant(
            slug="acme", name="Acme", username="owner", password=STRONG_PASSWORD
        )


def test_registration_requires_configured_invite_code(
    settings: Settings, database: Database, clock: FakeClock
) -> None:
    settings.auth.allow_registration = True
    settings.auth.registration_invite_code = "INVITE-2026"
    service = AccountService(
        settings=settings, database=database, clock=clock, monotonic_clock=clock.monotonic
    )
    service.ensure_default_tenant()

    with pytest.raises(ForbiddenError):
        service.register_tenant(
            slug="acme",
            name="Acme",
            username="owner",
            password=STRONG_PASSWORD,
            email="invite-owner@example.com",
            email_code="000000",
            phone="13800138003",
            phone_code="000000",
        )
    tenant, owner = service.register_tenant(
        slug="acme",
        name="Acme",
        username="owner",
        password=STRONG_PASSWORD,
        invite_code="INVITE-2026",
        email="invite-owner@example.com",
        email_code="000000",
        phone="13800138003",
        phone_code="000000",
    )
    assert tenant["slug"] == "acme"
    assert owner["username"] == "owner"


def test_verification_code_resets_password(service: AccountService, database: Database) -> None:
    service.ensure_default_tenant()
    service.bootstrap_owner("owner", STRONG_PASSWORD)
    session = service.authenticate("owner", STRONG_PASSWORD)

    updated = service.recover_password(
        "owner",
        "N3w-Passw0rd!2027",
        channel="email",
        target="owner@example.com",
        code="123456",
    )

    assert updated["username"] == "owner"
    assert service.resolve_session(session.session_token) is None
    with pytest.raises(AuthenticationError):
        service.authenticate("owner", STRONG_PASSWORD)
    assert service.authenticate("owner", "N3w-Passw0rd!2027").principal.username == "owner"


def test_recovery_does_not_leak_account_existence(service: AccountService) -> None:
    service.ensure_default_tenant()
    service.bootstrap_owner("owner", STRONG_PASSWORD)

    with pytest.raises(AuthenticationError):
        service.recover_password(
            "nobody",
            "N3w-Passw0rd!2027",
            channel="email",
            target="nobody@example.com",
            code="000000",
        )


def test_strict_verification_requires_matching_target(
    settings: Settings, database: Database, clock: FakeClock
) -> None:
    settings.auth.verification_mode = "strict"
    sent: list[str] = []

    def sender(_channel: object, _target: str, code: str) -> None:
        sent.append(code)

    verifier = VerificationService(settings=settings, clock=clock.monotonic, sender=sender)
    service = AccountService(
        settings=settings,
        database=database,
        clock=clock,
        monotonic_clock=clock.monotonic,
        verification=verifier,
    )
    service.ensure_default_tenant()
    service.bootstrap_owner("owner", STRONG_PASSWORD)
    owner = service.authenticate("owner", STRONG_PASSWORD).principal

    # 绑定邮箱本身也需要验证码；消费后再重新申请一个用于找回。
    verifier.request_code("email", "owner@example.com")
    service.update_profile(owner, email="owner@example.com", email_code=sent[-1])
    clock.advance(61)

    assert verifier.request_code("email", "owner@example.com")["delivered"] is True
    code = sent[-1]
    with pytest.raises(AuthenticationError):
        service.recover_password(
            "owner",
            "N3w-Passw0rd!2027",
            channel="email",
            target="other@example.com",
            code=code,
        )
    # 目标与账号不符时拒绝；验证码未被消耗，可直接用正确目标重试。
    service.recover_password(
        "owner",
        "N3w-Passw0rd!2027",
        channel="email",
        target="owner@example.com",
        code=code,
    )
    assert service.authenticate("owner", "N3w-Passw0rd!2027").principal.username == "owner"


def test_delete_account_revokes_sessions_and_blocks_last_owner(service: AccountService) -> None:
    tenant = service.ensure_default_tenant()
    service.bootstrap_owner("owner", STRONG_PASSWORD)
    service.create_user(
        tenant_id=int(tenant["id"]),
        username="analyst",
        password="Ana-Passw0rd!2026",
        role=UserRole.ANALYST,
    )
    analyst_login = service.authenticate("analyst", "Ana-Passw0rd!2026")

    deleted = service.delete_account(analyst_login.principal, "Ana-Passw0rd!2026")
    assert deleted["deleted"] is True
    assert service.resolve_session(analyst_login.session_token) is None
    with pytest.raises(AuthenticationError):
        service.authenticate("analyst", "Ana-Passw0rd!2026")

    owner = service.authenticate("owner", STRONG_PASSWORD).principal
    with pytest.raises(InputError):
        service.delete_account(owner, "wrong-password")
    with pytest.raises(ForbiddenError):
        service.delete_account(owner, STRONG_PASSWORD)


def test_avatar_validation() -> None:
    from app.services.accounts import validate_avatar

    assert validate_avatar("") == ""
    png = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB"
    assert validate_avatar(png) == png
    with pytest.raises(InputError):
        validate_avatar("https://evil.example/avatar.png")
    with pytest.raises(InputError):
        validate_avatar("data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=")
    with pytest.raises(InputError):
        validate_avatar("data:image/png;base64,!!!!")


def test_profile_update_and_organization_guard(service: AccountService) -> None:
    service.ensure_default_tenant()
    service.bootstrap_owner("owner", STRONG_PASSWORD)
    owner = service.authenticate("owner", STRONG_PASSWORD).principal

    member = service.create_user(
        tenant_id=owner.tenant_id,
        username="analyst",
        password="Ana-Passw0rd!2026",
        role=UserRole.ANALYST,
    )
    analyst = service.authenticate("analyst", "Ana-Passw0rd!2026").principal

    updated = service.update_profile(
        owner,
        display_name="品牌保护负责人",
        email="owner@example.com",
        email_code="000000",
        organization_name="示例集团",
    )
    assert updated["display_name"] == "品牌保护负责人"
    assert updated["tenant"]["name"] == "示例集团"

    with pytest.raises(ForbiddenError):
        service.update_profile(analyst, organization_name="越权改名")
    assert service.update_user(owner, int(member["id"]), display_name="分析员").get("display_name")


def test_admin_cannot_escalate_or_lock_themselves(service: AccountService) -> None:
    service.ensure_default_tenant()
    service.bootstrap_owner("owner", STRONG_PASSWORD)
    owner = service.authenticate("owner", STRONG_PASSWORD).principal

    member = service.create_user(
        tenant_id=owner.tenant_id,
        username="manager",
        password="Mgr-Passw0rd!2026",
        role=UserRole.ADMIN,
    )
    manager = service.authenticate("manager", "Mgr-Passw0rd!2026").principal

    # 管理员不能把别人提升为管理员/所有者（防横向提权）。
    with pytest.raises(ForbiddenError):
        service.update_user(manager, int(member["id"]), role=UserRole.ADMIN)
    # 也不能停用自己。
    with pytest.raises(ForbiddenError):
        service.update_user(manager, manager.user_id, status=UserStatus.DISABLED)
    # 所有者不能把自己降级（否则组织失去最高权限）。
    with pytest.raises(ForbiddenError):
        service.update_user(owner, owner.user_id, role=UserRole.ADMIN)


def test_reset_password_forces_change_and_revokes_sessions(service: AccountService) -> None:
    service.ensure_default_tenant()
    service.bootstrap_owner("owner", STRONG_PASSWORD)
    owner = service.authenticate("owner", STRONG_PASSWORD).principal

    member = service.create_user(
        tenant_id=owner.tenant_id,
        username="analyst",
        password="Ana-Passw0rd!2026",
        role=UserRole.ANALYST,
    )
    session = service.authenticate("analyst", "Ana-Passw0rd!2026")

    updated = service.update_user(owner, int(member["id"]), new_password="R3set-Passw0rd!2026")

    assert updated["must_change_password"] is True
    assert service.resolve_session(session.session_token) is None
    assert (
        service.authenticate("analyst", "R3set-Passw0rd!2026").principal.must_change_password
        is True
    )


def test_update_user_cannot_touch_another_tenant(service: AccountService) -> None:
    service.ensure_default_tenant()
    service.bootstrap_owner("owner", STRONG_PASSWORD)
    owner = service.authenticate("owner", STRONG_PASSWORD).principal

    with pytest.raises(NotFoundError):
        service.update_user(owner, 9999, display_name="Ghost")
