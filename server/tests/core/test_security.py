"""``app.core.security`` 的单元测试。

重点：常量时间比较、票据不可伪造/不可重放/不可跨场景复用、
限流在注入时钟下确定性、密钥不外泄。
"""

from __future__ import annotations

import pytest
from app.core.config import Settings
from app.core.errors import (
    HumanVerifyRequiredError,
    InputError,
    RateLimitedError,
    SecretUnavailableError,
    TicketInvalidError,
)
from app.core.security import (
    HmacSigner,
    HumanVerifier,
    SecretBox,
    SecurityServices,
    TicketSigner,
    TokenBucketRateLimiter,
    b64url_decode,
    b64url_encode,
    constant_time_contains,
    hash_identifier,
    join_parts,
    mask_secret,
)


class FakeClock:
    def __init__(self, now: float = 1_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


# ---------------------------------------------------------------------------
# 编解码
# ---------------------------------------------------------------------------


def test_b64url_round_trip_and_unpadded() -> None:
    encoded = b64url_encode(b"hello world")
    assert "=" not in encoded
    assert b64url_decode(encoded) == b"hello world"


def test_b64url_decode_rejects_garbage() -> None:
    with pytest.raises(InputError):
        b64url_decode("!!!not-base64!!!")
    with pytest.raises(InputError):
        b64url_decode("")


def test_join_parts_prevents_boundary_collision() -> None:
    assert join_parts("ab", "c") != join_parts("a", "bc")


# ---------------------------------------------------------------------------
# HMAC
# ---------------------------------------------------------------------------


def test_hmac_sign_verify_round_trip() -> None:
    signer = HmacSigner("top-secret")
    signature = signer.sign("payload")
    assert signer.verify("payload", signature) is True
    assert signer.verify("other", signature) is False
    assert signer.verify("payload", "") is False


def test_hmac_keys_do_not_cross_verify() -> None:
    assert HmacSigner("a").verify("x", HmacSigner("b").sign("x")) is False


def test_hmac_sign_parts_avoids_ambiguity() -> None:
    signer = HmacSigner("secret")
    signature = signer.sign_parts("from.example", "to.example")
    assert signer.verify_parts(signature, "from.example", "to.example") is True
    assert signer.verify_parts(signature, "from.example.to") is False


@pytest.mark.parametrize("secret", ["", b""])
def test_hmac_rejects_empty_secret(secret: object) -> None:
    with pytest.raises(InputError):
        HmacSigner(secret)  # type: ignore[arg-type]


def test_hmac_rejects_unknown_algorithm() -> None:
    with pytest.raises(InputError):
        HmacSigner("secret", algorithm="md5")


# ---------------------------------------------------------------------------
# 票据
# ---------------------------------------------------------------------------


@pytest.fixture()
def ticket_clock() -> FakeClock:
    return FakeClock()


@pytest.fixture()
def ticket_signer(ticket_clock: FakeClock) -> TicketSigner:
    return TicketSigner("ticket-secret", default_ttl=300, clock=ticket_clock)


def test_ticket_round_trip_preserves_data(ticket_signer: TicketSigner) -> None:
    token = ticket_signer.issue("goto", {"from": "a.example", "to": "b.example"})
    ticket = ticket_signer.verify(token, expected_kind="goto")
    assert ticket.kind == "goto"
    assert ticket.data == {"from": "a.example", "to": "b.example"}
    assert ticket.nonce
    assert ticket.expires_at > ticket.issued_at


def test_ticket_default_ttl_property(ticket_signer: TicketSigner) -> None:
    assert ticket_signer.default_ttl == 300


def test_ticket_custom_ttl(ticket_signer: TicketSigner) -> None:
    token = ticket_signer.issue("k", ttl=1)
    assert ticket_signer.verify(token).expires_at - ticket_signer.verify(token).issued_at == 1


def test_ticket_kind_mismatch_rejected(ticket_signer: TicketSigner) -> None:
    token = ticket_signer.issue("goto")
    with pytest.raises(TicketInvalidError):
        ticket_signer.verify(token, expected_kind="human")


def test_ticket_expires(ticket_signer: TicketSigner, ticket_clock: FakeClock) -> None:
    token = ticket_signer.issue("k", ttl=60)
    assert ticket_signer.verify(token).kind == "k"
    ticket_clock.advance(61)
    with pytest.raises(TicketInvalidError):
        ticket_signer.verify(token)


def test_ticket_from_the_future_is_rejected(
    ticket_signer: TicketSigner, ticket_clock: FakeClock
) -> None:
    token = ticket_signer.issue("k")
    ticket_clock.advance(-10)
    with pytest.raises(TicketInvalidError):
        ticket_signer.verify(token)


def test_ticket_tampered_payload_is_rejected(ticket_signer: TicketSigner) -> None:
    token = ticket_signer.issue("k", {"role": "user"})
    _payload, signature = token.split(".")
    forged = b64url_encode(b'{"d":{"role":"admin"},"exp":9999999999,"iat":1,"k":"k","n":"x"}')
    with pytest.raises(TicketInvalidError):
        ticket_signer.verify(f"{forged}.{signature}")


def test_ticket_tampered_signature_is_rejected(ticket_signer: TicketSigner) -> None:
    token = ticket_signer.issue("k")
    payload, _signature = token.split(".")
    with pytest.raises(TicketInvalidError):
        ticket_signer.verify(f"{payload}.{'0' * 64}")


def test_ticket_from_other_secret_is_rejected() -> None:
    other = TicketSigner("another-secret")
    with pytest.raises(TicketInvalidError):
        TicketSigner("secret").verify(other.issue("k"))


@pytest.mark.parametrize("bad", ["", "nodot", "a.b.c", ".", "x.", ".y"])
def test_ticket_malformed_tokens_rejected(ticket_signer: TicketSigner, bad: str) -> None:
    with pytest.raises(TicketInvalidError):
        ticket_signer.verify(bad)


def test_ticket_nonces_are_unique(ticket_signer: TicketSigner) -> None:
    nonces = {ticket_signer.verify(ticket_signer.issue("k")).nonce for _ in range(50)}
    assert len(nonces) == 50


def test_ticket_rejects_empty_kind_and_bad_ttl(ticket_signer: TicketSigner) -> None:
    with pytest.raises(InputError):
        ticket_signer.issue("")
    with pytest.raises(InputError):
        ticket_signer.issue("k", ttl=0)


def test_ticket_signer_rejects_bad_default_ttl() -> None:
    with pytest.raises(InputError):
        TicketSigner("secret", default_ttl=0)


# ---------------------------------------------------------------------------
# 限流
# ---------------------------------------------------------------------------


@pytest.fixture()
def limiter() -> TokenBucketRateLimiter:
    return TokenBucketRateLimiter(rate_per_minute=60, burst=3, clock=FakeClock())


def test_limiter_admits_up_to_capacity(limiter: TokenBucketRateLimiter) -> None:
    assert limiter.capacity == 3
    assert [limiter.allow("ip") for _ in range(3)] == [True, True, True]
    assert limiter.allow("ip") is False


def test_limiter_refills_over_time() -> None:
    clock = FakeClock(0.0)
    limiter = TokenBucketRateLimiter(rate_per_minute=60, burst=1, clock=clock)
    assert limiter.allow("ip") is True
    assert limiter.allow("ip") is False
    clock.advance(1.0)  # 60/min = 1/s
    assert limiter.allow("ip") is True


def test_limiter_is_per_key() -> None:
    limiter = TokenBucketRateLimiter(rate_per_minute=60, burst=1, clock=FakeClock())
    assert limiter.allow("a") is True
    assert limiter.allow("b") is True
    assert limiter.allow("a") is False


def test_limiter_retry_after() -> None:
    limiter = TokenBucketRateLimiter(rate_per_minute=60, burst=1, clock=FakeClock())
    limiter.allow("ip")
    assert limiter.retry_after("ip") == pytest.approx(1.0)


def test_limiter_check_raises_rate_limited() -> None:
    limiter = TokenBucketRateLimiter(rate_per_minute=60, burst=1, clock=FakeClock())
    limiter.check("ip")
    with pytest.raises(RateLimitedError):
        limiter.check("ip")


def test_limiter_supports_cost() -> None:
    limiter = TokenBucketRateLimiter(rate_per_minute=60, burst=5, clock=FakeClock())
    assert limiter.allow("ip", cost=4.0) is True
    assert limiter.allow("ip", cost=2.0) is False


def test_limiter_reset() -> None:
    limiter = TokenBucketRateLimiter(rate_per_minute=60, burst=1, clock=FakeClock())
    limiter.allow("ip")
    limiter.reset("ip")
    assert limiter.allow("ip") is True
    limiter.allow("ip")
    limiter.reset()
    assert limiter.tracked_keys() == 0


def test_limiter_evicts_stale_keys() -> None:
    clock = FakeClock(0.0)
    limiter = TokenBucketRateLimiter(rate_per_minute=60, burst=1, clock=clock, max_keys=5)
    for index in range(10):
        clock.advance(1)
        limiter.allow(f"ip-{index}")
    assert limiter.tracked_keys() < 10


@pytest.mark.parametrize(("rate", "burst", "max_keys"), [(0, 1, 1), (60, 1, 0)])
def test_limiter_rejects_invalid_config(rate: int, burst: int, max_keys: int) -> None:
    with pytest.raises(InputError):
        TokenBucketRateLimiter(rate_per_minute=rate, burst=burst, max_keys=max_keys)


def test_limiter_rejects_negative_cost(limiter: TokenBucketRateLimiter) -> None:
    with pytest.raises(InputError):
        limiter.allow("ip", cost=-1)


# ---------------------------------------------------------------------------
# 人机验证
# ---------------------------------------------------------------------------


def test_human_verifier_round_trip(ticket_signer: TicketSigner) -> None:
    verifier = HumanVerifier(ticket_signer)
    token = verifier.issue("1.2.3.4")
    assert verifier.verify(token, "1.2.3.4") is True


def test_human_verifier_rejects_other_subject(ticket_signer: TicketSigner) -> None:
    verifier = HumanVerifier(ticket_signer)
    token = verifier.issue("1.2.3.4")
    assert verifier.verify(token, "5.6.7.8") is False


def test_human_verifier_rejects_expired(
    ticket_signer: TicketSigner, ticket_clock: FakeClock
) -> None:
    verifier = HumanVerifier(ticket_signer, ttl=30)
    token = verifier.issue("1.2.3.4")
    ticket_clock.advance(31)
    assert verifier.verify(token, "1.2.3.4") is False


def test_human_verifier_ttl_provider_applies_without_restart(
    ticket_signer: TicketSigner, ticket_clock: FakeClock
) -> None:
    """设置页调整票据有效期后，下一次签发立即使用新值。"""
    ttl = {"value": 30}
    verifier = HumanVerifier(ticket_signer, ttl=30, ttl_provider=lambda: ttl["value"])
    stale = verifier.issue("1.2.3.4")
    ticket_clock.advance(31)
    assert verifier.verify(stale, "1.2.3.4") is False

    ttl["value"] = 120
    fresh = verifier.issue("1.2.3.4")
    ticket_clock.advance(60)
    assert verifier.verify(fresh, "1.2.3.4") is True


def test_human_verifier_require_raises(ticket_signer: TicketSigner) -> None:
    verifier = HumanVerifier(ticket_signer)
    with pytest.raises(HumanVerifyRequiredError):
        verifier.require(None, "1.2.3.4")
    with pytest.raises(HumanVerifyRequiredError):
        verifier.require("garbage", "1.2.3.4")


def test_human_verifier_require_returns_ticket(ticket_signer: TicketSigner) -> None:
    verifier = HumanVerifier(ticket_signer)
    token = verifier.issue("1.2.3.4")
    ticket = verifier.require(token, "1.2.3.4")
    assert ticket.kind == HumanVerifier.KIND
    assert ticket.data["sub"] == "1.2.3.4"


def test_human_verifier_rejects_cross_kind_token(ticket_signer: TicketSigner) -> None:
    verifier = HumanVerifier(ticket_signer)
    assert verifier.verify(ticket_signer.issue("goto", {"sub": "1.2.3.4"}), "1.2.3.4") is False


def test_human_verifier_rejects_bad_ttl(ticket_signer: TicketSigner) -> None:
    with pytest.raises(InputError):
        HumanVerifier(ticket_signer, ttl=0)


def test_human_verifier_rejects_empty_subject(ticket_signer: TicketSigner) -> None:
    with pytest.raises(InputError):
        HumanVerifier(ticket_signer).issue("")


# ---------------------------------------------------------------------------
# 本地密钥加密
# ---------------------------------------------------------------------------


def test_secret_box_round_trip() -> None:
    box = SecretBox("master-key")
    token = box.encrypt("sk-jyhzcdinkvvvdlsuciaqsvmvsqjkajhxardktfrcpxcttisr")
    assert token != "sk-jyhzcdinkvvvdlsuciaqsvmvsqjkajhxardktfrcpxcttisr"
    assert box.decrypt(token) == "sk-jyhzcdinkvvvdlsuciaqsvmvsqjkajhxardktfrcpxcttisr"


def test_secret_box_ciphertext_is_non_deterministic() -> None:
    box = SecretBox("master-key")
    assert box.encrypt("same") != box.encrypt("same")


def test_secret_box_rejects_wrong_key() -> None:
    token = SecretBox("key-a").encrypt("secret")
    with pytest.raises(SecretUnavailableError):
        SecretBox("key-b").decrypt(token)


def test_secret_box_rejects_tampered_ciphertext() -> None:
    box = SecretBox("master-key")
    token = box.encrypt("secret")
    tampered = token[:-2] + ("AA" if token[-2:] != "AA" else "BB")
    with pytest.raises(SecretUnavailableError):
        box.decrypt(tampered)


def test_secret_box_rejects_empty_input() -> None:
    box = SecretBox("master-key")
    with pytest.raises(SecretUnavailableError):
        box.decrypt("")
    with pytest.raises(SecretUnavailableError):
        SecretBox("")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, ""),
        ("", ""),
        ("short", "***"),
        ("sk-jyhzcdinkvvvdlsuciaqsvmvsqjkajhxardktfrcpxcttisr", "sk-***tisr"),
    ],
)
def test_mask_secret(value: str | None, expected: str) -> None:
    assert mask_secret(value) == expected


# ---------------------------------------------------------------------------
# 聚合装配
# ---------------------------------------------------------------------------


def test_security_services_from_settings() -> None:
    settings = Settings(_env_file=None, secret_key="unit-test-master-key")
    services = SecurityServices.from_settings(settings)

    token = services.tickets.issue("goto", {"to": "example.com"})
    assert services.tickets.verify(token, expected_kind="goto").data["to"] == "example.com"

    encrypted = services.secret_box.encrypt("api-key-value")
    assert services.secret_box.decrypt(encrypted) == "api-key-value"

    key = services.client_key("1.2.3.4", "/api/v1/goto")
    assert key == services.client_key("1.2.3.4", "/api/v1/goto")
    assert len(key) == 32
    assert "1.2.3.4" not in key


def test_client_key_differs_for_different_inputs() -> None:
    settings = Settings(_env_file=None, secret_key="unit-test-master-key")
    services = SecurityServices.from_settings(settings)
    assert services.client_key("a") != services.client_key("b")


def test_hash_identifier_is_salted_and_stable() -> None:
    first = hash_identifier("1.2.3.4", salt="s1")
    assert first == hash_identifier("1.2.3.4", salt="s1")
    assert first != hash_identifier("1.2.3.4", salt="s2")
    assert "1.2.3.4" not in first


def test_hash_identifier_rejects_empty() -> None:
    with pytest.raises(InputError):
        hash_identifier("", salt="s")


def test_constant_time_contains() -> None:
    assert constant_time_contains(("a", "b", "c"), "b") is True
    assert constant_time_contains(("a", "b", "c"), "z") is False
    assert constant_time_contains((), "z") is False
