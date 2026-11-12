"""``app.core.config`` 的单元测试。

覆盖：默认值、边界校验、环境变量注入（含嵌套项）、派生属性、隐私不泄露、
单例缓存与重置、安全告警。
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from app.core.config import (
    PLACEHOLDER_SECRET,
    SERVER_ROOT,
    RunMode,
    Settings,
    get_settings,
    reset_settings_cache,
)
from pydantic import ValidationError


def make_settings(**overrides: object) -> Settings:
    """构造一个屏蔽本地 ``.env`` 的设置对象，便于确定性测试。"""
    overrides.setdefault("_env_file", None)
    return Settings(**overrides)


@pytest.fixture(autouse=True)
def _clear_settings_cache() -> None:
    reset_settings_cache()
    yield
    reset_settings_cache()


# ---------------------------------------------------------------------------
# 默认值
# ---------------------------------------------------------------------------


def test_defaults() -> None:
    settings = make_settings()

    assert settings.mode is RunMode.LOCAL
    assert settings.is_local and not settings.is_public
    assert settings.debug is False
    assert settings.protection_level == 2
    assert settings.features.goto_enabled is True
    assert settings.features.abuse_channel_enabled is False
    assert settings.goto.max_redirect_hops == 3
    assert settings.goto.decision_timeout_ms == 2500
    assert settings.abuse.rate_per_minute == 60
    assert settings.crawler.respect_robots is True
    assert settings.ssrf.block_private_networks is True
    assert settings.llm.bootstrap is None
    assert settings.auth.allow_registration is True
    assert settings.platform.bootstrap_password is not None
    assert settings.platform.bootstrap_password.get_secret_value() == "123456"


def test_protection_level_accepts_full_range() -> None:
    for level in range(0, 6):
        assert make_settings(protection_level=level).protection_level == level


def test_schedule_intervals_default_to_one_minute() -> None:
    """演示/联调场景希望五类周期任务都能一分钟内看到效果。"""
    schedule = make_settings().schedule

    assert schedule.typosquat_scan_seconds == 60
    assert schedule.new_domain_watch_seconds == 60
    assert schedule.content_check_seconds == 60
    assert schedule.forensics_seconds == 60
    assert schedule.abuse_report_seconds == 60


@pytest.mark.parametrize("bad_level", [-1, 6, 99])
def test_protection_level_rejects_out_of_range(bad_level: int) -> None:
    with pytest.raises(ValidationError):
        make_settings(protection_level=bad_level)


# ---------------------------------------------------------------------------
# 环境变量注入
# ---------------------------------------------------------------------------


def test_run_mode_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUESIGHT_MODE", "public")
    settings = make_settings()
    assert settings.mode is RunMode.PUBLIC
    assert settings.is_public and not settings.is_local


def test_invalid_run_mode_rejected() -> None:
    with pytest.raises(ValidationError):
        make_settings(mode="middleware")


def test_nested_env_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUESIGHT_FEATURES__GOTO_ENABLED", "false")
    monkeypatch.setenv("TRUESIGHT_GOTO__MAX_REDIRECT_HOPS", "5")
    monkeypatch.setenv("TRUESIGHT_GOTO__TICKET_TTL_SECONDS", "600")
    monkeypatch.setenv("TRUESIGHT_CRAWLER__RESPECT_ROBOTS", "false")

    settings = make_settings()

    assert settings.features.goto_enabled is False
    assert settings.goto.max_redirect_hops == 5
    assert settings.goto.ticket_ttl_seconds == 600
    assert settings.crawler.respect_robots is False


def test_nested_env_out_of_range_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUESIGHT_GOTO__DECISION_TIMEOUT_MS", "10")
    with pytest.raises(ValidationError):
        make_settings()


def test_env_is_case_insensitive(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("truesight_protection_level", "3")
    assert make_settings().protection_level == 3


def test_unrelated_env_is_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUESIGHT_TOTALLY_UNKNOWN_KEY", "whatever")
    assert make_settings().protection_level == 2


# ---------------------------------------------------------------------------
# SSRF 策略的逗号分隔解析
# ---------------------------------------------------------------------------


def test_ssrf_defaults_parse() -> None:
    ssrf = make_settings().ssrf
    assert ssrf.scheme_set == frozenset({"http", "https"})
    assert ssrf.port_set == frozenset({80, 443})


def test_ssrf_custom_values_parse(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUESIGHT_SSRF__ALLOWED_SCHEMES", "https")
    monkeypatch.setenv("TRUESIGHT_SSRF__ALLOWED_PORTS", "8080, 8443 ,443")
    ssrf = make_settings().ssrf
    assert ssrf.scheme_set == frozenset({"https"})
    assert ssrf.port_set == frozenset({8080, 8443, 443})


@pytest.mark.parametrize("bad", ["0,443", "70000", "abc", ""])
def test_ssrf_invalid_ports_rejected(monkeypatch: pytest.MonkeyPatch, bad: str) -> None:
    monkeypatch.setenv("TRUESIGHT_SSRF__ALLOWED_PORTS", bad)
    with pytest.raises(ValidationError):
        make_settings()


def test_ssrf_empty_schemes_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUESIGHT_SSRF__ALLOWED_SCHEMES", " , ")
    with pytest.raises(ValidationError):
        make_settings()


# ---------------------------------------------------------------------------
# 反滥用参数一致性
# ---------------------------------------------------------------------------


def test_abuse_delay_range_is_validated() -> None:
    with pytest.raises(ValidationError):
        make_settings(abuse={"suspicious_delay_ms_min": 900, "suspicious_delay_ms_max": 100})


def test_abuse_equal_delay_bounds_allowed() -> None:
    settings = make_settings(abuse={"suspicious_delay_ms_min": 0, "suspicious_delay_ms_max": 0})
    assert settings.abuse.suspicious_delay_ms_min == 0


# ---------------------------------------------------------------------------
# 派生属性
# ---------------------------------------------------------------------------


def test_data_dir_defaults_under_server_root() -> None:
    settings = make_settings()
    assert settings.data_dir == SERVER_ROOT / "data"
    assert settings.resolved_data_dir.is_absolute()
    assert settings.resolved_data_dir.name == "data"


def test_relative_data_dir_is_anchored_to_server_root() -> None:
    settings = make_settings(data_dir=Path("./runtime-data"))
    assert settings.resolved_data_dir == (SERVER_ROOT / "runtime-data").resolve()
    assert settings.data_path("db", "x.db").name == "x.db"


def test_absolute_data_dir_is_preserved(tmp_path: Path) -> None:
    settings = make_settings(data_dir=tmp_path)
    assert settings.resolved_data_dir == tmp_path


def test_database_url_default_is_sqlite_in_data_dir() -> None:
    settings = make_settings()
    url = settings.resolved_database_url
    assert url.startswith("sqlite+pysqlite:///")
    assert url.endswith("db/truesight.db")
    assert str(SERVER_ROOT.as_posix()) in url


def test_database_url_explicit_override_wins() -> None:
    settings = make_settings(database_url="postgresql+psycopg://u:p@h/db")
    assert settings.resolved_database_url == "postgresql+psycopg://u:p@h/db"


def test_ensure_data_dirs_creates_expected_subdirs(tmp_path: Path) -> None:
    settings = make_settings(data_dir=tmp_path)
    created = settings.ensure_data_dirs()
    assert {p.name for p in created} == {"db", "evidence", "logs", "runtime"}
    assert all(p.is_dir() for p in created)


# ---------------------------------------------------------------------------
# 隐私：密钥绝不明文外泄
# ---------------------------------------------------------------------------


def test_secret_key_never_leaks_in_serialization() -> None:
    settings = make_settings(secret_key="super-secret-value")
    assert "super-secret-value" not in repr(settings)
    assert "super-secret-value" not in str(settings)
    assert settings.model_dump(mode="json")["secret_key"] == "**********"
    assert settings.secret_key.get_secret_value() == "super-secret-value"


def test_llm_api_key_is_masked_and_readable_explicitly(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUESIGHT_LLM__DEFAULT_PROVIDER", "siliconflow")
    monkeypatch.setenv("TRUESIGHT_LLM__BOOTSTRAP__NAME", "siliconflow")
    monkeypatch.setenv("TRUESIGHT_LLM__BOOTSTRAP__BASE_URL", "https://api.siliconflow.cn/v1")
    monkeypatch.setenv("TRUESIGHT_LLM__BOOTSTRAP__API_KEY", "sk-unit-test-not-real")
    monkeypatch.setenv("TRUESIGHT_LLM__BOOTSTRAP__MODEL_TEXT", "Qwen/Qwen2.5-7B-Instruct")

    settings = make_settings()

    assert settings.llm.default_provider == "siliconflow"
    assert settings.llm.bootstrap is not None
    assert "sk-unit-test-not-real" not in repr(settings.llm.bootstrap)
    assert settings.llm.bootstrap.api_key is not None
    assert settings.llm.bootstrap.api_key.get_secret_value() == "sk-unit-test-not-real"
    assert settings.model_dump(mode="json")["llm"]["bootstrap"]["api_key"] == "**********"


# ---------------------------------------------------------------------------
# 安全告警
# ---------------------------------------------------------------------------


def test_security_warnings_flag_placeholder_secret() -> None:
    warnings = make_settings().security_warnings()
    secret_warning = next(w for w in warnings if "SECRET_KEY" in w)
    # 中文为主、英文为辅：界面先给中文结论，括号里保留英文原文便于排查。
    assert "主密钥" in secret_warning and "占位值" in secret_warning
    assert "placeholder" in secret_warning
    assert (
        make_settings(
            secret_key="a-real-key",
            edition="business",
            auth={"verification_mode": "strict"},
        ).security_warnings()
        == []
    )


def test_security_warnings_flag_stub_verification() -> None:
    warnings = make_settings().security_warnings()
    joined = " ".join(warnings)
    assert "stub" in joined and "任意验证码" in joined


def test_security_warnings_flag_default_platform_password() -> None:
    warnings = make_settings(
        secret_key="a-real-key", auth={"verification_mode": "strict"}
    ).security_warnings()
    assert any("123456" in warning for warning in warnings)


def test_security_warnings_for_unsafe_public_mode() -> None:
    settings = make_settings(
        mode="public",
        edition="business",
        debug=True,
        secret_key=PLACEHOLDER_SECRET,
        ssrf={
            "block_private_networks": False,
            "allowed_ports": "80,443",
            "allowed_schemes": "http,https",
        },
        features={"abuse_channel_enabled": True},
    )
    warnings = settings.security_warnings()
    assert len(warnings) == 5
    joined = " ".join(warnings)
    assert "SSRF" in joined and "debug" in joined and "举报通道" in joined
    assert "stub" in joined


def test_public_mode_without_warnings_when_hardened() -> None:
    settings = make_settings(
        mode="public",
        edition="business",
        debug=False,
        secret_key="a-real-key",
        auth={"verification_mode": "strict"},
    )
    assert settings.security_warnings() == []


def test_compatibility_warnings_flag_legacy_minute_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUESIGHT_SCHEDULE__FORENSICS_MINUTES", "60")

    warnings = make_settings().compatibility_warnings()

    assert len(warnings) == 1
    assert "FORENSICS_MINUTES" in warnings[0]
    assert "*_SECONDS" in warnings[0]


def test_compatibility_warnings_are_empty_without_legacy_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for key in list(os.environ):
        if key.startswith("TRUESIGHT_SCHEDULE__") and key.endswith("_MINUTES"):
            monkeypatch.delenv(key, raising=False)

    assert make_settings().compatibility_warnings() == []


# ---------------------------------------------------------------------------
# 单例缓存
# ---------------------------------------------------------------------------


def test_get_settings_is_cached() -> None:
    assert get_settings() is get_settings()


def test_reset_settings_cache_rebuilds_instance() -> None:
    first = get_settings()
    reset_settings_cache()
    assert get_settings() is not first
