"""``app.llm.assembly`` 的单元测试。

核心契约
--------
1. **坏配置只影响它自己**：某条供应商记录不可用时跳过它，其余照常装载，
   绝不让「一个密钥写错」变成「整个 LLM 能力不可用」。
2. **顺序稳定**：按 ``priority`` 降序 + ``id`` 升序装载，重启后路由结果一致。
3. **密钥零外泄**：装配摘要与降级说明都不含明文密钥。
4. 装配不需要数据库：纯函数路径可离线测试。
"""

from __future__ import annotations

import httpx
import pytest
from app.core.security import SecretBox
from app.db.enums import LlmPurpose
from app.db.models import LlmProviderRecord
from app.db.session import Database
from app.llm.assembly import (
    DEFAULT_TIMEOUT_SECONDS,
    NOTES,
    assemble_from_records,
    assemble_registry,
    decrypt_api_key,
    encrypt_api_key,
)

MASTER_KEY = "unit-test-master-key"
API_KEY = "sk-siliconflow-abcdefghijklmnop"


def make_box(secret: str = MASTER_KEY) -> SecretBox:
    return SecretBox(secret)


def make_record(
    name: str = "siliconflow",
    *,
    box: SecretBox | None = None,
    base_url: str = "https://api.siliconflow.cn/v1",
    api_key: str | None = API_KEY,
    models: dict[str, str] | None = None,
    enabled: bool = True,
    priority: int = 0,
    record_id: int | None = None,
) -> LlmProviderRecord:
    encrypted = encrypt_api_key(box or make_box(), api_key) if api_key else ""
    return LlmProviderRecord(
        **({"id": record_id} if record_id is not None else {}),
        name=name,
        base_url=base_url,
        api_key_encrypted=encrypted,
        purpose_models=models if models is not None else {"REPORT": "Qwen/Qwen2.5-7B-Instruct"},
        enabled=enabled,
        priority=priority,
    )


# ---------------------------------------------------------------------------
# 加解密
# ---------------------------------------------------------------------------


def test_encrypt_decrypt_round_trip() -> None:
    box = make_box()
    token = encrypt_api_key(box, API_KEY)

    assert token != API_KEY
    assert API_KEY not in token
    assert decrypt_api_key(box, token) == API_KEY


def test_decrypt_rejects_empty_and_foreign_ciphertext() -> None:
    from app.core.errors import SecretUnavailableError

    box = make_box()
    with pytest.raises(SecretUnavailableError):
        decrypt_api_key(box, "")
    foreign = encrypt_api_key(make_box("another-master-key"), API_KEY)
    with pytest.raises(SecretUnavailableError):
        decrypt_api_key(box, foreign)


def test_encrypt_rejects_empty_plaintext() -> None:
    from app.core.errors import SecretUnavailableError

    with pytest.raises(SecretUnavailableError):
        encrypt_api_key(make_box(), "")


# ---------------------------------------------------------------------------
# 单条记录
# ---------------------------------------------------------------------------


def test_single_healthy_record_is_loaded() -> None:
    box = make_box()
    assembly = assemble_from_records([make_record(box=box)], secret_box=box)

    assert assembly.loaded == ("siliconflow",)
    assert assembly.skipped == ()
    assert assembly.available is True
    assert assembly.timeout_seconds == DEFAULT_TIMEOUT_SECONDS

    config = assembly.registry.configs[0]
    assert config.api_key.get_secret_value() == API_KEY
    assert config.purpose_models == {"REPORT": "Qwen/Qwen2.5-7B-Instruct"}
    assert assembly.registry.resolve(LlmPurpose.REPORT).model == "Qwen/Qwen2.5-7B-Instruct"
    # 未显式配置的分工不参与路由（不臆造出「通用模型」）
    assert assembly.registry.resolve(LlmPurpose.GENERAL) is None


def test_purpose_models_are_passed_through() -> None:
    box = make_box()
    record = make_record(
        box=box,
        models={"VISION": "Qwen/Qwen3-VL-8B-Instruct", "TEXT": "Qwen/Qwen2.5-7B-Instruct"},
    )
    assembly = assemble_from_records([record], secret_box=box)

    assert assembly.registry.resolve(LlmPurpose.VISION).model == "Qwen/Qwen3-VL-8B-Instruct"
    assert assembly.registry.resolve(LlmPurpose.TEXT).model == "Qwen/Qwen2.5-7B-Instruct"
    assert assembly.registry.resolve(LlmPurpose.SOURCE) is None


def test_unknown_purpose_keys_are_ignored() -> None:
    box = make_box()
    record = make_record(box=box, models={"REPORT": "model-x", "SOMETHING_NEW": "model-y"})
    assembly = assemble_from_records([record], secret_box=box)

    assert assembly.loaded == ("siliconflow",)
    assert assembly.registry.resolve(LlmPurpose.REPORT).model == "model-x"


def test_only_unknown_purpose_keys_means_no_model() -> None:
    """只有未知分工键的记录无法参与路由，等同「未配置模型」。"""
    box = make_box()
    assembly = assemble_from_records(
        [make_record(box=box, models={"SOMETHING_NEW": "model-y"})], secret_box=box
    )

    assert assembly.loaded == ()
    assert assembly.skipped[0].reason == NOTES["no_model"]


def test_encrypted_key_never_appears_in_the_summary() -> None:
    box = make_box()
    record = make_record(box=box)
    assembly = assemble_from_records([record], secret_box=box)

    blob = f"{assembly.as_dict()}{assembly.notes}{assembly.registry.configs[0]!r}"
    assert API_KEY not in blob
    assert record.api_key_encrypted not in blob


def test_timeout_must_be_positive() -> None:
    with pytest.raises(ValueError):
        assemble_from_records([], secret_box=make_box(), timeout_seconds=0)


# ---------------------------------------------------------------------------
# 跳过与降级
# ---------------------------------------------------------------------------


def test_disabled_record_is_skipped() -> None:
    box = make_box()
    assembly = assemble_from_records([make_record(box=box, enabled=False)], secret_box=box)

    assert assembly.loaded == ()
    assert assembly.available is False
    assert assembly.skipped[0].reason == NOTES["disabled"]
    assert assembly.notes == (f"siliconflow：{NOTES['disabled']}",)


def test_missing_key_is_skipped() -> None:
    box = make_box()
    assembly = assemble_from_records([make_record(box=box, api_key=None)], secret_box=box)

    assert assembly.loaded == ()
    assert assembly.skipped[0].reason == NOTES["empty_key"]


def test_undecryptable_key_is_skipped_without_raising() -> None:
    """主密钥换过之后，旧密文只让这条记录失效，不影响其他供应商。"""
    record = make_record(box=make_box("old-master-key"))
    box = make_box()
    healthy = make_record(name="backup", box=box, models={"TEXT": "m"}, record_id=2)

    assembly = assemble_from_records([record, healthy], secret_box=box)

    assert assembly.loaded == ("backup",)
    assert assembly.skipped[0].name == "siliconflow"
    assert assembly.skipped[0].reason == NOTES["bad_key"]


def test_record_without_models_is_skipped() -> None:
    box = make_box()
    assembly = assemble_from_records([make_record(box=box, models={})], secret_box=box)

    assert assembly.loaded == ()
    assert assembly.skipped[0].reason == NOTES["no_model"]


def test_blank_models_are_treated_as_missing() -> None:
    box = make_box()
    assembly = assemble_from_records(
        [make_record(box=box, models={"REPORT": "   "})], secret_box=box
    )

    assert assembly.loaded == ()
    assert assembly.skipped[0].reason == NOTES["no_model"]


def test_invalid_base_url_is_skipped() -> None:
    box = make_box()
    assembly = assemble_from_records(
        [make_record(box=box, base_url="ftp://api.siliconflow.cn/v1")], secret_box=box
    )

    assert assembly.loaded == ()
    assert assembly.skipped[0].reason == NOTES["bad_url"]


def test_empty_records_yield_an_empty_registry() -> None:
    assembly = assemble_from_records([], secret_box=make_box())

    assert assembly.loaded == ()
    assert assembly.available is False
    assert assembly.as_dict()["routes"] == {}
    assert assembly.registry.providers == []


# ---------------------------------------------------------------------------
# 顺序与路由
# ---------------------------------------------------------------------------


def test_priority_decides_the_route() -> None:
    box = make_box()
    low = make_record(name="low", box=box, models={"TEXT": "cheap"}, priority=1, record_id=1)
    high = make_record(name="high", box=box, models={"TEXT": "smart"}, priority=9, record_id=2)

    assembly = assemble_from_records([low, high], secret_box=box)

    assert assembly.loaded == ("high", "low")  # 高优先级在前
    assert assembly.registry.resolve(LlmPurpose.TEXT).provider == "high"


def test_equal_priority_falls_back_to_id_order() -> None:
    box = make_box()
    first = make_record(name="first", box=box, models={"TEXT": "m1"}, priority=5, record_id=1)
    second = make_record(name="second", box=box, models={"TEXT": "m2"}, priority=5, record_id=2)

    assembly = assemble_from_records([second, first], secret_box=box)

    assert assembly.loaded == ("first", "second")
    assert assembly.registry.resolve(LlmPurpose.TEXT).provider == "first"


# ---------------------------------------------------------------------------
# 数据库装配
# ---------------------------------------------------------------------------


def test_assemble_registry_reads_records_from_database(database: Database) -> None:
    box = make_box()
    with database.session_scope() as session:
        session.add(make_record(box=box, name="primary", priority=3))
        session.add(make_record(box=box, name="disabled-one", enabled=False))

    assembly = assemble_registry(database=database, secret_box=box)

    assert assembly.loaded == ("primary",)
    assert [item.name for item in assembly.skipped] == ["disabled-one"]
    assert assembly.registry.configs[0].api_key.get_secret_value() == API_KEY


async def test_assemble_registry_accepts_a_client_factory(database: Database) -> None:
    """注入客户端工厂后，注册表自建的客户端由 ``aclose`` 负责关闭。"""
    box = make_box()
    created: list[httpx.AsyncClient] = []

    def factory(timeout: float) -> httpx.AsyncClient:
        client = httpx.AsyncClient(timeout=timeout)
        created.append(client)
        return client

    with database.session_scope() as session:
        session.add(make_record(box=box))

    assembly = assemble_registry(
        database=database, secret_box=box, client_factory=factory, timeout_seconds=45.0
    )

    assert len(created) == 1
    assert assembly.registry.configs[0].timeout_seconds == 45.0
    await assembly.registry.aclose()
    assert created[0].is_closed is True
