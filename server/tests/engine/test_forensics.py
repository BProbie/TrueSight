"""``app.engine.forensics`` 的单元测试。

关注点：哈希可校验、路径不可越界、同类证据不重名、清单可自证。
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from app.core.errors import InputError
from app.db.enums import EvidenceKind
from app.engine.forensics import DEFAULT_MEDIA, EvidenceStore

FINGERPRINT = "a" * 64
MOMENT = datetime(2026, 10, 20, 12, 0, 0, tzinfo=UTC)


@pytest.fixture()
def store(tmp_path: Path) -> EvidenceStore:
    return EvidenceStore(tmp_path / "evidence")


# ---------------------------------------------------------------------------
# 写入
# ---------------------------------------------------------------------------


def test_save_bytes_writes_file_and_metadata(store: EvidenceStore) -> None:
    payload = b"<html>fake</html>"
    artifact = store.save_bytes(
        fingerprint=FINGERPRINT,
        kind=EvidenceKind.HTML,
        payload=payload,
        context={"http_status": 200},
        captured_at=MOMENT,
    )

    assert artifact.sha256 == hashlib.sha256(payload).hexdigest()
    assert artifact.size_bytes == len(payload)
    assert artifact.media_type == "text/html"
    assert artifact.relative_path.endswith(".html")
    assert artifact.relative_path.startswith(f"{FINGERPRINT}/")
    assert store.absolute_path(artifact.relative_path).read_bytes() == payload
    assert artifact.context["http_status"] == 200


def test_save_text_encodes_as_utf8(store: EvidenceStore) -> None:
    artifact = store.save_text(
        fingerprint=FINGERPRINT, kind=EvidenceKind.WHOIS, text="注册人：张某", captured_at=MOMENT
    )
    content = store.absolute_path(artifact.relative_path).read_text(encoding="utf-8")
    assert "注册人：张某" in content


def test_save_json_is_deterministic(store: EvidenceStore) -> None:
    first = store.save_json(
        fingerprint=FINGERPRINT,
        kind=EvidenceKind.DNS,
        data={"b": 2, "a": 1},
        captured_at=MOMENT,
    )
    second = store.save_json(
        fingerprint=FINGERPRINT,
        kind=EvidenceKind.DNS,
        data={"a": 1, "b": 2},
        captured_at=MOMENT,
    )
    # 排序 + 紧凑序列化 → 同样内容得到同样哈希
    assert first.sha256 == second.sha256


def test_save_json_keeps_unicode_readable(store: EvidenceStore) -> None:
    artifact = store.save_json(
        fingerprint=FINGERPRINT,
        kind=EvidenceKind.WHOIS,
        data={"registrant": "张三"},
        captured_at=MOMENT,
    )
    raw = store.absolute_path(artifact.relative_path).read_text(encoding="utf-8")
    assert "张三" in raw  # 没有被转义成 \uXXXX


def test_same_kind_same_second_does_not_collide(store: EvidenceStore) -> None:
    """同一秒内多次采集同类型证据，文件名必须仍然唯一。"""
    first = store.save_bytes(
        fingerprint=FINGERPRINT, kind=EvidenceKind.DNS, payload=b"one", captured_at=MOMENT
    )
    second = store.save_bytes(
        fingerprint=FINGERPRINT, kind=EvidenceKind.DNS, payload=b"two", captured_at=MOMENT
    )
    assert first.relative_path != second.relative_path
    assert store.absolute_path(first.relative_path).read_bytes() == b"one"
    assert store.absolute_path(second.relative_path).read_bytes() == b"two"


def test_empty_payload_is_allowed(store: EvidenceStore) -> None:
    artifact = store.save_bytes(
        fingerprint=FINGERPRINT, kind=EvidenceKind.TEXT, payload=b"", captured_at=MOMENT
    )
    assert artifact.size_bytes == 0
    assert "empty" in artifact.relative_path


def test_save_requires_fingerprint(store: EvidenceStore) -> None:
    with pytest.raises(InputError):
        store.save_bytes(fingerprint="", kind=EvidenceKind.HTML, payload=b"x")


def test_custom_extension_and_media_type(store: EvidenceStore) -> None:
    artifact = store.save_bytes(
        fingerprint=FINGERPRINT,
        kind=EvidenceKind.SCREENSHOT,
        payload=b"\x89PNG",
        extension=".png",
        media_type="image/png",
        captured_at=MOMENT,
    )
    assert artifact.relative_path.endswith(".png")
    assert artifact.media_type == "image/png"


def test_default_media_table_covers_all_kinds() -> None:
    for kind in EvidenceKind:
        assert kind in DEFAULT_MEDIA, kind


# ---------------------------------------------------------------------------
# 路径安全
# ---------------------------------------------------------------------------


def test_absolute_path_rejects_traversal(store: EvidenceStore) -> None:
    with pytest.raises(InputError):
        store.absolute_path("../../etc/passwd")


def test_absolute_path_accepts_normal_relative(store: EvidenceStore) -> None:
    store.save_bytes(
        fingerprint=FINGERPRINT, kind=EvidenceKind.HTML, payload=b"x", captured_at=MOMENT
    )
    target = store.absolute_path(f"{FINGERPRINT}/anything.html")
    assert target.is_absolute()


# ---------------------------------------------------------------------------
# 校验
# ---------------------------------------------------------------------------


def test_verify_passes_for_untouched_file(store: EvidenceStore) -> None:
    artifact = store.save_bytes(
        fingerprint=FINGERPRINT, kind=EvidenceKind.HTML, payload=b"content", captured_at=MOMENT
    )
    assert store.verify(artifact) is True


def test_verify_detects_tampering(store: EvidenceStore) -> None:
    artifact = store.save_bytes(
        fingerprint=FINGERPRINT, kind=EvidenceKind.HTML, payload=b"original", captured_at=MOMENT
    )
    store.absolute_path(artifact.relative_path).write_bytes(b"tampered")
    assert store.verify(artifact) is False


def test_verify_detects_missing_file(store: EvidenceStore) -> None:
    artifact = store.save_bytes(
        fingerprint=FINGERPRINT, kind=EvidenceKind.HTML, payload=b"content", captured_at=MOMENT
    )
    store.absolute_path(artifact.relative_path).unlink()
    assert store.verify(artifact) is False


# ---------------------------------------------------------------------------
# 清单
# ---------------------------------------------------------------------------


def test_manifest_aggregates_artifacts(store: EvidenceStore) -> None:
    artifacts = [
        store.save_bytes(
            fingerprint=FINGERPRINT,
            kind=EvidenceKind.SCREENSHOT,
            payload=b"png",
            captured_at=MOMENT,
        ),
        store.save_text(
            fingerprint=FINGERPRINT, kind=EvidenceKind.WHOIS, text="whois", captured_at=MOMENT
        ),
    ]
    manifest = store.build_manifest(
        fingerprint=FINGERPRINT,
        domain="fake.example",
        artifacts=artifacts,
        extra={"risk_score": 88},
        generated_at=MOMENT,
    )

    assert manifest["schema"] == "truesight.evidence.manifest/1"
    assert manifest["artifact_count"] == 2
    assert manifest["total_bytes"] == sum(item.size_bytes for item in artifacts)
    assert manifest["extra"]["risk_score"] == 88
    assert manifest["artifacts"][0]["sha256"]


def test_manifest_is_json_serialisable(store: EvidenceStore) -> None:
    artifact = store.save_text(
        fingerprint=FINGERPRINT, kind=EvidenceKind.TEXT, text="证据", captured_at=MOMENT
    )
    manifest = store.build_manifest(
        fingerprint=FINGERPRINT, domain="x.test", artifacts=[artifact], generated_at=MOMENT
    )
    encoded = json.dumps(manifest, ensure_ascii=False)
    assert json.loads(encoded) == manifest
    assert manifest["artifacts"][0]["kind"] == "text"


def test_write_manifest_is_itself_an_artifact(store: EvidenceStore) -> None:
    artifact = store.save_text(
        fingerprint=FINGERPRINT, kind=EvidenceKind.TEXT, text="证据", captured_at=MOMENT
    )
    manifest = store.build_manifest(
        fingerprint=FINGERPRINT, domain="x.test", artifacts=[artifact], generated_at=MOMENT
    )
    manifest_artifact = store.write_manifest(fingerprint=FINGERPRINT, manifest=manifest)

    assert manifest_artifact.relative_path.endswith(".manifest.json")
    assert store.verify(manifest_artifact) is True


def test_empty_manifest_is_valid(store: EvidenceStore) -> None:
    manifest = store.build_manifest(
        fingerprint=FINGERPRINT, domain="x.test", artifacts=[], generated_at=MOMENT
    )
    assert manifest["artifact_count"] == 0
    assert manifest["total_bytes"] == 0
    assert manifest["artifacts"] == []
