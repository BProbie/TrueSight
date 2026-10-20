"""自动化取证与证据链固定（方案 §4⑤-II）。

法律可用的关键
--------------
电子证据要站得住，必须满足「**原始性 + 完整性 + 时间可核验**」三件事：

1. **原始性**：截图/HTML/WHOIS 原文等原始材料按类型分别留存，不做有损转换；
2. **完整性**：每个文件记录 SHA-256，任何改动都能被检测出来；
3. **时间戳**：落盘即记录 UTC 采集时间，并写入 JSON 清单。

因此本模块只做三件事：**存原文、算哈希、出清单**。它不做任何内容改写，
也不把证据塞进数据库 —— 数据库只存「路径 + 哈希 + 元数据」的索引。
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from app.core.errors import InputError, StorageError
from app.core.logging import get_logger, log_event
from app.db.base import utcnow
from app.db.enums import EvidenceKind

logger = get_logger(__name__)

#: 证据清单的文件名。
MANIFEST_FILENAME = "manifest.json"

#: 各证据类型的默认扩展名与媒体类型。
DEFAULT_MEDIA: dict[EvidenceKind, tuple[str, str]] = {
    EvidenceKind.SCREENSHOT: ("png", "image/png"),
    EvidenceKind.HTML: ("html", "text/html"),
    EvidenceKind.WHOIS: ("json", "application/json"),
    EvidenceKind.DNS: ("json", "application/json"),
    EvidenceKind.TLS: ("json", "application/json"),
    EvidenceKind.TEXT: ("txt", "text/plain"),
    EvidenceKind.REPORT: ("md", "text/markdown"),
}


@dataclass(frozen=True, slots=True)
class EvidenceArtifact:
    """一件已固定的证据。"""

    kind: EvidenceKind
    relative_path: str
    sha256: str
    size_bytes: int
    media_type: str
    captured_at: datetime
    context: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind.value,
            "relative_path": self.relative_path,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "media_type": self.media_type,
            "captured_at": self.captured_at.isoformat() + "Z",
            "context": dict(self.context),
        }


class EvidenceStore:
    """按「命中指纹」分目录存放证据文件。"""

    def __init__(self, root: Path) -> None:
        self._root = Path(root)

    @property
    def root(self) -> Path:
        return self._root

    def absolute_path(self, relative_path: str) -> Path:
        """把相对路径解析为绝对路径，并阻止越界访问。"""
        candidate = (self._root / relative_path).resolve()
        if not candidate.is_relative_to(self._root.resolve()):
            raise InputError("证据路径越界", detail={"relative_path": relative_path})
        return candidate

    def save_bytes(
        self,
        *,
        fingerprint: str,
        kind: EvidenceKind,
        payload: bytes,
        media_type: str | None = None,
        extension: str | None = None,
        context: Mapping[str, Any] | None = None,
        captured_at: datetime | None = None,
    ) -> EvidenceArtifact:
        """写入一份证据并返回其清单条目。"""
        if not fingerprint:
            raise InputError("fingerprint 不能为空")

        default_extension, default_media = DEFAULT_MEDIA.get(
            kind, ("bin", "application/octet-stream")
        )
        suffix = (extension or default_extension).lstrip(".")
        moment = captured_at or utcnow()
        directory = self._root / fingerprint
        filename = f"{kind.value}-{moment.strftime('%Y%m%dT%H%M%S')}-{_short_digest(payload, suffix)}.{suffix}"
        target = directory / filename

        try:
            directory.mkdir(parents=True, exist_ok=True)
            if target.exists():
                target.unlink()
            target.write_bytes(payload)
        except OSError as exc:
            raise StorageError("证据写入失败", detail={"kind": kind.value}, cause=exc) from exc

        artifact = EvidenceArtifact(
            kind=kind,
            relative_path=target.relative_to(self._root).as_posix(),
            sha256=hashlib.sha256(payload).hexdigest(),
            size_bytes=len(payload),
            media_type=media_type or default_media,
            captured_at=moment,
            context=dict(context or {}),
        )
        log_event(
            logger,
            20,
            "证据已固定",
            kind=kind.value,
            size_bytes=artifact.size_bytes,
            sha256_prefix=artifact.sha256[:12],
        )
        return artifact

    def save_text(self, **kwargs: Any) -> EvidenceArtifact:
        """文本证据的便捷写法。"""
        payload = str(kwargs.pop("text", ""))
        return self.save_bytes(payload=payload.encode("utf-8"), **kwargs)

    def save_json(self, **kwargs: Any) -> EvidenceArtifact:
        """结构化证据的便捷写法（UTF-8、紧凑、禁止 ASCII 转义）。"""
        data = kwargs.pop("data", {})
        payload = json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        kwargs.setdefault("extension", "json")
        return self.save_bytes(payload=payload.encode("utf-8"), **kwargs)

    # -- 校验与清单 -------------------------------------------------------

    def verify(self, artifact: EvidenceArtifact) -> bool:
        """重新计算哈希，验证证据未被篡改。"""
        target = self.absolute_path(artifact.relative_path)
        if not target.is_file():
            return False
        return hashlib.sha256(target.read_bytes()).hexdigest() == artifact.sha256

    def build_manifest(
        self,
        *,
        fingerprint: str,
        domain: str,
        artifacts: Iterable[EvidenceArtifact],
        extra: Mapping[str, Any] | None = None,
        generated_at: datetime | None = None,
    ) -> dict[str, Any]:
        """生成证据链清单（可单独作为维权附件提交）。"""
        items = list(artifacts)
        moment = generated_at or utcnow()
        return {
            "schema": "truesight.evidence.manifest/1",
            "fingerprint": fingerprint,
            "domain": domain,
            "generated_at": moment.isoformat() + "Z",
            "artifact_count": len(items),
            "total_bytes": sum(item.size_bytes for item in items),
            "artifacts": [item.as_dict() for item in items],
            "extra": dict(extra or {}),
        }

    def write_manifest(self, *, fingerprint: str, manifest: Mapping[str, Any]) -> EvidenceArtifact:
        """把清单本身也作为证据落盘（自证）。"""
        return self.save_json(
            fingerprint=fingerprint,
            kind=EvidenceKind.REPORT,
            data=dict(manifest),
            extension="manifest.json",
            context={"role": "evidence_manifest"},
        )


def _short_digest(payload: bytes, suffix: str) -> str:
    """文件名里的短哈希：既避免重名，又便于人工核对（前缀一致即同源）。"""
    return hashlib.sha256(payload).hexdigest()[:8] if payload else f"empty-{suffix}"


__all__ = [
    "DEFAULT_MEDIA",
    "MANIFEST_FILENAME",
    "EvidenceArtifact",
    "EvidenceStore",
]
