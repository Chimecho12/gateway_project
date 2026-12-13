"""등급 등록부.

N2SF 2단계(C/S/O 등급분류) 산출물을 기계가 읽을 수 있게 만든 것이다.
항목마다 분류 근거(지침 조항·정보공개법 호)와 분류자 서명을 붙이고,
본문은 게이트웨이가 등록 저장소에서 직접 꺼내 쓴다(클라이언트가 보낸 사본을 믿지 않는다).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterator

from backend.common.canonical import hash_obj, hash_text
from backend.common.grade import Grade
from backend.common.signing import KeyRing, strip_signature, verify_object
from backend.common.text import normalize_content


class RegistryError(Exception):
    """등록부 적재 실패(서명 불일치, 본문 해시 불일치). 게이트웨이는 기동하지 않는다."""


@dataclass(frozen=True)
class RegistryEntry:
    doc_id: str
    version: int
    content_sha256: str
    grade: Grade
    basis: dict
    classifier_id: str
    classified_at: str
    entry_hash: str


class RegistryStore:
    def __init__(self, entries: dict[str, RegistryEntry], contents: dict[str, str], snapshot_hash: str) -> None:
        self._entries = entries
        self._contents = contents
        self.snapshot_hash = snapshot_hash

    @staticmethod
    def content_hash(content: str) -> str:
        return hash_text(normalize_content(content))

    @classmethod
    def build(cls, signed_entries: list[dict], contents: dict[str, str], ring: KeyRing) -> "RegistryStore":
        entries: dict[str, RegistryEntry] = {}
        normalized: dict[str, str] = {}
        for raw in signed_entries:
            if not verify_object(ring, raw):
                raise RegistryError(f"등록부 항목 서명 불일치: {raw.get('doc_id')}")
            doc_id = raw["doc_id"]
            if doc_id not in contents:
                raise RegistryError(f"등록 저장소에 본문 없음: {doc_id}")
            text = normalize_content(contents[doc_id])
            if hash_text(text) != raw["content_sha256"]:
                raise RegistryError(f"등록 저장소 본문 변조: {doc_id}")
            entries[doc_id] = RegistryEntry(
                doc_id=doc_id,
                version=int(raw["version"]),
                content_sha256=raw["content_sha256"],
                grade=Grade.parse(raw["grade"]),
                basis=dict(raw["basis"]),
                classifier_id=raw["classifier_id"],
                classified_at=raw["classified_at"],
                entry_hash=hash_obj(strip_signature(raw)),
            )
            normalized[doc_id] = text
        snapshot = hash_obj(sorted(e.entry_hash for e in entries.values()))
        return cls(entries, normalized, snapshot)

    def get(self, doc_id: str) -> tuple[RegistryEntry, str] | None:
        entry = self._entries.get(doc_id)
        if entry is None:
            return None
        return entry, self._contents[doc_id]

    def items(self) -> Iterator[tuple[RegistryEntry, str]]:
        for doc_id, entry in self._entries.items():
            yield entry, self._contents[doc_id]
