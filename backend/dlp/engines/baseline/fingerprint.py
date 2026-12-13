"""등록 S·C 문장 대조 색인.

기본지침 제2조 민감등급 정의에는 '비공개 대상 정보의 주요 내용이 기술된 문장 또는 문구'가 포함된다.
자유 입력에 등록된 S·C 자료의 문구가 일정 길이 이상 그대로 들어 있으면 그 등급으로 올린다.
정확 일치 대조라서 결과가 결정적이며(R3의 결정 근거), 의미가 같은 바꿔 쓰기는 잡지 못한다.

- 문구 단위: 대조용 정규화 문자열의 길이 k 부분 문자열(문자 단위 슁글)
- 저장: 기관 키 HMAC 값만 저장해 색인 유출 시 원문 추측을 어렵게 한다
- 공통 문구 제외: O 자료에도 나오는 슁글은 제외해 상투 문구로 인한 오상향을 막는다
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from backend.common.canonical import hash_obj, hmac_hex
from backend.common.grade import Grade
from backend.common.text import normalize_for_matching

DEFAULT_SHINGLE_LEN = 20


@dataclass(frozen=True)
class SentenceMatch:
    doc_id: str
    grade: Grade


class SentenceIndex:
    def __init__(self, key: bytes, shingle_len: int, table: dict[str, tuple[Grade, frozenset[str]]]) -> None:
        self._key = key
        self.shingle_len = shingle_len
        self._table = table

    @classmethod
    def build(cls, documents: Iterable[tuple[str, Grade, str]], key: bytes, shingle_len: int = DEFAULT_SHINGLE_LEN) -> "SentenceIndex":
        """documents: (자료 ID, 등록 등급, 본문). 프로비저닝 때 한 번 만들고, dlp-svc 는 HMAC 표만 받는다."""
        open_digests: set[str] = set()
        table: dict[str, tuple[Grade, set[str]]] = {}
        for doc_id, doc_grade, content in documents:
            digests = cls._digests(key, content, shingle_len)
            if doc_grade == Grade.O:
                open_digests |= digests
                continue
            for d in digests:
                grade, docs = table.get(d, (doc_grade, set()))
                docs.add(doc_id)
                table[d] = (max(grade, doc_grade), docs)
        frozen = {d: (g, frozenset(docs)) for d, (g, docs) in table.items() if d not in open_digests}
        return cls(key, shingle_len, frozen)

    def to_record(self) -> dict:
        """상태 파일 형식. 원문 없이 HMAC 값, 등급, 자료 ID 만 담는다."""
        table = {d: [str(g), sorted(docs)] for d, (g, docs) in sorted(self._table.items())}
        return {"index_version": "1", "shingle_len": self.shingle_len, "table": table, "table_hash": hash_obj(table)}

    @classmethod
    def from_record(cls, record: dict, key: bytes) -> "SentenceIndex":
        table = record["table"]
        if hash_obj(table) != record["table_hash"]:
            raise ValueError("문구 지문 색인 해시 불일치")
        frozen = {d: (Grade.parse(g), frozenset(docs)) for d, (g, docs) in table.items()}
        return cls(key, int(record["shingle_len"]), frozen)

    @staticmethod
    def _digests(key: bytes, text: str, k: int) -> set[str]:
        norm = normalize_for_matching(text)
        if len(norm) < k:
            return set()
        return {hmac_hex(key, norm[i : i + k].encode("utf-8")) for i in range(len(norm) - k + 1)}

    def match(self, text: str) -> list[SentenceMatch]:
        hits: dict[str, Grade] = {}
        for d in self._digests(self._key, text, self.shingle_len):
            found = self._table.get(d)
            if found is None:
                continue
            grade, docs = found
            for doc_id in docs:
                hits[doc_id] = max(hits.get(doc_id, grade), grade)
        return [SentenceMatch(doc_id, grade) for doc_id, grade in sorted(hits.items())]
