"""완전 피복 대조.

클라이언트가 보낸 messages와 게이트웨이 재조립본을 정규화 후 비교한다.
같으면 전송될 모든 바이트가 등급이 정해진 구성요소로 설명된다는 뜻이다.
다르면 매니페스트 밖 내용이 섞인 것이므로 D-COV로 판정한다.
"""
from __future__ import annotations

from dataclasses import dataclass

from backend.common.canonical import canonical_json
from backend.common.text import normalize_content


@dataclass(frozen=True)
class CoverageResult:
    covered: bool
    first_diff_index: int | None
    client_count: int
    rendered_count: int


def _normalize(messages: list[dict]) -> list[dict]:
    return [{"role": m["role"], "content": normalize_content(m["content"])} for m in messages]


def check_coverage(client_messages: list[dict], rendered: list[dict]) -> CoverageResult:
    a, b = _normalize(client_messages), _normalize(rendered)
    if canonical_json(a) == canonical_json(b):
        return CoverageResult(True, None, len(a), len(b))
    first = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    return CoverageResult(False, first, len(a), len(b))
