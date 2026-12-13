"""단말 상태 단계(FR-GW-05 2단계).

단말 상태 확인(FR-ICN-01)은 12/7 뒤 항목이다. 이번에는 단계 자리만 두고 '미확인'을 기록하며,
요청을 막지 않는다. 단계를 건너뛰는 설정은 두지 않는다. 확인 결과는 해시로만 확인서에 넣는다.
"""
from __future__ import annotations

from typing import Protocol

from backend.common.canonical import hash_obj

UNKNOWN = "unknown"


class PostureSource(Protocol):
    def state(self, terminal_ref: str) -> dict: ...


class UnknownPosture:
    """12/7 전 기본 구현: 모든 단말을 '미확인'으로 돌려준다."""

    def state(self, terminal_ref: str) -> dict:
        return {"posture_version": "0", "state": UNKNOWN}


def posture_hash(state: dict) -> str:
    return hash_obj(state)
