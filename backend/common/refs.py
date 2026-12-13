"""기관 HMAC 키로 만드는 참조값.

요청 ID, 단말 ID, 사용자 sub 원값은 경계 VM 밖은 물론 판정 기록·텔레메트리·확인서에도 남기지 않는다.
대신 용도별 하위 키(derive_key)로 만든 HMAC 값만 쓴다. 같은 원값은 늘 같은 참조값이 되므로
기록끼리 대조는 되지만, 키가 없으면 원값을 되돌릴 수 없다.
"""
from __future__ import annotations

from .canonical import derive_key, hmac_hex

LABELS = ("request-ref", "terminal-ref", "user-ref", "body-salt", "session", "actor-ref")


class InstitutionRefs:
    def __init__(self, hmac_master: bytes) -> None:
        if len(hmac_master) < 32:
            raise ValueError("기관 HMAC 키는 32바이트 이상이어야 한다")
        self._keys = {label: derive_key(hmac_master, label) for label in LABELS}

    def key(self, label: str) -> bytes:
        return self._keys[label]

    def _ref(self, label: str, value: str) -> str:
        return hmac_hex(self._keys[label], value.encode("utf-8"))

    def request_ref(self, request_id: str) -> str:
        return self._ref("request-ref", request_id)

    def terminal_ref(self, terminal_id: str) -> str:
        return self._ref("terminal-ref", terminal_id)

    def user_ref(self, sub: str) -> str:
        return self._ref("user-ref", sub)

    def actor_ref(self, sub: str) -> str:
        """관제 경보 묶음용(PC01, R2-L6). 판정 기록의 user_ref 와 다른 하위 키라서 둘을 이어 볼 수 없다."""
        return self._ref("actor-ref", sub)

    def body_salt(self, request_id: str) -> str:
        return self._ref("body-salt", request_id)
