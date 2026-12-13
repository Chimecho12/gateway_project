"""기관 HMAC 키로 만드는 참조값.

요청 ID, 단말 ID, 사용자 sub 원값은 경계 VM 밖은 물론 판정 기록·텔레메트리·확인서에도 남기지 않는다.
대신 용도별 하위 키(derive_key)로 만든 HMAC 값만 쓴다. 같은 원값은 늘 같은 참조값이 되므로
기록끼리 대조는 되지만, 키가 없으면 원값을 되돌릴 수 없다.

키 판(GOV-PRV-01): 기관 HMAC 키에는 키 ID(kid, 예: HMAC-01)가 있고 판정 기록은 그 키 ID(ref_kid)를 함께 남긴다.
키를 바꾸면(lab.tools.rotate_hmac) 새 기록의 참조값이 달라지므로, 옛 기록과 대조할 때는 접근 통제 보관소
(keys/hmac_retired.json, core 는 읽지 않는다)의 옛 키로 같은 원값의 옛 참조값을 만들어 찾는다(candidates).
키 파일 형식: {"kid": "HMAC-01", "key": base64} (판 1 형식 {"key": base64} 는 키 ID HMAC-01 로 읽는다)
"""
from __future__ import annotations

import base64
import json
from pathlib import Path

from .canonical import derive_key, hmac_hex

LABELS = ("request-ref", "terminal-ref", "user-ref", "body-salt", "session", "actor-ref")
DEFAULT_KID = "HMAC-01"
KEY_FILE = "hmac_key.json"  # core/keys/
RETIRED_FILE = "hmac_retired.json"  # core/keys/, 교체 도구만 읽고 쓴다(core 는 읽지 않는다)


class InstitutionRefs:
    def __init__(self, hmac_master: bytes, kid: str = DEFAULT_KID) -> None:
        if len(hmac_master) < 32:
            raise ValueError("기관 HMAC 키는 32바이트 이상이어야 한다")
        if not kid or len(kid) > 32:
            raise ValueError("기관 HMAC 키 ID 형식 오류")
        self.kid = kid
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

    def ref(self, label: str, value: str) -> str:
        if label not in ("request-ref", "terminal-ref", "user-ref"):
            raise ValueError("대조용 참조값 종류는 request-ref, terminal-ref, user-ref 만")
        return self._ref(label, value)


def parse_key_record(record: dict) -> tuple[str, bytes]:
    if not isinstance(record, dict) or not isinstance(record.get("key"), str):
        raise ValueError("기관 HMAC 키 파일 형식 오류")
    return str(record.get("kid") or DEFAULT_KID), base64.b64decode(record["key"], validate=True)


def load_refs(path: Path) -> InstitutionRefs:
    kid, master = parse_key_record(json.loads(path.read_text(encoding="utf-8")))
    return InstitutionRefs(master, kid)


def candidates(active: InstitutionRefs, retired: list[InstitutionRefs], label: str, value: str) -> list[dict]:
    """같은 원값의 참조값을 지금 키와 옛 키마다 만든다(옛 기록 대조, GOV-PRV-01). 원값은 돌려주지 않는다."""
    return [{"kid": r.kid, "ref": r.ref(label, value), "active": r is active} for r in [active, *retired]]
