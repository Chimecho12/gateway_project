"""세션 하한과 응답 원장.

R4: 한 세션에 들어온 최고 등급은 내려가지 않는다(세션 하한).
적용 범위(R1-L10): 하한은 매니페스트의 session_id(기관 HMAC 으로 바꾼 session_key) 하나에 묶인다. 새 session_id 로 시작한
세션은 O 에서 시작한다. 그 대신 이전 대화를 다시 보내는 구성요소(history)는 응답 원장의 등급을 그대로 근거로 삼고
다른 세션의 턴이면 OTHER_SESSION 으로 표시되므로, 세션을 바꿔도 이전 응답의 등급은 내려가지 않는다.
세션 하한은 core 프로세스 메모리에 있다(재시작하면 비워진다).
응답 원장은 전달된 턴의 렌더링 본문·응답·등급을 확인서 해시로 묶어 메모리에 보관한다(이전 대화 대조용).
오래 남기는 등급 이력은 원문 없이 봉인 저장소의 등급 이력 원장(records.GRADES_FILE)에 따로 쓴다(FR-VER-09, NFR-SEC-02).
이전 대화를 다시 보낼 때는 원장의 기록이 등급의 근거가 되므로, 클라이언트가 등급을 낮춰 붙일 수 없다.
"""
from __future__ import annotations

from dataclasses import dataclass

from backend.common.canonical import hmac_hex
from backend.common.grade import Grade


@dataclass(frozen=True)
class LedgerEntry:
    turn_ref: str  # 해당 턴 확인서 해시
    session_key: str
    rendered_user: str
    response_text: str
    response_sha256: str
    grade: Grade


class LowerFloor(ValueError):
    """세션 하한을 내리는 갱신(실패 시 닫힘)."""


class SessionStore:
    def __init__(self, key: bytes) -> None:
        self._key = key
        self._floor: dict[str, Grade] = {}
        self._last_cert: dict[str, str] = {}

    def session_key(self, session_id: str) -> str:
        """감사 기록에는 세션 ID 원문 대신 기관 키 HMAC만 남긴다."""
        return hmac_hex(self._key, session_id.encode("utf-8"))

    def floor(self, session_id: str) -> Grade:
        return self._floor.get(self.session_key(session_id), Grade.O)

    def floor_by_key(self, session_key: str) -> Grade:
        return self._floor.get(session_key, Grade.O)

    def last_cert(self, session_id: str) -> str | None:
        return self._last_cert.get(self.session_key(session_id))

    def advance(self, session_id: str, grade: Grade, cert_hash: str) -> None:
        self.advance_by_key(self.session_key(session_id), grade, cert_hash)

    def advance_by_key(self, session_key: str, grade: Grade, cert_hash: str) -> None:
        """확인서에 남은 세션 HMAC으로 갱신한다(원문 세션 ID 없이 반입 처리 가능).

        grade 는 dlp-svc 가 정한 요청 등급(확인서 등급)을 그대로 대입한다. 게이트웨이는 등급을 합치지 않는다(R2-M6).
        5단계가 '요청 등급 >= 세션 하한' 이 아니면 B-ERR 로 막으므로 대입은 하한을 내리지 않는다. 그 사이 같은 세션의
        다른 요청이 하한을 올렸다면(동시 처리) 대입이 하한을 내리게 되므로 LowerFloor 로 거부한다(호출자는 B-ERR)."""
        if grade < self._floor.get(session_key, Grade.O):
            raise LowerFloor("세션 하한보다 낮은 등급으로 갱신하려 함")
        self._floor[session_key] = grade
        self._last_cert[session_key] = cert_hash


class ResponseLedger:
    def __init__(self) -> None:
        self._entries: dict[str, LedgerEntry] = {}

    def add(self, entry: LedgerEntry) -> None:
        self._entries[entry.turn_ref] = entry

    def get(self, turn_ref: str) -> LedgerEntry | None:
        return self._entries.get(turn_ref)
