"""노드 추론 전 사전 확인.

OHTTP 캡슐을 푼 직후, 모델에 넘기기 전에 실행한다(TEE 안).
확인서가 없거나 맞지 않는 요청은 처리하지 않으므로, 게이트웨이를 거치지 않은 요청(검사 우회)을
목적지에서 거부한다. 재전송 거부는 RFC 9458 6.5절에 따라 서버 측 책임으로 여기서 처리한다.
노드는 backend.common 에만 의존한다(분석서 3.1.1).

외부 노드(external=True)는 외부용 확인서(backend.common.xcert, 분석서 4.6.2 계약 xcert_version "1")만 받는다.
dest_id 는 이 노드의 공용 식별자(모든 기관이 같은 값, 예 node-01)와 비교한다(FR-NOD-02).
  N-SIG  외부용 확인서가 아님, FR-CRT-04 금지 필드, 스키마·시각 양자화 위반, 공용 경계 링 밖 키(기관별 키), 서명 불일치
  N-DST  목적지가 이 노드가 아님
  N-GRD  확인서의 등급 상한이 이 노드 상한보다 높음
  N-EXP  시한 밖(만료, 또는 발급 시각이 허용 오차보다 미래)
  N-RPL  같은 nonce 재사용
  N-DIG  확인서 안의 salt(base64url 32바이트)로 다시 계산한 본문 결속이 다름(검사 뒤 본문 바꿔치기, C06)
내부 노드(external=False)는 기관 확인서 키로 서명한 내부 확인서를 받는다(기관 안, 따로 받은 salt 로 결속 확인).
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable

from backend.common import xcert
from backend.common.binding import body_digest, grade_of
from backend.common.grade import Grade
from backend.common.replay import ReplayLedger
from backend.common.signing import KeyRing, verify_object

FUTURE_SKEW_SECONDS = 30


@dataclass(frozen=True)
class PrecheckResult:
    ok: bool
    code: str


class NodePrecheck:
    def __init__(self, dest_id: str, grade_ceiling: Grade, gateway_keys: KeyRing, clock: Callable[[], float] = time.time, *,
                 external: bool = False, ledger: ReplayLedger | None = None) -> None:
        self._dest_id = dest_id
        self._ceiling = grade_ceiling
        self._gateway_keys = gateway_keys
        self._clock = clock
        self._external = external
        # 확인서 nonce 장부(R2-L1). 서비스는 파일 장부(재시작에도 유지) 또는 재시작 울타리를 준다. 없으면 메모리(시험).
        self._nonces = ledger if ledger is not None else ReplayLedger(clock=clock)

    @property
    def external(self) -> bool:
        return self._external

    def check(self, cert: dict, salt_hex: str | None, body: dict) -> PrecheckResult:
        if self._external:
            if not xcert.is_xcert(cert) or xcert.problem(cert, self._gateway_keys) is not None:
                return PrecheckResult(False, "N-SIG")
            grade = Grade.parse(cert["grade_ceiling"])
            salt_hex = xcert.salt_hex(cert)
        else:
            if not isinstance(cert, dict) or xcert.is_xcert(cert) or not verify_object(self._gateway_keys, cert):
                return PrecheckResult(False, "N-SIG")
            grade = grade_of(cert)
        if cert.get("dest_id") != self._dest_id:
            return PrecheckResult(False, "N-DST")
        if grade > self._ceiling:
            return PrecheckResult(False, "N-GRD")
        now = int(self._clock())
        if now > cert["expires_at"] or cert["issued_at"] > now + FUTURE_SKEW_SECONDS:
            return PrecheckResult(False, "N-EXP")
        if cert["nonce"] in self._nonces:
            return PrecheckResult(False, "N-RPL")
        if not isinstance(salt_hex, str) or body_digest(salt_hex, body) != cert["body_digest"]:
            return PrecheckResult(False, "N-DIG")
        # 만료된 번호는 N-EXP 로 어차피 거부되므로 장부가 지운다. 기록 실패·재시작 울타리 앞이면 재사용으로 본다(닫힘).
        if not self._nonces.consume(cert["nonce"], at=float(cert["issued_at"]), expires_at=float(cert["expires_at"]) + FUTURE_SKEW_SECONDS):
            return PrecheckResult(False, "N-RPL")
        return PrecheckResult(True, "N-OK")

    def ledger_stats(self) -> dict:
        return self._nonces.stats()
