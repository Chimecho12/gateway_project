"""확인서·처리 증거·응답을 서로 묶는 해시 규칙(분석서 4.6.6).

  salt            = HMAC-SHA256(기관 HMAC 하위 키 "body-salt", request_id)
  body_digest     = SHA-256(salt || JCS(재조립 본문))
  xcert_hash      = SHA-256(JCS(노드로 보낸 확인서, 서명 포함))
  response_digest = SHA-256(JCS(응답 본문에서 n2sf_evidence를 뺀 객체))

게이트웨이(core)와 노드가 같은 함수를 써야 대조가 맞는다. 노드는 common에만 의존한다.
"""
from __future__ import annotations

from .canonical import canonical_json, hash_obj, salted_digest
from .grade import Grade

EVIDENCE_FIELD = "n2sf_evidence"


def body_digest(salt_hex: str, body: dict) -> str:
    return salted_digest(salt_hex, canonical_json(body))


def certificate_hash(cert: dict) -> str:
    return hash_obj(cert)


def response_object(payload: dict) -> dict:
    """처리 증거가 서명하는 응답 객체. 증거 필드만 뺀다."""
    return {k: v for k, v in payload.items() if k != EVIDENCE_FIELD}


def response_digest(payload: dict) -> str:
    return hash_obj(response_object(payload))


def grade_of(cert: dict) -> Grade:
    return Grade.parse(cert["aggregate_grade"])


def bytes_bucket(size: int, floor: int = 1024) -> int:
    """텔레메트리용 크기 구간. 정확한 바이트 수 대신 2의 거듭제곱 구간만 남긴다."""
    bucket = floor
    while bucket < size:
        bucket *= 2
    return bucket
