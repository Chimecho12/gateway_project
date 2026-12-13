"""노드 처리 증거 v1(FR-NOD-03·04, DR-SCH-05).

노드는 '어느 확인서의 요청을 받아, 어떤 본문을 처리하고, 어떤 응답을 냈는가'와 서빙한 모델 파일 해시를
노드 증거 키로 서명해 응답 본문의 n2sf_evidence 필드에 넣는다(응답 캡슐 안).
게이트웨이는 이 증거를 보낸 확인서와 맞대어 본 뒤에만 응답을 업무망으로 들인다.
"""
from __future__ import annotations

import time
from typing import Callable

from backend.common.binding import EVIDENCE_FIELD, body_digest, certificate_hash, response_digest
from backend.common.signing import SigningKey, sign_detached

EVIDENCE_VERSION = "1"


def build_evidence(
    key: SigningKey,
    *,
    cert: dict,
    salt_hex: str,
    body: dict,
    response: dict,
    model_id: str,
    model_hash: str,
    clock: Callable[[], float] = time.time,
    nonce: str | None = None,
    processed_at: int | None = None,
) -> dict:
    """nonce·processed_at 을 따로 주는 것은 공격 훅(R02 오래된 증거 재사용) 시험에서만 쓴다."""
    return sign_detached(
        key,
        {
            "evidence_version": EVIDENCE_VERSION,
            "xcert_hash": certificate_hash(cert),
            "request_digest": body_digest(salt_hex, body),
            "response_digest": response_digest(response),
            "model_id": model_id,
            "model_hash": model_hash,
            "node_kid": key.key_id,
            "nonce": cert["nonce"] if nonce is None else nonce,
            "processed_at": int(clock()) if processed_at is None else int(processed_at),
        },
    )


def attach(response: dict, evidence: dict) -> dict:
    return {**response, EVIDENCE_FIELD: evidence}
