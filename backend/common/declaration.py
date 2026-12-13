"""자유 입력의 작성자 선언.

문서 기안자가 공개 구분을 정하는 관행을 프롬프트에 옮긴 것이다.
선언은 '정확한 분류'가 아니라 '책임 주체가 정해진 분류'를 보장한다.
서명 대상에 request_id와 본문 해시를 넣어, 다른 요청이나 다른 본문에 선언을 옮겨 붙이지 못하게 한다.
"""
from __future__ import annotations

from dataclasses import dataclass

from backend.common.canonical import canonical_json, hash_text
from backend.common.grade import Grade
from backend.common.text import normalize_content


@dataclass(frozen=True)
class Attestation:
    code: str
    grade: Grade
    statement: str


# 확인 문구 목록. 화면에서는 체크 한 번으로 고르는 항목이다.
ATTESTATIONS: dict[str, Attestation] = {
    a.code: a
    for a in [
        Attestation("ATT-O-01", Grade.O, "정보공개법 제9조제1항 각 호, 비밀·대외비에 해당하는 내용이 없음을 확인함"),
        Attestation("ATT-S-01", Grade.S, "정보공개법 제9조제1항 제5호부터 제8호까지에 해당할 수 있는 내용을 포함함"),
        Attestation("ATT-C-01", Grade.C, "비밀·대외비 또는 정보공개법 제9조제1항 제1호부터 제4호까지에 해당하는 내용을 포함함"),
    ]
}


def declaration_payload(*, request_id: str, cid: str, text: str, declared_grade: str, attestation: str, declarant_id: str) -> bytes:
    return canonical_json(
        {
            "request_id": request_id,
            "cid": cid,
            "text_sha256": hash_text(normalize_content(text)),
            "declared_grade": declared_grade,
            "attestation": attestation,
            "declarant_id": declarant_id,
        }
    )
