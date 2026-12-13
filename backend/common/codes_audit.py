"""사후 표본 감사 결과 코드 사전(FR-DPC-01, 분석서 8.5).

실시간 판정 코드 사전(backend.common.codes.CODES)과 따로 둔다. 감사 코드는 판정 기록 codes 칸에 넣지 않고(action_of 에 영향 없음),
판정 기록에 붙는 감사 첨부(audit)와 감사 대장에만 쓴다. 한 표본에 개별 코드(A-*)는 하나, n건 창 집계는 G-* 하나다.
follow_up 은 사람에게 보일 후속 조치(제안만. 정지는 사람이 control 에서 결정한다).
"""
from __future__ import annotations

from dataclasses import asdict, dataclass

AUDIT_DICTIONARY_VERSION = "1"


@dataclass(frozen=True)
class AuditCode:
    code: str
    scope: str  # sample(개별) | aggregate(집계)
    meaning: str
    condition: str
    follow_up: str
    proposal: str | None = None  # suspend_destination | check_prover | None


AUDIT_CODES: dict[str, AuditCode] = {c.code: c for c in (
    AuditCode("A-OK", "sample", "일치", "검증 성공, 증명된 출력과 서빙 출력이 같음(Gemma 3 는 증명 쪽 뒤 이어짐 허용)", "없음"),
    AuditCode("A-QNT", "sample", "정수·실수 불일치(정직)", "검증 성공, 출력 다름, 보조 판정에서 서빙 출력 = 승인 실수 모델 출력", "기준선 누적"),
    AuditCode("A-MDL", "sample", "모델 불일치", "검증 성공, 출력 다름, 보조 판정에서 서빙 출력 ≠ 승인 실수 모델 출력", "목적지 정지 제안",
              "suspend_destination"),
    AuditCode("A-UNK", "sample", "불일치(개별 판단 불가)", "검증 성공, 출력 다름, 보조 판정 없음(O 모드)", "집계 판정으로"),
    AuditCode("A-VRF", "sample", "검증 실패", "verify 종료 코드 ≠ 0, 키·창·EOS 불일치, 프롬프트 불일치", "2건 이상이면 증명자 점검 제안",
              "check_prover"),
    AuditCode("A-BND", "sample", "결속 실패", "다이제스트 재계산 또는 토큰 왕복 확인 실패", "저장소·노드 메타데이터 점검"),
    AuditCode("A-ERR", "sample", "도구·자원 오류", "메모리 부족, 시간 초과, 실행 오류(재시도 1회 뒤)", "자원 점검"),
    AuditCode("A-EXP", "sample", "기한 초과", "보관 기한 안에 감사하지 못함(게이트웨이가 씀)", "표본 상한 재조정"),
    AuditCode("G-OK", "aggregate", "집계 정상", "최근 n건 불일치 수 < m*", "없음"),
    AuditCode("G-ALM", "aggregate", "집계 경보", "최근 n건 불일치 수 ≥ m*", "목적지 정지 제안, 기준선 재측정", "suspend_destination"),
)}
SAMPLE_CODES = tuple(c for c, v in AUDIT_CODES.items() if v.scope == "sample")
TEAMPC_CODES = ("A-OK", "A-QNT", "A-MDL", "A-UNK", "A-VRF", "A-BND", "A-ERR")  # 팀 PC 결과(IF-DP-08)가 낼 수 있는 코드
MISMATCH_CODES = ("A-QNT", "A-MDL", "A-UNK")  # 집계에서 불일치로 세는 코드(검증 성공 + 출력 다름)
TRUST_MODES = ("L",)  # 이 실습은 L 모드(기관 자체 증명. 출력이 다르면 승인 실수 모델로 보조 판정)만 쓴다


def audit_dictionary() -> dict:
    """화면·관제용 내보내기."""
    return {"dictionary_version": AUDIT_DICTIONARY_VERSION, "codes": [asdict(c) for c in AUDIT_CODES.values()]}
