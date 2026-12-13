"""판정 코드 사전(요구사항 정의서 부록 6, 분석서 4.7.1, DR-SCH-10).

코드 → 단계 → 의미 → 조치 → 통제 ID 를 한 곳에 둔다. 게이트웨이·관제·화면이 같은 사전을 쓴다.
통제 ID 는 원문으로 확인된 IF-2, IF-14, N2SF-ORG1-1, N2SF-ORG1-2 만 채우고,
나머지는 부록 1 대응을 확인하지 못했으므로 "부록 1 확인 필요"를 그대로 둔다(NFR-POL-07).

조치(action)
  PASS   전달 허용
  BLOCK  차단
  HOLD   보류(사람 확인 전까지 보내지 않음)
  RECORD 기록만 하고 처리에는 영향을 주지 않음(엔진 근거 코드)

dlp-svc 응답을 코드로 옮기는 대응은 이 파일의 고정 표(FLAG_CODES, REASON_CODES)로만 한다.
게이트웨이는 등급을 다시 계산하거나 올리지 않는다(FR-CHK-02, NFR-MAI-06).
"""
from __future__ import annotations

from dataclasses import asdict, dataclass

DICTIONARY_VERSION = "1"
CONTROL_TBD = "부록 1 확인 필요"


@dataclass(frozen=True)
class CodeInfo:
    code: str
    stage: str  # 반출 | 송신 | 전송 | 노드 | 반입 | 엔진 근거 | 실습
    action: str  # PASS | BLOCK | HOLD | RECORD
    meaning: str
    control_id: str
    basis: str
    in_appendix6: bool = True


def _c(code: str, stage: str, action: str, meaning: str, control_id: str, basis: str, in_appendix6: bool = True) -> CodeInfo:
    return CodeInfo(code, stage, action, meaning, control_id, basis, in_appendix6)


CODES: dict[str, CodeInfo] = {
    c.code: c
    for c in [
        _c("PASS", "반출", "PASS", "전달 허용", "-", "-"),
        # 반출(경계 core)
        _c("B-AUT", "반출", "BLOCK", "사용자 토큰이 없거나 만료·변조됨, 허용 역할 없음, 단말 인증서 없음·폐기", CONTROL_TBD,
           "FR-GW-03 OIDC 토큰 검증, FR-GW-02 단말 mTLS; 인증 계열"),
        _c("B-DEV", "반출", "BLOCK", "단말 상태 확인 실패(보고 없음·heartbeat 시한 초과·규칙 불일치·격리)", CONTROL_TBD,
           "FR-GW-05 2단계, FR-ICN-01·NFR-AVL-04; 인증·분리 계열"),
        _c("B-SCH", "반출", "BLOCK", "스키마·허용 필드·슬롯 형식·템플릿 위반(stream·tools 포함)", CONTROL_TBD, "CDS 변환·검증(구조와 필드 값 검증)"),
        _c("D-COV", "반출", "BLOCK", "매니페스트에 없는 내용이 messages에 포함됨", CONTROL_TBD, "CDS 프로토콜 단절, 매니페스트 완전 피복; 후보 IF-14"),
        _c("B-GRD", "반출", "BLOCK", "요청 등급이 목적지 등급 상한을 넘음", "IF-14", "기본지침 제66조 ④, 제39조의3"),
        _c("D-LBL", "반출", "RECORD", "클라이언트 표지가 결정 등급보다 낮음(결정 등급 적용)", CONTROL_TBD, "부분 표시와 결정 등급 대조; 데이터 계열"),
        _c("B-UNR", "반출", "HOLD", "라벨을 읽을 수 없음(미등록 자료, 버전 불일치, 확인 안 되는 이전 대화)", CONTROL_TBD, "기본지침 제39조의2(분류 의무); 데이터 계열"),
        _c("B-HLD", "반출", "HOLD", "경보 규칙 등급이 목적지 상한을 넘어 보류(등급은 바꾸지 않음)", "IF-14", "IF-14, 결정·경보 분리"),
        _c("B-RSK", "반출", "BLOCK", "위험 요청(지시 주입·시스템 프롬프트 유출 시도 등)", CONTROL_TBD, "프롬프트 검사; 후보 IF-14"),
        _c("B-APV", "반출", "BLOCK", "승인되지 않았거나 정지된 목적지·모델", CONTROL_TBD, "정책 묶음 승인 목록(FR-OPS-04)"),
        _c("B-ERR", "반출", "BLOCK", "내부 오류·시간 초과·dlp-svc 무응답으로 실패 시 차단", CONTROL_TBD, "실패 시 차단 원칙(NFR-AVL-02)"),
        # 송신(경계 egress)
        _c("B-PTH", "송신", "BLOCK", "정책이 허용하지 않는 경로(OHTTP 필수인데 평문, 실험 정책 없이 OHTTP 단독)", CONTROL_TBD, "FR-ENC-09, FR-ENC-10; 후보 IF-2"),
        _c("B-KEY", "송신", "BLOCK", "목적지 키 설정이 고정값과 다름", CONTROL_TBD, "FR-ENC-10 키 고정"),
        _c("B-IDN", "송신", "BLOCK", "기관 식별 필드가 바깥으로 나감(캡슐 안 헤더 허용 목록 밖, 외부용 확인서 스키마·금지 필드·공용 경계 서명 위반, 실험 정책 없는 현행 확인서)", CONTROL_TBD, "FR-ENC-10, FR-CRT-04·06·08·09; 자체 통제 가칭 N2SF-ORG2-4 제안"),
        # 전송(사업자 구간)
        _c("B-TRN", "전송", "BLOCK", "전송 구간 실패 또는 노드 거부(세부 코드 T-*, N-*가 함께 기록됨)", CONTROL_TBD, "사업자 구간 변조·재전송·목적지 오류; 무결성 계열"),
        _c("T-REQ", "전송", "BLOCK", "노드가 요청 캡슐을 열지 못함(전송 중 변조 의심)", CONTROL_TBD, "RFC 9458 캡슐 무결성; 무결성 계열"),
        _c("T-RES", "전송", "BLOCK", "게이트웨이가 응답 캡슐을 열지 못함(전송 중 변조 의심)", CONTROL_TBD, "RFC 9458 캡슐 무결성; 무결성 계열"),
        # 노드 사전 확인
        _c("N-SIG", "노드", "BLOCK", "확인서 서명 불일치(게이트웨이를 거치지 않은 요청, 외부 노드는 공용 경계 키로 서명한 외부용 확인서만 받음)", CONTROL_TBD, "검사 우회의 목적지 차단, FR-CRT-06; 자체 통제 N2SF-ORG2 제안"),
        _c("N-DST", "노드", "BLOCK", "확인서의 목적지가 자신이 아님", CONTROL_TBD, "목적지 바꿔치기; 자체 통제 N2SF-ORG2 제안"),
        _c("N-GRD", "노드", "BLOCK", "확인서 등급이 노드 상한 초과", CONTROL_TBD, "기본지침 제66조 ④; 자체 통제 N2SF-ORG2 제안"),
        _c("N-EXP", "노드", "BLOCK", "확인서 유효기간 경과", CONTROL_TBD, "재전송 방지; 자체 통제 N2SF-ORG2 제안"),
        _c("N-RPL", "노드", "BLOCK", "이미 쓴 확인서 번호(재전송)", CONTROL_TBD, "RFC 9458 6.5절(재전송 거부는 서버 책임)"),
        _c("N-DIG", "노드", "BLOCK", "받은 본문이 확인서의 본문 해시와 다름", CONTROL_TBD, "검사 후 바꿔치기; 자체 통제 N2SF-ORG2 제안"),
        # 반입(응답)
        _c("D-EVI", "반입", "BLOCK", "처리 증거가 없거나 형식이 틀림, 서명된 응답과 받은 응답이 다름", CONTROL_TBD, "확인서와 처리 증거의 건별 대조(FR-VER-02 1·6단계); 자체 통제 N2SF-ORG2 제안"),
        _c("D-FNO", "반입", "BLOCK", "증거 서명 키가 승인 목록에 없음(또는 그 키로 검증되지 않음)", CONTROL_TBD, "FR-VER-02 2단계, 승인 노드 키"),
        _c("D-DRF", "반입", "BLOCK", "증거의 모델 해시가 승인 모델 목록에 없음", CONTROL_TBD, "FR-VER-02 3단계, 승인 모델"),
        _c("D-SWP", "반입", "BLOCK", "증거가 보낸 확인서·본문과 묶이지 않음(xcert_hash, request_digest, 커밋먼트 열기)", CONTROL_TBD, "FR-VER-02 4단계, FR-CRT-05; 자체 통제 N2SF-ORG2 제안"),
        _c("D-RPL", "반입", "BLOCK", "증거 nonce 불일치·재사용 또는 처리 시각이 시한 밖", CONTROL_TBD, "FR-VER-02 5단계"),
        # 엔진 근거(dlp-svc 근거를 옮긴 기록 코드)
        _c("I-EVD", "엔진 근거", "RECORD", "결정 규칙의 근거로 등급 상향", "IF-14", "등급 근거 기준집, 기본지침 제2조 정의"),
        _c("D-EVD", "엔진 근거", "RECORD", "작성자 선언·클라이언트 표지보다 정적 근거 등급이 높음", "IF-14", "책임 추적, 기본지침 제39조의2"),
        _c("I-UPG", "엔진 근거", "RECORD", "등록 S·C 문장 일치로 등급 상향", "IF-14", "기본지침 제2조 민감등급 다목"),
        _c("D-REG", "엔진 근거", "RECORD", "등록부 등급보다 높은 정적 근거가 나온 자료(등록부 재분류 요청)", "IF-14", "N2SF 2단계 산출물 정합성", False),
        # 실습 보조 코드(부록 6 미수록, 실습 코드 유지)
        _c("N-OK", "실습", "PASS", "노드 사전 확인 통과", "-", "-", False),
        _c("T-NET", "실습", "BLOCK", "중계 구간 연결 실패 또는 응답 없음", CONTROL_TBD, "가용성", False),
        _c("R-LIM", "실습", "BLOCK", "응답 형식·크기 위반(반입 거부)", CONTROL_TBD, "CDS 반입 흐름 검증", False),
        # SDPN 하이브리드 라우팅(중간평가 설계: 등급 + 단말 신뢰도 → 외부·내부·Restrict·격리, 부록 6 미수록)
        _c("S-INT", "SDPN", "RECORD", "S 등급 질의를 내부 AI(int-ai)로 배정(외부 요청을 내부로)", CONTROL_TBD, "SDPN 동적 할당: S + TS≥θ1", False),
        _c("S-RST", "SDPN", "RECORD", "Restrict: 신뢰도 θ1 미만 또는 외부 정지로 내부 AI 로 전환·집중 감시", CONTROL_TBD, "SDPN 동적 할당: θ2≤TS<θ1", False),
        _c("S-QRN", "SDPN", "BLOCK", "격리: 신뢰도 θ2 미만 + 위험 행위 확인, 단말의 AI 경로 전부 차단(두 관리자 승인으로 해제)", CONTROL_TBD,
           "SDPN 동적 할당: TS<θ2 ∧ q(u)=1", False),
        _c("R-THR", "반입", "BLOCK", "외부 응답에서 위협 행위 탐지(지시 주입·악성 명령·자격 증명 요구·외부 전송 유도)", CONTROL_TBD,
           "반입 내용 검사, 같은 단말 신뢰도에 반영", False),
    ]
}

# 폐기 코드 → 대체 코드(부록 6). 대체가 없으면 None.
RETIRED: dict[str, str | None] = {
    "D-INS": None,
    "D-DST": None,
    "D-SPL": None,
    "D-UNC": None,
    "D-RSP": "D-EVI",
    "B-NOD": "B-APV",
    "B-UNS": "B-SCH",
    "B-LIM": "B-SCH",
}

# 부록 8 에서 원문으로 확인된 근거 대응(확인서·반입 라벨 등)
CONFIRMED_CONTROLS = {
    "IF-2": "기관 안 TLS 종단 후 검사, 검사 결과 확인서(증적: dlp.findings_digest, inspection_point)",
    "IF-14": "B-GRD, B-HLD, B-RSK, D-COV 와 엔진 근거",
    "N2SF-ORG1-1": "응답 반입 등급 상속(반입 라벨)",
    "N2SF-ORG1-2": "응답 반입 이력(응답 원장)",
}

# dlp-svc 응답 → 코드 고정 표(DR-SCH-02 contract 1.1)
FLAG_CODES: dict[str, str] = {
    "LABEL_BELOW": "D-LBL",
    "FINGERPRINT_RAISED": "I-UPG",
    "RULE_RAISED": "I-EVD",
    "RULE_ABOVE_LABEL": "D-EVD",
    "REGISTRY_RECLASSIFY": "D-REG",
}
FLAG_ORDER = ("LABEL_BELOW", "FINGERPRINT_RAISED", "RULE_RAISED", "RULE_ABOVE_LABEL", "REGISTRY_RECLASSIFY")
# 코드로 옮기지 않고 기록에만 남기는 구성요소 표시
INFO_FLAGS = frozenset({"DEFAULT_GRADE", "OTHER_SESSION"})

REASON_CODES: dict[str, str] = {
    "UNLABELED": "B-UNR",
    "GRADE_OVER_CEILING": "B-GRD",
    "ADVISORY": "B-HLD",
    "RISK": "B-RSK",
}
REASON_ORDER = ("UNLABELED", "GRADE_OVER_CEILING", "ADVISORY", "RISK")
VERDICTS = ("PASS", "HOLD", "BLOCK")


# egress 가 송신 결과로 돌려줄 수 있는 코드. core 는 이 집합 밖의 transport_code 를 B-ERR 로 막는다(R2-M3).
TRANSPORT_CODES = frozenset({"B-PTH", "B-KEY", "B-IDN", "B-ERR", "T-REQ", "T-RES", "T-NET"})
# 릴레이·노드가 오류 응답(error.code)에 담을 수 있는 코드. 밖의 값은 B-ERR.
REMOTE_ERROR_CODES = frozenset({"N-SIG", "N-DST", "N-GRD", "N-EXP", "N-RPL", "N-DIG", "T-REQ", "T-RES", "T-NET"})


def action_of(codes: list[str]) -> str:
    """코드 목록에서 최종 처리를 정한다. BLOCK > HOLD > PASS 순으로 우선한다.
    사전에 없는 코드가 하나라도 있으면 BLOCK 이다(모르는 값은 허용하지 않는다, R2-M3)."""
    if any(c not in CODES for c in codes):
        return "BLOCK"
    actions = {CODES[c].action for c in codes}
    if "BLOCK" in actions:
        return "BLOCK"
    if "HOLD" in actions:
        return "HOLD"
    return "PASS"


def map_dlp(verdict: str, reasons: list[str], component_flags: list[list[str]]) -> list[str]:
    """dlp-svc 판정을 코드 목록으로 옮긴다. 표에 없는 값이나 앞뒤가 맞지 않는 판정은 ValueError(호출자가 B-ERR 로 막는다)."""
    flags = {f for comp in component_flags for f in comp}
    unknown = (flags - set(FLAG_CODES) - INFO_FLAGS) | (set(reasons) - set(REASON_CODES))
    if unknown or verdict not in VERDICTS:
        raise ValueError(f"사전에 없는 dlp 값: {sorted(unknown) or verdict}")
    codes = [FLAG_CODES[f] for f in FLAG_ORDER if f in flags]
    codes += [REASON_CODES[r] for r in REASON_ORDER if r in reasons]
    if action_of(codes) != verdict:
        raise ValueError("판정과 사유가 맞지 않음")
    return codes


def control_of(code: str) -> str:
    info = CODES.get(code)
    return info.control_id if info else CONTROL_TBD


def controls_for(codes: list[str]) -> list[dict]:
    return [{"code": c, "control_id": control_of(c)} for c in codes]


def explain(codes: list[str]) -> list[dict]:
    return [
        {"code": c, "stage": CODES[c].stage, "meaning": CODES[c].meaning, "action": CODES[c].action, "control_id": CODES[c].control_id, "basis": CODES[c].basis}
        for c in codes
        if c in CODES
    ]


def dictionary() -> dict:
    """화면·관제용 내보내기(DR-SCH-10 형식)."""
    return {
        "dictionary_version": DICTIONARY_VERSION,
        "codes": [asdict(c) for c in CODES.values()],
        "retired": [{"code": k, "replaced_by": v} for k, v in RETIRED.items()],
        "confirmed_controls": [{"control_id": k, "scope": v} for k, v in CONFIRMED_CONTROLS.items()],
    }
