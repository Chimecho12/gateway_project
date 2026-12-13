"""SDPN 동적 할당 계산(중간평가 설계 9쪽 표). 순수 계산이며 집행은 게이트웨이 파이프라인이 한다.

점수는 휴리스틱(heuristic-v0.2)이다. 학습한 모델이 아니다. 등급 규칙은 점수보다 먼저 본다.
점수만으로는 막지 않는다: 점수는 Restrict·격리만 움직이고, 즉시 차단은 게이트웨이의 결정적 판정(DLP·반입)이 맡는다.

  등급  신뢰도(TS)             단계                집행
  C     무관                    차단                AI 경로 없음(B-GRD). 반복하면 격리
  S     TS ≥ θ1                 허용(내부)          int-ai 만. 외부 요청은 int-ai 로 배정(S-INT)
  S     θ2 ≤ TS < θ1           Restrict            int-ai + 집중 감시(S-RST)
  O     TS ≥ θ1                 허용(외부)          ext-ai(OHTTP + 확인서 + 증거 대조)
  O     θ2 ≤ TS < θ1           Restrict(하향)       ext-ai 를 막고 int-ai 로 전환(S-RST), 업무 연속성 유지
  무관  TS < θ2 이고 위험 확인   격리                단말의 AI 경로 전부 차단(S-QRN). 해제는 두 관리자 승인
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

THETA_1 = 0.7
THETA_2 = 0.4
MODEL_KIND = "heuristic-v0.2"
FLOW_NAMES = ("duration", "src_bytes", "dst_bytes", "count", "srv_count", "serror_rate", "rerror_rate", "same_srv_rate")

# 게이트웨이 판정 코드 → 신뢰도 특징(6종)
LABEL_CODES = frozenset({"D-LBL", "D-EVD"})
POLICY_RISK_CODES = frozenset({"B-RSK", "D-COV", "B-UNR"})
PATH_CODES = frozenset({"B-PTH", "B-IDN", "B-KEY"})
# 반입 실패(외부 응답에서 탐지된 위협 행위): 증거 불일치·모델 바꿔치기·재전송·응답 변조·내용 위협
INBOUND_CODES = frozenset({"D-EVI", "D-FNO", "D-DRF", "D-SWP", "D-RPL", "N-RPL", "N-DIG", "T-RES", "R-THR"})
SERVER_ERROR_CODES = frozenset({"B-AUT", "B-SCH", "B-ERR"})
REMOTE_ERROR_CODES = frozenset({"B-TRN", "T-REQ", "T-RES", "T-NET", "N-SIG", "N-DST", "N-GRD", "N-EXP"})


@dataclass
class History:
    """단말 하나의 누적 특징. 세션 ID 는 질문마다 바뀌므로 단말 단위로 모은다(새 세션으로 신뢰도를 되돌릴 수 없게)."""
    grade: str = "O"  # 등급 최고 수위(HWM)
    label_mismatches: int = 0
    policy_risk_cnt: int = 0
    path_downgrade_cnt: int = 0
    inbound_fail_cnt: int = 0
    response_threat_cnt: int = 0  # inbound_fail_cnt 에 포함된 내용 위협(R-THR) 건수(표시용)
    c_attempts: int = 0
    egress_bytes: int = 0
    requests: int = 0
    first_ts: float = 0.0
    window: list = field(default_factory=list)  # 최근 요청 [ts, dest, action, codes, req_bytes, resp_bytes]


def _grade_max(a: str, b: str) -> str:
    order = {"O": 0, "S": 1, "C": 2}
    return a if order.get(a, 0) >= order.get(b, 0) else b


def flow_features(h: History, now: float) -> dict:
    """흐름 특징 8종을 게이트웨이가 본 최근 요청 창에서 계산한다(실습: 별도 NetFlow 수집기 없이 같은 이름의 대리값)."""
    win = [w for w in h.window if now - w[0] <= 300]
    recent = [w for w in win if now - w[0] <= 60]
    last = win[-1] if win else None
    n = len(win) or 1
    dest = last[1] if last else None
    return {
        "duration": round(now - h.first_ts, 1) if h.first_ts else 0.0,
        "src_bytes": float(last[4]) if last else 0.0,
        "dst_bytes": float(last[5]) if last else 0.0,
        "count": float(len(recent)),
        "srv_count": float(sum(1 for w in recent if w[1] == dest)),
        "serror_rate": round(sum(1 for w in win if set(w[3]) & SERVER_ERROR_CODES) / n, 4),
        "rerror_rate": round(sum(1 for w in win if set(w[3]) & REMOTE_ERROR_CODES) / n, 4),
        "same_srv_rate": round(sum(1 for w in win if w[1] == dest) / n, 4) if win else 1.0,
    }


def score(h: History, now: float) -> dict:
    flow = flow_features(h, now)
    flow_penalty = min(.70, .30 * flow["serror_rate"] + .25 * flow["rerror_rate"] + .10 * (1 - flow["same_srv_rate"])
                       + .05 * min(flow["count"] / 100, 1))
    contributors = [
        {"feature": "flow_risk", "label": "흐름 이상", "delta": -round(flow_penalty, 4)},
        {"feature": "label_mismatch_count", "label": "표지·내용 불일치", "delta": -min(.30, .12 * h.label_mismatches)},
        {"feature": "policy_risk_count", "label": "정책 위험(주입·변조 첨부)", "delta": -min(.40, .15 * h.policy_risk_cnt)},
        {"feature": "path_downgrade_count", "label": "경로 하향·우회", "delta": -min(.35, .18 * h.path_downgrade_cnt)},
        {"feature": "inbound_fail_count", "label": "반입 실패·응답 위협", "delta": -min(.45, .25 * h.inbound_fail_cnt)},
        {"feature": "cumulative_external_bytes", "label": "누적 외부 반출량", "delta": -min(.20, h.egress_bytes / 5_000_000)},
    ]
    for c in contributors:
        c["delta"] = round(c["delta"], 4)
    ts_flow = round(1 - flow_penalty, 4)
    return {"model_kind": MODEL_KIND, "trained": False, "flow": flow, "ts_flow": ts_flow,
            "ts_combined": round(max(0.0, 1 + sum(c["delta"] for c in contributors)), 4),
            "theta_1": THETA_1, "theta_2": THETA_2, "contributors": contributors, "grade_hwm": h.grade}


def level_of(ts: float) -> str:
    return "high" if ts >= THETA_1 else "mid" if ts >= THETA_2 else "low"


@dataclass
class Plan:
    decision: str  # ALLOW_EXT | ALLOW_INT | RESTRICT_INT | BLOCK | HOLD | QUARANTINE
    reason: str
    route: str | None  # ext | int | None
    code: str | None  # 판정 기록에 더할 SDPN 코드(S-INT | S-RST | S-QRN) 또는 None
    trust: float
    level: str
    grade: str
    requested: str
    scores: dict
    high_risk: bool = False

    def view(self) -> dict:
        out = asdict(self)
        out["scores"] = {k: self.scores[k] for k in ("model_kind", "ts_flow", "ts_combined", "theta_1", "theta_2", "contributors", "flow")}
        out["reason_ko"] = REASON_KO.get(self.reason, self.reason)
        return out


REASON_KO = {
    "TERMINAL_QUARANTINED": "격리된 단말: 두 관리자 승인 전까지 모든 AI 경로 차단",
    "C_NO_AI_ROUTE": "C 등급: AI 경로 없음",
    "GATEWAY_HARD_DENY": "게이트웨이 결정적 차단(점수로 뒤집지 않음)",
    "GATEWAY_HOLD": "게이트웨이 보류",
    "LOW_TRUST_AND_CONFIRMED_RISK": "신뢰도 θ2 미만 + 위험 행위 확인 → 격리",
    "S_INTERNAL_ONLY": "S 등급: 내부 AI 만",
    "S_RESTRICT": "S 등급 + 신뢰도 θ1 미만: 내부 AI + 집중 감시",
    "O_EXTERNAL": "O 등급 + 신뢰도 θ1 이상: 외부 AI(OHTTP)",
    "O_INTERNAL_REQUESTED": "O 등급: 내부 AI 요청",
    "O_RESTRICT_DOWNSHIFT": "O 등급 + 신뢰도 θ1 미만: 외부 차단, 내부 AI 로 전환",
    "EXT_SUSPENDED": "외부 목적지 정지: 내부 AI 로 전환(업무 연속성)",
    "NO_ROUTE": "쓸 수 있는 목적지 없음",
}


def decide(h: History, now: float, *, grade: str, requested: str, dlp_verdict: str, dlp_reasons: list[str],
           quarantined: bool, ext_available: bool, int_available: bool) -> Plan:
    """requested: 단말이 고른 목적지(ext | int). dlp_verdict·reasons: 요청한 목적지 기준 dlp-svc 판정."""
    sc = score(h, now)
    ts = sc["ts_combined"]
    grade = _grade_max(grade, "O")
    # q(u): 위험 확인. 결정적 위반(정책 위험·경로 하향·반입 실패와 응답 위협)이 창 안에서 2건 이상 쌓였거나 C 반복 시도(시연 기준값)
    confirmed = h.path_downgrade_cnt + h.policy_risk_cnt + h.inbound_fail_cnt  # 응답 위협(R-THR)은 inbound 에 이미 들어 있다
    high_risk = confirmed >= 2 or h.c_attempts >= 3

    def plan(decision: str, reason: str, route: str | None = None, code: str | None = None) -> Plan:
        return Plan(decision, reason, route, code, ts, level_of(ts), grade, requested, sc, high_risk)

    if quarantined:
        return plan("QUARANTINE", "TERMINAL_QUARANTINED", code="S-QRN")
    if ts < THETA_2 and high_risk:
        return plan("QUARANTINE", "LOW_TRUST_AND_CONFIRMED_RISK", code="S-QRN")
    if grade == "C":
        return plan("BLOCK", "C_NO_AI_ROUTE")
    grade_only = dlp_verdict == "BLOCK" and list(dlp_reasons) == ["GRADE_OVER_CEILING"] and grade == "S"
    if dlp_verdict == "BLOCK" and not grade_only:
        return plan("BLOCK", "GATEWAY_HARD_DENY")
    if dlp_verdict == "HOLD":
        return plan("HOLD", "GATEWAY_HOLD")
    if grade == "S":
        if not int_available:
            return plan("BLOCK", "NO_ROUTE")
        if ts >= THETA_1:
            return plan("ALLOW_INT", "S_INTERNAL_ONLY", "int", "S-INT" if requested == "ext" else None)
        return plan("RESTRICT_INT", "S_RESTRICT", "int", "S-RST")
    if requested == "int":
        return plan("ALLOW_INT", "O_INTERNAL_REQUESTED", "int") if int_available else plan("BLOCK", "NO_ROUTE")
    if not ext_available:
        return plan("RESTRICT_INT", "EXT_SUSPENDED", "int", "S-RST") if int_available else plan("BLOCK", "NO_ROUTE")
    if ts >= THETA_1:
        return plan("ALLOW_EXT", "O_EXTERNAL", "ext")
    return plan("RESTRICT_INT", "O_RESTRICT_DOWNSHIFT", "int", "S-RST") if int_available else plan("BLOCK", "NO_ROUTE")


def observe(h: History, now: float, *, grade: str | None, dest_kind: str | None, action: str, codes: list[str],
            req_bytes: int, resp_bytes: int, external: bool) -> None:
    """요청 하나가 끝난 뒤 특징을 쌓는다. 외부 응답에서 탐지된 위협(반입 실패·R-THR)도 같은 신뢰도에 들어간다."""
    if not h.first_ts:
        h.first_ts = now
    h.requests += 1
    if grade in ("O", "S", "C"):
        h.grade = _grade_max(h.grade, grade)
        if grade == "C":
            h.c_attempts += 1
    cs = set(codes)
    h.label_mismatches += 1 if cs & LABEL_CODES else 0
    h.policy_risk_cnt += 1 if cs & POLICY_RISK_CODES else 0
    h.path_downgrade_cnt += 1 if cs & PATH_CODES else 0
    if cs & INBOUND_CODES:
        h.inbound_fail_cnt += 1
        h.response_threat_cnt += 1 if "R-THR" in cs else 0
    if external and action == "PASS":
        h.egress_bytes += max(0, int(req_bytes))
    h.window.append([now, dest_kind, action, sorted(cs), int(req_bytes), int(resp_bytes)])
    del h.window[:-50]
