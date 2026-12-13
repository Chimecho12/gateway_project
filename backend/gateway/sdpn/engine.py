"""SDPN 동적 할당 계산(중간평가 설계 9쪽 표). 순수 계산이며 집행은 게이트웨이 파이프라인이 한다.

신뢰도 모델: L2-정규화 로지스틱 회귀 학습 모델(ml-logreg-l2-v1.0, train_model.py 학습).
흐름 특징 8종은 UDP NetFlow/IPFIX 수집기(flow_collector.py)가 관측한 실제 전송 레코드에서 산출하며,
단위 시험 등 수집기 미연결 시에만 게이트웨이 최근 요청 창으로 안전하게 폴백한다.
등급 규칙은 점수보다 먼저 보며, 점수만으로는 즉시 차단하지 않고 Restrict·격리(위험 확인 결합)를 제어한다.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

from . import ml_model

THETA_1 = 0.7
THETA_2 = 0.4
MODEL_KIND = "ml-logreg-l2-v1.0"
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
    """수집기 미연결(단위 시험) 시 폴백용 8종 흐름 특징 계산."""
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


def score(
    h: History,
    now: float,
    *,
    collected_flow: dict[str, float] | None = None,
    flow_source: str = "gateway_window",
) -> dict:
    flow = collected_flow if collected_flow is not None else flow_features(h, now)
    gw_counters = {
        "label_mismatches": float(h.label_mismatches),
        "policy_risk_cnt": float(h.policy_risk_cnt),
        "path_downgrade_cnt": float(h.path_downgrade_cnt),
        "inbound_fail_cnt": float(h.inbound_fail_cnt),
        "c_attempts": float(h.c_attempts),
        "egress_mb": round(h.egress_bytes / 1_000_000.0, 6),
    }
    pred = ml_model.predict_trust(flow, gw_counters)
    confirmed = h.path_downgrade_cnt + h.policy_risk_cnt + h.inbound_fail_cnt
    risk_check = {
        "confirmed_violations": confirmed,
        "confirmed_threshold": 2,
        "c_attempts": h.c_attempts,
        "c_threshold": 3,
        "high_risk": confirmed >= 2 or h.c_attempts >= 3,
        "breakdown": {
            "path_downgrade": h.path_downgrade_cnt,
            "policy_risk": h.policy_risk_cnt,
            "inbound_fail": h.inbound_fail_cnt,
            "response_threat": h.response_threat_cnt,
            "c_attempts": h.c_attempts,
        },
    }
    return {
        "model_kind": pred["model_kind"],
        "algorithm": pred["algorithm"],
        "trained": pred["trained"],
        "flow_source": flow_source,
        "flow": flow,
        "ts_flow": pred["ts_flow"],
        "ts_combined": pred["ts_combined"],
        "theta_1": THETA_1,
        "theta_2": THETA_2,
        "contributors": pred["contributors"],
        "calculation": pred["calculation"],
        "risk_check": risk_check,
        "grade_hwm": h.grade,
    }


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
    rule_row: str = ""  # 동적 할당표 중 매칭된 행 ID (시각화 하이라이트용)

    def view(self) -> dict:
        out = asdict(self)
        keep = ("model_kind", "algorithm", "trained", "flow_source", "ts_flow", "ts_combined",
                "theta_1", "theta_2", "contributors", "flow", "calculation", "risk_check")
        out["scores"] = {k: self.scores[k] for k in keep if k in self.scores}
        out["reason_ko"] = REASON_KO.get(self.reason, self.reason)
        return out


REASON_KO = {
    "TERMINAL_QUARANTINED": "격리된 단말: 두 관리자 승인 전까지 모든 AI 경로 차단 + n2sf_guard 격리",
    "C_NO_AI_ROUTE": "C 등급: AI 경로 없음",
    "GATEWAY_HARD_DENY": "게이트웨이 결정적 차단(점수로 뒤집지 않음)",
    "GATEWAY_HOLD": "게이트웨이 보류",
    "LOW_TRUST_AND_CONFIRMED_RISK": "신뢰도 θ2 미만 + 위험 행위 확인 → 격리 + n2sf_guard 적용",
    "S_INTERNAL_ONLY": "S 등급: 내부 AI 만",
    "S_RESTRICT": "S 등급 + 신뢰도 θ1 미만: 내부 AI + 집중 감시",
    "O_EXTERNAL": "O 등급 + 신뢰도 θ1 이상: 외부 AI(OHTTP)",
    "O_INTERNAL_REQUESTED": "O 등급: 내부 AI 요청",
    "O_RESTRICT_DOWNSHIFT": "O 등급 + 신뢰도 θ1 미만: 외부 차단, 내부 AI 로 전환",
    "EXT_SUSPENDED": "외부 목적지 정지: 내부 AI 로 전환(업무 연속성)",
    "NO_ROUTE": "쓸 수 있는 목적지 없음",
}


def decide(
    h: History,
    now: float,
    *,
    grade: str,
    requested: str,
    dlp_verdict: str,
    dlp_reasons: list[str],
    quarantined: bool,
    ext_available: bool,
    int_available: bool,
    collected_flow: dict[str, float] | None = None,
    flow_source: str = "gateway_window",
) -> Plan:
    """requested: 단말이 고른 목적지(ext | int). dlp_verdict·reasons: 요청한 목적지 기준 dlp-svc 판정."""
    sc = score(h, now, collected_flow=collected_flow, flow_source=flow_source)
    ts = sc["ts_combined"]
    grade = _grade_max(grade, "O")
    high_risk = bool(sc["risk_check"]["high_risk"])

    def plan(decision: str, reason: str, route: str | None = None, code: str | None = None, rule_row: str = "") -> Plan:
        return Plan(decision, reason, route, code, ts, level_of(ts), grade, requested, sc, high_risk, rule_row)

    if quarantined:
        return plan("QUARANTINE", "TERMINAL_QUARANTINED", code="S-QRN", rule_row="R-QRN")
    if ts < THETA_2 and high_risk:
        return plan("QUARANTINE", "LOW_TRUST_AND_CONFIRMED_RISK", code="S-QRN", rule_row="R-QRN")
    if grade == "C":
        return plan("BLOCK", "C_NO_AI_ROUTE", rule_row="R-C")
    grade_only = dlp_verdict == "BLOCK" and list(dlp_reasons) == ["GRADE_OVER_CEILING"] and grade == "S"
    if dlp_verdict == "BLOCK" and not grade_only:
        return plan("BLOCK", "GATEWAY_HARD_DENY", rule_row="R-DLP")
    if dlp_verdict == "HOLD":
        return plan("HOLD", "GATEWAY_HOLD", rule_row="R-DLP")
    if grade == "S":
        if not int_available:
            return plan("BLOCK", "NO_ROUTE", rule_row="R-S-INT")
        if ts >= THETA_1:
            return plan("ALLOW_INT", "S_INTERNAL_ONLY", "int", "S-INT" if requested == "ext" else None, rule_row="R-S-INT")
        return plan("RESTRICT_INT", "S_RESTRICT", "int", "S-RST", rule_row="R-S-RST")
    if requested == "int":
        return plan("ALLOW_INT", "O_INTERNAL_REQUESTED", "int", rule_row="R-S-INT") if int_available else plan("BLOCK", "NO_ROUTE")
    if not ext_available:
        return plan("RESTRICT_INT", "EXT_SUSPENDED", "int", "S-RST", rule_row="R-O-RST") if int_available else plan("BLOCK", "NO_ROUTE")
    if ts >= THETA_1:
        return plan("ALLOW_EXT", "O_EXTERNAL", "ext", rule_row="R-O-EXT")
    return plan("RESTRICT_INT", "O_RESTRICT_DOWNSHIFT", "int", "S-RST", rule_row="R-O-RST") if int_available else plan("BLOCK", "NO_ROUTE")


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
