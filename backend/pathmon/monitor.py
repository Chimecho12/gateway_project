"""경로 관제(pathmon) 핵심(FR-PTH-01·03·04·05·06·07, 분석서 F09).

  EventCollector   텔레메트리 이벤트 v3 를 스키마로 검사해 받는다(형식이 틀리면 버리고 센다).
  PathAggregator   요청·구간·릴레이·목적지 단위로 집계한다. 비캡슐 응답(resp_kind=unencapsulated)은 누적과 최근 1분 창으로 센다.
                   릴레이별 창(시각, 오류 여부, egress 왕복 지연, 비캡슐)과 목적지별 반입 창(D-EVI·D-RPL 여부)을 둔다(PC05·PC07 입력).
  RiskRuleEngine   부록 11 위험 규칙 PC01~PC09 를 모두 평가한다(FR-PTH-05). 규칙의 implemented 는 실제 송신 검사와 같아야 한다:
                   PC03 은 egress 키 핀 검사(B-KEY), PC04 는 식별 위생 검사(B-IDN), PC05 는 릴레이 창의 오류율·p95·비캡슐 수,
                   PC06 은 릴레이 운영 주체와 AI 쪽 운영 주체 비교(C1), PC07 은 반입 창의 D-EVI·D-RPL 비율, PC08 은 egress 가
                   쓴 키 설정과 공용 게시값 사본 비교, PC09 는 정책 패딩. PC05·PC07 임계는 서명 정책 risk_thresholds 칸(시작값).
                   PC05·PC07 은 나빠질 때 한 번 발화하고, 나쁜 동안의 요청은 그 경보의 count·last_request_ref 만 늘리며,
                   창이 임계 아래로 돌아오면 다시 발화할 수 있다.
  AutoAction       닫는 방향(차단 기록, 목적지 정지, 전체 송신 중지)만 스스로 적용한다(FR-PTH-06).
  ControlProposal  정책 변경 제안(FR-PTH-11): 여는 방향(재개, 릴레이 전환, 핀 갱신)과 PC07 보류 정책(목적지 정지 판). 제안만 만들고
                   적용하지 않는다. 반영은 control 초안 → 2인 승인 → 관리 PC 서명(GOV-POL-01·03)으로만 하고, 반영된 판이
                   적재되면 applied·applied_in(그 policy_version)을 남긴다(UC-05 사후 조건).
  ConditionBoard   비식별 조건 C1~C4 판(FR-PTH-09, NFR-SEC-07): C1 운영 주체 분리(PC06), C2 같은 릴레이·같은 키 설정(PC08 게시값),
                   C3 캡슐 안 기관 식별 정보 없음(게이트웨이 강제: 송신 검사 path·key·idn, B-IDN 건수), C4 내용 속 기관 식별
                   정보(AI-DLP 범위표 '기관 식별자' 칸, 경보 강도면 보류·한계).
응답에는 원문·탐지 값·사용자 sub·단말 ID 원값이 없다. 이벤트에 있는 request_ref·terminal_ref(기관 HMAC 참조값)만 쓴다.
PC01 묶음(R2-L6): 사용자 참조값(actor_ref, 기관 HMAC 하위 키)이 있는 B-PTH 이벤트는 참조값마다 창(PC01_WINDOW 초)에 한 번만
발화하고, 창 안의 나머지는 그 경보의 count·last_request_ref 만 늘린다. actor_ref 는 묶음 열쇠로만 쓰고 경보·화면·API 에 내지 않는다.
"""
from __future__ import annotations

import secrets
import threading
import time
from collections import Counter, OrderedDict, deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable

from backend.common import relays as relay_rules
from backend.common.codes import control_of
from backend.common.policy import PolicyBundle, StatusMark, effective_status, read_status
from backend.common.policy_live import append_status_locked
from backend.common.schema import errors as schema_errors
from backend.common.signing import KeyRing
from backend.common.telemetry import SUSPEND_CODES
from backend.ohttp.capsule import AEAD_ID, KDF_ID, KEM_ID, MEDIA_REQUEST, MEDIA_RESPONSE

STAGE_ORDER = ("auth", "posture", "format", "dlp", "certificate", "send", "egress_sent", "egress_failed", "import", "deliver", "record")
OHTTP_TRANSPORTS = ("ohttp", "ohttp-only")

# 구간(흐름도의 선). 보호 방식과 '누가 무엇을 보는가'는 고정 설명이다(원문 없음).
SEGMENTS = {
    "terminal-core": {"from": "terminal", "to": "core", "protection": "mTLS(단말 인증서)", "sees": {"core": "요청 전체(업무망 안, 기관 경계 안쪽)"}},
    "core-egress": {"from": "core", "to": "egress", "protection": "경계 VM 내부망", "sees": {"egress": "확인서·재조립 본문(등록부·서명 키 없음)"}},
    "core-node_int": {"from": "core", "to": "node_int", "protection": "내부 경로", "sees": {"node_int": "확인서·본문(기관 내부 AI)"}},
    "egress-relay": {"from": "egress", "to": "relay", "protection": "OHTTP 캡슐 또는 평문(경로 ①)",
                     "sees": {"relay(ohttp)": "출발 주소(경계 VM), 캡슐 크기, 시각, message/ohttp-req", "relay(plain)": "본문과 확인서 전체"}},
    "relay-node": {"from": "relay", "to": "node", "protection": "OHTTP 캡슐", "sees": {"node": "릴레이 주소, 캡슐을 연 뒤 본문·확인서(TEE 안 가정)"}},
}


@dataclass(frozen=True)
class RuleDef:
    rule_id: str
    name: str
    trigger: str
    action: str
    priority: str
    implemented: bool


RULES = (
    RuleDef("PC01", "평문 격하", "정책이 OHTTP 필수인데 평문 경로", "차단 B-PTH(이벤트·정책 버전 기록)", "P0", True),
    RuleDef("PC02", "처리 출처 위반", "D-FNO 또는 D-DRF 1건", "목적지 자동 정지, 재개는 관리자 승인", "P0", True),
    RuleDef("PC03", "키 설정 불일치", "키 설정 해시가 핀과 다름", "차단 B-KEY, 핀 갱신 제안(승인)", "P1", True),
    RuleDef("PC04", "식별 정보 포함", "캡슐 안 허용 목록 밖 헤더, 외부용 확인서 금지 필드", "차단 B-IDN", "P1", True),
    RuleDef("PC05", "릴레이 이상", "창 안 릴레이 오류율·p95 지연 임계 초과, 비캡슐 응답 급증(정책 risk_thresholds.pc05)",
            "경고 후 운영 주체가 다른 예비 릴레이로 전환 제안(승인·서명)", "P1", True),
    RuleDef("PC06", "비공모 조건 미충족", "릴레이 운영 주체와 AI 운영 주체가 같음", "경고(C1 미충족 표시)", "P1", True),
    RuleDef("PC07", "증거 위반 비율", "창 안 반입 판정의 D-EVI·D-RPL 비율 임계 초과(정책 risk_thresholds.pc07)",
            "경고 후 보류 정책(목적지 정지 판) 제안(승인·서명)", "P2", True),
    RuleDef("PC08", "키 설정 분할", "공용 게시값과 다름", "경고(정책 key_posting.on_mismatch=suspend 이면 목적지 정지)", "P2", True),
    RuleDef("PC09", "크기 분석", "크기 분포가 구간 없이 드러남(정책 패딩 꺼짐)", "패딩 권고(정책 판마다 한 번)", "P2", True),
)
CLOSING_ACTIONS = ("block", "suspend_destination", "stop_all_sending")
LIVE_WINDOW = 60.0  # 실시간 관제의 '최근 1분' 창(초)
LIVE_LIMIT = 20  # 실시간 관제가 한 번에 주는 요청 수 상한(기본)
PC01_WINDOW = 60.0  # 사용자 참조값별 PC01 묶음 창(초)
PC01_GROUPS = 4096  # 묶음 표의 상한(오래된 것부터 지운다)
SEEN_LIMIT = 256  # PC08·PC09 한 번만 알리는 표의 상한
OPENING_ACTIONS = ("resume_destination", "switch_relay", "update_pin")
POLICY_PROPOSALS = ("hold_destination",)  # PC07: 닫는 방향이지만 자동 동작이 아니라 정책 판 변경이라 제안으로 낸다
SAMPLE_LIMIT = 2000  # 릴레이·목적지 창마다 남기는 표본 상한


@dataclass
class RuleState:
    rule_id: str
    hits: int = 0
    last_ts: float | None = None
    last_dest_id: str | None = None
    last_code: str | None = None
    last_policy_version: str | None = None
    suppressed: int = 0  # 묶음 창 안이라 발화하지 않은 건수(PC01)

    def state(self, implemented: bool) -> str:
        if not implemented:
            return "not_implemented"
        return "triggered" if self.hits else "idle"


@dataclass
class AutoAction:
    action_id: int
    rule_id: str
    kind: str
    dest_id: str | None
    reason_code: str
    policy_version: str | None
    ts: float
    applied: bool
    result: str
    applied_by: str | None = None

    def __post_init__(self) -> None:
        if self.kind not in CLOSING_ACTIONS:
            raise ValueError("자동 동작은 닫는 방향만 허용한다")


@dataclass
class ControlProposal:
    proposal_id: int
    rule_id: str
    kind: str
    dest_id: str | None
    reason_code: str | None
    ts: float
    requires: str = "초안 → 2인 승인 → 관리 PC 서명(control, GOV-POL-01·03). 재개는 재개 승인"
    applied: bool = False
    # update_pin: 관측한 공개 값 {key_id, config_sha256}(키 설정 해시, 비밀 아님)
    # switch_relay: {from_relay, to_relay, to_operator}(릴레이 이름·운영 주체 라벨)
    detail: dict | None = None
    applied_in: str | None = None  # 반영된 정책 판(적재된 묶음에서 확인한 policy_version)

    def __post_init__(self) -> None:
        if self.kind not in OPENING_ACTIONS + POLICY_PROPOSALS:
            raise ValueError("제안은 여는 방향 동작과 정책 판 변경(보류)만 담는다")


@dataclass
class SegmentStat:
    count: int = 0
    verdicts: Counter = field(default_factory=Counter)
    codes: Counter = field(default_factory=Counter)
    last_codes: list[str] = field(default_factory=list)
    last_ts: float | None = None
    transports: Counter = field(default_factory=Counter)

    def add(self, event: dict) -> None:
        self.count += 1
        self.verdicts[event["verdict"]] += 1
        self.codes.update(event["codes"])
        self.last_codes = list(event["codes"])
        self.last_ts = event["ts"]
        if event.get("transport"):
            self.transports[event["transport"]] += 1

    def view(self) -> dict:
        bad = any(c in ("D-FNO", "D-DRF") for c in self.codes)
        warn = self.verdicts.get("block", 0) + self.verdicts.get("error", 0) > 0
        return {
            "count": self.count,
            "verdicts": dict(self.verdicts),
            "codes": dict(self.codes),
            "last_codes": self.last_codes,
            "last_ts": self.last_ts,
            "transports": dict(self.transports),
            "health": "bad" if bad else ("warn" if warn else "ok"),  # 상태색
        }


def pc05_bad(stats: dict, th: dict) -> bool:
    """릴레이 창 통계가 PC05 임계를 넘었는지: 표본이 최소 이상이고 오류율 또는 p95 가 임계 이상, 또는 비캡슐 응답 수가 임계 이상."""
    enough = stats["samples"] >= th["min_samples"]
    return (enough and ((stats["error_rate"] or 0) >= th["error_rate"] or (stats["p95_ms"] or 0) >= th["p95_ms"])) \
        or stats["unencapsulated"] >= th["unencapsulated_burst"]


def _judged_import(event: dict) -> bool:
    """반입 대조를 실제로 한 core 이벤트(통과·차단). 실험 판에서 건너뛴 대조(skipped)는 PC07 표본이 아니다."""
    return (event["source"], event["stage"]) == ("core", "import") and event["verdict"] in ("pass", "block") and bool(event.get("dest_id"))


def _dest_docs(bundle: PolicyBundle) -> list[dict]:
    """목적지 운영 주체·경로만 담은 목록(전환 대상 계산용, 서명 원본이 없는 묶음)."""
    return [{"dest_id": d.dest_id, "operator": d.operator, "route": d.route} for d in bundle.destinations.values()]


class EventCollector:
    def __init__(self, keep: int = 5000) -> None:
        self.events: deque[dict] = deque(maxlen=keep)
        self.accepted = 0
        self.rejected = 0

    def accept(self, event: object) -> dict | None:
        if not isinstance(event, dict) or schema_errors("telemetry_event", event):
            self.rejected += 1
            return None
        self.events.append(event)
        self.accepted += 1
        return event


def segments_of(event: dict) -> list[str]:
    stage, transport = event["stage"], event.get("transport")
    if event["source"] == "egress":
        out = ["egress-relay"]
        if stage == "egress_sent" and transport in OHTTP_TRANSPORTS:
            out.append("relay-node")
        return out
    if stage == "auth":
        return ["terminal-core"]
    if stage == "send":
        return ["core-node_int"] if transport == "internal" else ["core-egress"]
    if stage == "import" and transport in OHTTP_TRANSPORTS:
        return ["relay-node"]
    return []


class PathAggregator:
    def __init__(self, max_requests: int = 1000) -> None:
        self.segments: dict[str, SegmentStat] = {s: SegmentStat() for s in SEGMENTS}
        self.relays: dict[str, SegmentStat] = {}
        self.destinations: dict[str, SegmentStat] = {}
        self.requests: OrderedDict[str, list[dict]] = OrderedDict()
        self.max_requests = max_requests
        self.ohttp = Counter()
        self.unencapsulated_ts: deque[float] = deque(maxlen=10000)  # 최근 비캡슐 응답 시각(1분 창, PC05 입력)
        self.last_key: dict = {}
        self.seq = 0  # 받은 이벤트 순번(증분 조회용, 재시작하면 0 부터. 그때는 epoch 가 바뀐다)
        self.req_seq: dict[str, int] = {}  # 요청 참조값 -> 그 요청의 마지막 이벤트 순번
        # 릴레이별 창: (시각, 오류, 지연 ms, 비캡슐). 릴레이까지 간 egress 이벤트만(resp_kind none 은 송신 검사가 막아 릴레이에 안 감)
        self.relay_samples: dict[str, deque[tuple[float, bool, float, bool]]] = {}
        # 목적지별 반입 창: (시각, D-EVI·D-RPL 여부)
        self.import_samples: dict[str, deque[tuple[float, bool]]] = {}

    def add(self, event: dict) -> None:
        self.seq += 1
        for seg in segments_of(event):
            self.segments[seg].add(event)
        relay_id = relay_rules.canonical(event.get("relay_id"))  # 예전 이름 relay-lab-1 은 relay-a 로 센다
        if event["source"] == "egress" and relay_id:
            self.relays.setdefault(relay_id, SegmentStat()).add(event)
            kind = event.get("resp_kind")
            if kind not in (None, "none"):
                bad = event["stage"] == "egress_failed" and kind in ("error", "unencapsulated")
                self.relay_samples.setdefault(relay_id, deque(maxlen=SAMPLE_LIMIT)).append(
                    (event["ts"], bad, float(event["latency_ms"]), kind == "unencapsulated"))
        if _judged_import(event):
            hit = any(c in relay_rules.PC07_CODES for c in event["codes"])
            self.import_samples.setdefault(event["dest_id"], deque(maxlen=SAMPLE_LIMIT)).append((event["ts"], hit))
        if event.get("dest_id") and (event["source"] == "egress" or event["stage"] in ("send", "import", "certificate", "format")):
            self.destinations.setdefault(event["dest_id"], SegmentStat()).add(event)
        ref = event.get("request_ref")
        if ref:
            steps = self.requests.setdefault(ref, [])
            steps.append(event)
            self.requests.move_to_end(ref)
            self.req_seq[ref] = self.seq
            while len(self.requests) > self.max_requests:
                old, _ = self.requests.popitem(last=False)
                self.req_seq.pop(old, None)
        if event["source"] == "egress" and event.get("transport") in OHTTP_TRANSPORTS:
            if event["resp_kind"] != "none":
                self.ohttp[MEDIA_REQUEST] += 1
            if event["resp_kind"] == "ohttp":
                self.ohttp[MEDIA_RESPONSE] += 1
            if event["resp_kind"] == "unencapsulated":
                self.ohttp["unencapsulated"] += 1
                self.unencapsulated_ts.append(event["ts"])
            if event.get("key_config_sha256"):
                self.last_key = {"key_id": event.get("key_id"), "key_config_sha256": event["key_config_sha256"], "ts": event["ts"]}

    def relay_window(self, relay_id: str, now: float, window: float) -> dict:
        """릴레이 창 통계: 표본 수, 오류 수·비율, p95 지연(ms, 최근 창 안 표본), 비캡슐 응답 수."""
        rows = [r for r in self.relay_samples.get(relay_id, ()) if now - r[0] <= window]
        n = len(rows)
        errors = sum(1 for r in rows if r[1])
        lat = sorted(r[2] for r in rows)
        p95 = lat[min(n - 1, max(0, -(-95 * n // 100) - 1))] if n else None  # 가장 가까운 순위(nearest-rank)
        return {"window_s": int(window), "samples": n, "errors": errors, "error_rate": round(errors / n, 3) if n else None,
                "p95_ms": round(p95, 1) if p95 is not None else None, "unencapsulated": sum(1 for r in rows if r[3])}

    def import_window(self, dest_id: str, now: float, window: float) -> dict:
        rows = [r for r in self.import_samples.get(dest_id, ()) if now - r[0] <= window]
        n = len(rows)
        hits = sum(1 for r in rows if r[1])
        return {"window_s": int(window), "samples": n, "violations": hits, "ratio": round(hits / n, 3) if n else None}

    def summary(self, request_ref: str) -> dict | None:
        """요청 한 건의 요약(목록·실시간 공용): 마지막 단계, 판정(차단이 하나라도 있으면 차단), 코드, 경로, 목적지."""
        evs = self.requests.get(request_ref)
        if not evs:
            return None
        last = max(enumerate(evs), key=lambda p: (p[1]["ts"], p[0]))[1]  # 같은 시각이면 늦게 들어온 것
        verdict = "block" if any(e["verdict"] == "block" for e in evs) else last["verdict"]
        return {"request_ref": request_ref, "last_stage": last["stage"], "verdict": verdict, "codes": sorted({c for e in evs for c in e["codes"]}),
                "dest_id": last.get("dest_id"), "transport": last.get("transport"), "policy_version": last.get("policy_version"), "ts": last["ts"]}

    def trace(self, request_ref: str) -> list[dict] | None:
        events = self.requests.get(request_ref)
        if events is None:
            return None
        order = {s: i for i, s in enumerate(STAGE_ORDER)}
        steps = []
        for e in sorted(events, key=lambda e: (order.get(e["stage"], 99), e["ts"])):
            steps.append({
                "stage": e["stage"],
                "source": e["source"],
                "verdict": e["verdict"],
                "codes": list(e["codes"]),
                "controls": [{"code": c, "control_id": control_of(c)} for c in e["codes"]],
                "transport": e.get("transport"),
                "relay_id": e.get("relay_id"),
                "dest_id": e.get("dest_id"),
                "key_id": e.get("key_id"),
                "resp_kind": e.get("resp_kind"),
                "latency_ms": e["latency_ms"],
                "policy_version": e.get("policy_version"),
                "ts": e["ts"],
            })
        return steps


class RiskRuleEngine:
    """규칙 평가. 닫는 동작은 바로 적용하고, 여는 동작은 제안만 쌓는다."""

    def __init__(self, policy: Callable[[], PolicyBundle], status_path: Path | None, ring: KeyRing,
                 clock: Callable[[], float] = time.time, pc01_window: float = PC01_WINDOW, mark: StatusMark | None = None,
                 posting_sha256: str | None = None) -> None:
        """posting_sha256 은 등록 때 모든 기관에 나눈 공용 키 설정 게시값 사본의 SHA-256(PC08 기준)이다. 없으면 PC08 은 판정하지 않는다."""
        self.mark = mark if mark is not None else StatusMark()
        self.posting_sha256 = posting_sha256
        self.policy = policy
        self.status_path = status_path
        self.ring = ring
        self.clock = clock
        self.pc01_window = pc01_window
        self.states = {r.rule_id: RuleState(r.rule_id) for r in RULES}
        self.actions: list[AutoAction] = []
        self.proposals: list[ControlProposal] = []
        self.hit_log: deque[dict] = deque(maxlen=500)
        self._pc01_groups: OrderedDict[str, tuple[float, dict]] = OrderedDict()  # actor_ref -> (창 시작, 경보)
        self._seen: dict[str, OrderedDict] = {"PC06": OrderedDict(), "PC08": OrderedDict(), "PC09": OrderedDict()}
        self.windows: PathAggregator | None = None  # Pathmon 이 붙인다(PC05·PC07 창)
        self.relay_bad: dict[str, dict] = {}  # PC05 가 나쁘다고 본 릴레이 -> 그 경보(창이 돌아오면 지운다)
        self.import_bad: dict[str, dict] = {}  # PC07 이 넘었다고 본 목적지 -> 그 경보

    def _once(self, rule_id: str, key: object) -> bool:
        """같은 열쇠로 처음이면 True. 아니면 묶은 건수만 늘린다(PC08·PC09)."""
        seen = self._seen[rule_id]
        if key in seen:
            self.states[rule_id].suppressed += 1
            return False
        seen[key] = True
        while len(seen) > SEEN_LIMIT:
            seen.popitem(last=False)
        return True

    def dest_status(self, *, applied: dict[str, dict] | None = None) -> dict[str, str]:
        bundle = self.policy()
        entries = read_status(self.status_path) if self.status_path else []
        return effective_status(bundle, entries, self.ring, self.mark, applied=applied)

    def _hit(self, rule_id: str, event: dict, code: str | None, detail: dict | None = None) -> dict:
        st = self.states[rule_id]
        st.hits += 1
        st.last_ts, st.last_dest_id, st.last_code, st.last_policy_version = event["ts"], event.get("dest_id"), code, event.get("policy_version")
        alert = {"rule_id": rule_id, "code": code, "dest_id": event.get("dest_id"), "request_ref": event.get("request_ref"),
                 "stage": event["stage"], "source": event["source"], "transport": event.get("transport"),
                 "relay_id": relay_rules.canonical(event.get("relay_id")),
                 "policy_version": event.get("policy_version"), "ts": event["ts"], "count": 1, "last_request_ref": event.get("request_ref")}
        if detail is not None:
            alert["detail"] = detail
        self.hit_log.append(alert)
        return alert

    def _group(self, rule_id: str, alert: dict, event: dict) -> None:
        """나쁜 상태가 이어지는 동안의 요청은 열린 경보에 묶는다(PC05·PC07)."""
        alert["count"] += 1
        alert["last_request_ref"] = event.get("request_ref")
        alert["policy_version"], alert["last_ts"] = event.get("policy_version"), event["ts"]  # 묶인 마지막 요청의 판·시각
        st = self.states[rule_id]
        st.suppressed += 1
        st.last_ts, st.last_policy_version = event["ts"], event.get("policy_version")

    def _pc01_grouped(self, event: dict) -> bool:
        """사용자 참조값이 있는 B-PTH 이벤트가 그 참조값의 열린 창 안이면 묶고 True(발화하지 않음)."""
        actor = event.get("actor_ref")
        if not actor:
            return False
        now = self.clock()
        group = self._pc01_groups.get(actor)
        if group is None or now - group[0] >= self.pc01_window:
            return False
        alert = group[1]
        alert["count"] += 1
        alert["last_request_ref"] = event.get("request_ref")
        st = self.states["PC01"]
        st.suppressed += 1
        st.last_ts, st.last_policy_version = event["ts"], event.get("policy_version")
        return True

    def _pc01_open(self, event: dict, alert: dict) -> None:
        actor = event.get("actor_ref")
        if not actor:
            return
        self._pc01_groups[actor] = (self.clock(), alert)
        self._pc01_groups.move_to_end(actor)
        while len(self._pc01_groups) > PC01_GROUPS:
            self._pc01_groups.popitem(last=False)

    def evaluate(self, event: dict) -> list[AutoAction]:
        done: list[AutoAction] = []
        bundle = self.policy()
        # PC01 평문 격하: 어느 단계든 B-PTH 가 나오면 기록(core·egress 가 이미 막음).
        # 막혔어야 할 평문이 실제로 나갔으면(egress_sent plain + ohttp_required) 그 목적지를 정지한다.
        if "B-PTH" in event["codes"]:
            if not self._pc01_grouped(event):
                self._pc01_open(event, self._hit("PC01", event, "B-PTH"))
                done.append(self._record_block("PC01", event, "B-PTH"))
        elif (event["source"], event["stage"], event.get("transport")) == ("egress", "egress_sent", "plain") and bundle.transport.get("mode") == "ohttp_required":
            self._hit("PC01", event, "B-PTH")
            done.append(self.suspend("PC01", event.get("dest_id"), "B-PTH", event.get("policy_version")))
        # PC02 처리 출처 위반: 반입 판정에서 D-FNO·D-DRF 1건이면 목적지 정지(정책 auto_rules.suspend_on 범위 안)
        suspend_on = set(bundle.auto_rules.get("suspend_on", [])) & set(SUSPEND_CODES)
        for code in event["codes"]:
            if code in suspend_on and (event["source"], event["stage"], event["verdict"]) == ("core", "import", "block"):
                self._hit("PC02", event, code)
                done.append(self.suspend("PC02", event.get("dest_id"), code, event.get("policy_version")))
                self._propose("PC02", "resume_destination", event.get("dest_id"), code)
                break
        if _judged_import(event):
            self._pc07(event, bundle)
        if event["source"] == "egress":
            done.extend(self._egress_rules(event, bundle))
        return done

    def _pc05(self, event: dict, bundle: PolicyBundle) -> None:
        """릴레이 이상(FR-PTH-08): 창 안 오류율·p95 지연·비캡슐 응답 수. 나빠지면 경고하고, 그 릴레이가 지금 주 릴레이이고
        운영 주체가 다른 예비가 있으면 전환 제안(switch_relay, 여는 방향, 승인·서명 필요)."""
        relay_id = relay_rules.canonical(event.get("relay_id"))
        if not relay_id or event.get("resp_kind") in (None, "none") or self.windows is None:
            return
        th = bundle.thresholds["pc05"]
        stats = self.windows.relay_window(relay_id, self.clock(), th["window_seconds"])
        bad = pc05_bad(stats, th)
        open_alert = self.relay_bad.get(relay_id)
        if not bad:
            self.relay_bad.pop(relay_id, None)
            return
        if open_alert is not None:
            self._group("PC05", open_alert, event)
            open_alert["detail"] = {**open_alert.get("detail", {}), **stats, "relay_id": relay_id}
            return
        code = next(iter(event["codes"]), None)
        main = bundle.primary_relay
        targets = relay_rules.switch_targets(bundle.transport, _dest_docs(bundle), relay_id)
        why = "주 릴레이" if main is not None and main.relay_id == relay_id else "예비 릴레이(전환 제안 없음)"
        detail = {**stats, "relay_id": relay_id, "role": why, "switch_to": targets[0].relay_id if targets and why == "주 릴레이" else None}
        self.relay_bad[relay_id] = self._hit("PC05", event, code, detail)
        if main is not None and main.relay_id == relay_id and targets:
            t = targets[0]
            self._propose("PC05", "switch_relay", None, code, {"from_relay": relay_id, "to_relay": t.relay_id, "to_operator": t.operator})

    def _pc06(self, event: dict, bundle: PolicyBundle) -> None:
        """비공모 조건(C1): 이 요청이 지난 릴레이의 운영 주체가 목적지(AI 쪽) 운영 주체와 같으면 경고(정책 판·릴레이·목적지마다 한 번)."""
        relay_id = relay_rules.canonical(event.get("relay_id"))
        dest = bundle.destinations.get(event.get("dest_id") or "")
        row = next((r for r in bundle.relays if r.relay_id == relay_id), None)
        if row is None or dest is None or not dest.via_ohttp or row.operator != dest.operator:
            return
        if self._once("PC06", (event.get("policy_version"), relay_id, dest.dest_id)):
            self._hit("PC06", event, None, {"relay_id": relay_id, "operator": row.operator})

    def _pc07(self, event: dict, bundle: PolicyBundle) -> None:
        """증거 위반 비율: 창 안 반입 판정 가운데 D-EVI·D-RPL 비율이 임계 이상이면 경고하고 보류 정책(목적지 정지 판) 제안."""
        if self.windows is None:
            return
        dest_id = event["dest_id"]
        th = bundle.thresholds["pc07"]
        stats = self.windows.import_window(dest_id, self.clock(), th["window_seconds"])
        bad = stats["samples"] >= th["min_samples"] and (stats["ratio"] or 0) >= th["ratio"]
        open_alert = self.import_bad.get(dest_id)
        if not bad:
            self.import_bad.pop(dest_id, None)
            return
        if open_alert is not None:
            self._group("PC07", open_alert, event)
            open_alert["detail"] = stats
            return
        code = next((c for c in event["codes"] if c in relay_rules.PC07_CODES), None)
        self.import_bad[dest_id] = self._hit("PC07", event, code, stats)
        dest = bundle.destinations.get(dest_id)
        if dest is not None and dest.status != "suspended":
            self._propose("PC07", "hold_destination", dest_id, code, dict(stats))  # 근거(창·표본·위반 건수·비율, 원문 없음)

    def _egress_rules(self, event: dict, bundle: PolicyBundle) -> list[AutoAction]:
        """송신 검사(egress)가 낸 이벤트만 본다(core 의 send 단계 이벤트는 같은 요청이라 세지 않는다)."""
        done: list[AutoAction] = []
        dest_id = event.get("dest_id")
        # PC03 키 설정 불일치: egress 키 핀 검사가 이미 막았다. 관측한 공개 값으로 핀 갱신 제안(여는 방향, 승인 필요)
        if "B-KEY" in event["codes"]:
            self._hit("PC03", event, "B-KEY")
            done.append(self._record_block("PC03", event, "B-KEY"))
            if event.get("key_config_sha256") and event.get("key_id") is not None:
                self._propose("PC03", "update_pin", dest_id, "B-KEY", {"key_id": event["key_id"], "config_sha256": event["key_config_sha256"]})
        # PC04 식별 정보 포함: 식별 위생 검사가 이미 막았다
        if "B-IDN" in event["codes"]:
            self._hit("PC04", event, "B-IDN")
            done.append(self._record_block("PC04", event, "B-IDN"))
        self._pc05(event, bundle)  # PC05 릴레이 이상(경고·전환 제안만)
        self._pc06(event, bundle)  # PC06 비공모 조건(경고만)
        seen = event.get("key_config_sha256")
        ohttp = event.get("transport") in OHTTP_TRANSPORTS
        # PC08 키 설정 분할: egress 가 받은 게시값이 등록 때 나눈 공용 게시값과 다르다(이 기관만 다른 키를 받았을 수 있다)
        if ohttp and seen and self.posting_sha256 and seen != self.posting_sha256:
            if self._once("PC08", (dest_id, seen)):
                self._hit("PC08", event, "B-KEY")
            if bundle.key_posting_action == "suspend":
                done.append(self.suspend("PC08", dest_id, "B-KEY", event.get("policy_version")))
        # PC09 크기 분석: 정책 패딩이 꺼진 채 캡슐을 보냈다. 정책 판마다 한 번 권고(동작 없음)
        if ohttp and event["stage"] == "egress_sent" and not bundle.padding[0] and self._once("PC09", event.get("policy_version")):
            self._hit("PC09", event, None)
        return done

    def _record_block(self, rule_id: str, event: dict, code: str) -> AutoAction:
        action = AutoAction(len(self.actions) + 1, rule_id, "block", event.get("dest_id"), code, event.get("policy_version"),
                            self.clock(), True, "이미 차단됨(core·egress), 이벤트와 정책 버전을 기록")
        self.actions.append(action)
        return action

    def suspend(self, rule_id: str, dest_id: str | None, code: str, policy_version: str | None) -> AutoAction:
        applied, result = False, "목적지 없음"
        applied_by = None
        if dest_id and self.status_path is not None:
            bundle = self.policy()
            entries: dict[str, dict] = {}
            if policy_version != bundle.policy_version:
                result = "다른 정책 판의 이벤트라 적용하지 않음"
            elif self.dest_status(applied=entries).get(dest_id) == "suspended":
                if rule_id == "PC02" and entries.get(dest_id, {}).get("by") == "core:PC02":
                    applied_by, result = "core", "core 가 정지 상태를 기록함"
                else:
                    result = "이미 정지됨"
            else:
                append_status_locked(self.status_path, dest_id=dest_id, status="suspended", reason_code=code,
                                     actor=f"pathmon:{rule_id}", policy_version=bundle.policy_version, clock=self.clock)
                applied, result = True, "정지 기록(core 는 다음 요청부터 B-APV)"
                applied_by = "pathmon"
        action = AutoAction(len(self.actions) + 1, rule_id, "suspend_destination", dest_id, code, policy_version,
                            self.clock(), applied, result, applied_by)
        self.actions.append(action)
        return action

    def _propose(self, rule_id: str, kind: str, dest_id: str | None, code: str | None, detail: dict | None = None) -> None:
        # 보류 제안은 목적지마다 하나(근거 창 통계가 달라도 대기 중인 것이 있으면 새로 만들지 않는다)
        if any(p.kind == kind and p.dest_id == dest_id and (kind == "hold_destination" or p.detail == detail) and not p.applied for p in self.proposals):
            return
        self.proposals.append(ControlProposal(len(self.proposals) + 1, rule_id, kind, dest_id, code, self.clock(), detail=detail))

    def mark_applied(self) -> None:
        """적재된 정책 판에 제안 내용이 들어갔으면 applied·applied_in 을 남긴다(한 번 남기면 지우지 않는다, UC-05 사후 조건)."""
        bundle = self.policy()
        main = bundle.primary_relay
        for p in self.proposals:
            if p.applied:
                continue
            d = p.detail or {}
            done = False
            if p.kind == "switch_relay":
                done = main is not None and main.relay_id == d.get("to_relay")
            elif p.kind == "update_pin":
                pin = bundle.key_pin(p.dest_id or "")
                done = pin is not None and pin.get("key_id") == d.get("key_id") and pin.get("config_sha256") == d.get("config_sha256")
            elif p.kind == "hold_destination":
                dest = bundle.destinations.get(p.dest_id or "")
                done = dest is not None and dest.status == "suspended"
            if done:
                p.applied, p.applied_in = True, bundle.policy_version

    def rules_view(self) -> list[dict]:
        out = []
        for r in RULES:
            st = self.states[r.rule_id]
            out.append({**asdict(r), "state": st.state(r.implemented), "hits": st.hits, "suppressed": st.suppressed, "last_ts": st.last_ts,
                        "last_dest_id": st.last_dest_id, "last_code": st.last_code, "last_policy_version": st.last_policy_version})
        return out


class Pathmon:
    def __init__(self, policy: Callable[[], PolicyBundle], ring: KeyRing, status_path: Path | None,
                 key_config: dict | None = None, clock: Callable[[], float] = time.time, mark: StatusMark | None = None) -> None:
        """ring 은 재개 검증 링(재개 전용 열쇠)이다(R2-M4)."""
        self.collector = EventCollector()
        self.aggregator = PathAggregator()
        self.key_config = key_config or {}
        self.rules = RiskRuleEngine(policy, status_path, ring, clock, mark=mark, posting_sha256=self.key_config.get("key_config_sha256"))
        self.rules.windows = self.aggregator
        self.policy = policy
        self.clock = clock
        self.epoch = secrets.token_hex(4)  # 이 프로세스의 순번 계열. 다르면 화면이 처음부터 다시 읽는다
        self._lock = threading.Lock()

    def ingest(self, event: object) -> bool:
        with self._lock:
            ok = self.collector.accept(event)
            if ok is None:
                return False
            self.aggregator.add(ok)
            self.rules.evaluate(ok)
            return True

    def relay_rows(self) -> list[dict]:
        """정책의 릴레이(주·예비, 운영 주체)와 관측한 릴레이를 합친 목록. 창 통계와 PC05 상태를 붙인다(원문 없음)."""
        bundle = self.policy()
        th = bundle.thresholds["pc05"]
        now = self.clock()
        policy_rows = {r.relay_id: r for r in bundle.relays}
        order = list(policy_rows) + sorted(r for r in self.aggregator.relays if r not in policy_rows)
        out = []
        for rid in order:
            r = policy_rows.get(rid)
            stat = self.aggregator.relays.get(rid, SegmentStat()).view()
            window = self.aggregator.relay_window(rid, now, th["window_seconds"])
            pc05 = "bad" if pc05_bad(window, th) else ("ok" if window["samples"] else "idle")
            out.append({"relay_id": rid, "role": r.role if r else "unlisted", "operator": r.operator if r else None,
                        "primary": r is not None and r.role == "primary", "pc05": pc05, "window": window, **stat})
        return out

    def flow(self) -> dict:
        status = self.rules.dest_status()
        bundle = self.policy()
        dests = sorted(set(status) | set(self.aggregator.destinations))
        main = bundle.primary_relay
        return {
            "policy_version": bundle.policy_version,
            "transport_mode": bundle.transport.get("mode"),
            "primary_relay": main.relay_id if main else None,
            "segments": [{"segment_id": s, **meta, **self.aggregator.segments[s].view()} for s, meta in SEGMENTS.items()],
            "relays": self.relay_rows(),
            "destinations": [{"dest_id": d, "status": status.get(d, "unknown"), **self.aggregator.destinations.get(d, SegmentStat()).view()} for d in dests],
        }

    def proposals_view(self) -> list[dict]:
        with self._lock:
            self.rules.mark_applied()
            return [asdict(p) for p in self.rules.proposals]

    def conditions(self, guard: list[str] | None = None, scope_cells: list[dict] | None = None, scope_match: bool | None = None) -> dict:
        """비식별 조건판(FR-PTH-09, NFR-SEC-07, 부록 9). guard 는 egress 가 알린 송신 검사 이름(닿지 않으면 None),
        scope_cells 는 범위표의 '기관 식별자'(AGY_ID) 칸, scope_match 는 범위표 해시가 정책 scope_sha256 과 같은지."""
        bundle = self.policy()
        relays = bundle.relays
        main = bundle.primary_relay
        ai = {d.dest_id: d.operator for d in bundle.destinations.values() if d.via_ohttp}
        same = [{"relay_id": r.relay_id, "role": r.role, "dest_id": dest, "operator": r.operator}
                for r in relays for dest, op in ai.items() if r.operator == op]
        c1_state = "unknown" if not relays or not ai else ("unmet" if any(s["role"] == "primary" for s in same) else "met")
        c1_note = ("주 릴레이 운영 주체가 AI 쪽과 같다(PC06 경고). 공모하면 출발 주소와 내용이 묶인다" if c1_state == "unmet" else
                   "예비 릴레이 운영 주체가 AI 쪽과 같다(그 예비는 전환 대상 아님, IF-NET-05)" if same else
                   "릴레이 운영 주체 라벨이 AI 쪽과 다르다(라벨 비교. 실제 비공모는 운영 약정으로 확인)")
        ohttp = self.ohttp_status()
        posting = ohttp["posting"]["state"]
        c2_state = {"match": "met", "split": "unmet"}.get(posting, "unknown")
        names = list(guard) if guard is not None else None
        weakened = [k for k in ("current_certificate", "api_key_in_capsule") if bundle.experiments.get(k)]
        if names is None:
            c3_state = "unknown"
        elif all(n in names for n in ("path", "key", "idn")):
            c3_state = "enforced" if not bundle.experiments.get("current_certificate") else "partial"
        else:
            c3_state = "unmet"
        cells = list(scope_cells or [])
        decisive = [c for c in cells if c.get("apply") in ("decisive", "block")]
        advisory = [c for c in cells if c.get("apply") == "advisory"]
        if not cells or scope_match is False:
            c4_state = "unknown"
        elif decisive and not advisory:
            c4_state = "met"
        else:
            c4_state = "partial"
        return {
            "board_version": "1",
            "policy_version": bundle.policy_version,
            "conditions": [
                {"id": "C1", "title": "릴레이와 AI 쪽 운영 주체 분리(비공모)", "owner": "운영", "basis": "RFC 9458 초록·6.1절",
                 "rule": "PC06", "state": c1_state, "note": c1_note,
                 "detail": {"primary_relay": main.relay_id if main else None,
                            "relays": [r.to_dict() for r in relays], "ai_operators": [{"dest_id": k, "operator": v} for k, v in sorted(ai.items())],
                            "same_operator": same, "pc06_hits": self.rules.states["PC06"].hits}},
                {"id": "C2", "title": "여러 기관이 같은 릴레이·같은 키 설정 사용", "owner": "운영", "basis": "RFC 9458 7절·6.2.3절",
                 "rule": "PC08", "state": c2_state,
                 "note": ("egress 가 받은 키 설정이 공용 게시값 사본과 같다(이 기관 기준. 다른 기관 사용은 운영에서 확인, AT03)"
                          if c2_state == "met" else "egress 가 받은 키 설정이 공용 게시값과 다르다(키 설정 분할 의심, PC08)"
                          if c2_state == "unmet" else "아직 보낸 OHTTP 요청이 없어 판단하지 않는다"),
                 "detail": {"primary_relay": main.relay_id if main else None, "posting_state": posting,
                            "observed_key_id": ohttp["posting"]["observed_key_id"], "pc08_hits": self.rules.states["PC08"].hits}},
                {"id": "C3", "title": "캡슐 안에 기관 식별 정보 없음", "owner": "게이트웨이(강제)", "basis": "RFC 9458 6.1절",
                 "rule": "PC04", "state": c3_state,
                 "note": ("송신 검사 path·key·idn 이 늘 켜져 있고 식별 위생 검사(B-IDN)가 외부용 확인서·헤더 허용 목록을 강제한다"
                          if c3_state == "enforced" else "현행 확인서 실험 판(기관 키 서명)이 켜져 실험자 요청에 한해 약해진다"
                          if c3_state == "partial" else "egress 송신 검사 상태를 읽지 못했다" if c3_state == "unknown"
                          else "송신 검사 구성이 기대와 다르다"),
                 "detail": {"guard": names, "b_idn_blocks": self.rules.states["PC04"].hits, "experiments": weakened}},
                {"id": "C4", "title": "내용 속 기관 식별 정보 없음", "owner": "AI-DLP", "basis": "RFC 9458 7절",
                 "rule": None, "state": c4_state,
                 "note": ("범위표 '기관 식별자' 칸이 경보 강도라 탐지되면 보류(결정 아님). 기관 식별자 규칙을 등록하기 전까지 한계로 둔다"
                          if c4_state == "partial" else "범위표 '기관 식별자' 칸이 결정 강도다" if c4_state == "met"
                          else "범위표를 읽지 못했거나 정책의 범위표 해시와 다르다"),
                 "detail": {"item": "AGY_ID", "cells": cells, "scope_match": scope_match, "scope_version": bundle.scope_version}},
            ],
        }

    def ohttp_status(self) -> dict:
        bundle = self.policy()
        last = self.aggregator.last_key
        pin_rows = []
        for p in bundle.transport.get("key_pins", []):
            seen = last.get("key_config_sha256")
            state = "unknown" if not seen else ("match" if seen == p["config_sha256"] and last.get("key_id") == p["key_id"] else "mismatch")
            pin_rows.append({"dest_id": p["dest_id"], "key_id": p["key_id"], "config_sha256": p["config_sha256"], "state": state})
        reference = self.key_config.get("key_config_sha256")
        seen = last.get("key_config_sha256")
        now = self.clock()
        enabled, bucket = bundle.padding
        return {
            "key_id": self.key_config.get("key_id", last.get("key_id")),
            "kem_id": f"0x{KEM_ID:04x}", "kdf_id": f"0x{KDF_ID:04x}", "aead_id": f"0x{AEAD_ID:04x}",
            "suite": "DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / AES-128-GCM",
            "key_config_sha256": reference if reference is not None else seen,
            "pins": pin_rows,
            # 공용 게시값(FR-ENC-06, PC08): 등록 때 나눈 사본과 egress 가 마지막으로 받아 쓴 키 설정
            "posting": {"reference_sha256": reference, "observed_key_id": last.get("key_id"), "observed_sha256": seen,
                        "observed_ts": last.get("ts"),
                        "state": "unknown" if not (reference and seen) else ("match" if seen == reference else "split"),
                        "on_mismatch": bundle.key_posting_action},
            "padding": {"enabled": enabled, "bucket_bytes": bucket},
            "counts": {MEDIA_REQUEST: self.aggregator.ohttp[MEDIA_REQUEST], MEDIA_RESPONSE: self.aggregator.ohttp[MEDIA_RESPONSE]},
            "unencapsulated_responses": self.aggregator.ohttp["unencapsulated"],
            "unencapsulated_window": {"window_s": int(LIVE_WINDOW),
                                      "count": sum(1 for t in self.aggregator.unencapsulated_ts if now - t <= LIVE_WINDOW)},
            "unencapsulated_policy": bundle.transport.get("unencapsulated_response"),
        }

    def stats(self) -> dict:
        return {"accepted": self.collector.accepted, "rejected": self.collector.rejected, "requests": len(self.aggregator.requests)}

    def live(self, since: int | None = None, epoch: str | None = None, limit: int = LIVE_LIMIT) -> dict:
        """실시간 관제(증분 조회). since 는 앞서 받은 seq, epoch 는 앞서 받은 epoch 다. 둘이 맞으면 그 뒤에 바뀐 요청만,
        아니면(처음·pathmon 재시작·잘못된 값) 최근 요청을 처음부터 주고 reset=true 를 붙인다.
        요청마다 단계별 결과(원문 없음)를 싣고, 최근 1분 요청·차단·보류 수와 목적지 상태(정지 사유 코드 포함)를 함께 준다."""
        limit = max(1, min(limit, 100))
        with self._lock:
            agg = self.aggregator
            reset = since is None or epoch != self.epoch or since < 0 or since > agg.seq
            floor = 0 if reset else since
            changed = sorted(((s, ref) for ref, s in agg.req_seq.items() if s > floor), reverse=True)[:limit]
            rows = []
            for seq, ref in changed:
                row = agg.summary(ref)
                if row is None:
                    continue
                row.update(seq=seq, first_ts=min(e["ts"] for e in agg.requests[ref]), ohttp=row["transport"] in OHTTP_TRANSPORTS,
                           steps=agg.trace(ref) or [])
                rows.append(row)
            now = self.clock()
            minute = Counter()
            for ref, evs in agg.requests.items():
                if now - min(e["ts"] for e in evs) <= LIVE_WINDOW:
                    s = agg.summary(ref)
                    minute["requests"] += 1
                    if s is not None and s["verdict"] in ("block", "hold", "error"):
                        minute[s["verdict"]] += 1
            seq = agg.seq
        applied: dict[str, dict] = {}
        status = self.rules.dest_status(applied=applied)
        bundle = self.policy()
        dests = []
        for dest_id in sorted(status):
            entry = applied.get(dest_id) or {}
            suspended = status[dest_id] == "suspended"
            by = str(entry.get("by") or "")
            dests.append({"dest_id": dest_id, "status": status[dest_id],
                          "reason_code": entry.get("reason_code") if suspended else None,
                          "by": ("auto" if by.startswith(("core:", "pathmon:")) else "admin" if by else None) if suspended else None,
                          "at": entry.get("at") if suspended else None})
        return {"epoch": self.epoch, "seq": seq, "reset": reset, "now": round(now, 3), "policy_version": bundle.policy_version,
                "transport_mode": bundle.transport.get("mode"), "requests": rows,
                "minute": {"window_s": int(LIVE_WINDOW), "requests": minute["requests"], "block": minute["block"], "hold": minute["hold"],
                           "error": minute["error"]},
                "destinations": dests}
