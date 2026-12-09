"""경로 관제(pathmon) 핵심(FR-PTH-01·03·04·05·06·07, 분석서 F09).

  EventCollector   텔레메트리 이벤트 v3 를 스키마로 검사해 받는다(형식이 틀리면 버리고 센다).
  PathAggregator   요청·구간·릴레이·목적지 단위로 집계한다. 비캡슐 응답(resp_kind=unencapsulated)은 누적과 최근 1분 창으로 센다(PC05 입력).
  RiskRuleEngine   부록 11 위험 규칙 PC01~PC09 를 평가한다. 구현은 PC01~PC04·PC08·PC09 이고 PC05~PC07 은 상태만 낸다.
                   규칙의 implemented 는 실제 송신 검사와 같아야 한다(FR-PTH-05): PC03 은 egress 키 핀 검사(B-KEY),
                   PC04 는 식별 위생 검사(B-IDN), PC08 은 egress 가 쓴 키 설정과 공용 게시값 사본 비교, PC09 는 정책 패딩.
  AutoAction       닫는 방향(차단 기록, 목적지 정지, 전체 송신 중지)만 스스로 적용한다(FR-PTH-06).
  ControlProposal  여는 방향(재개, 릴레이 전환, 핀 갱신)은 제안만 만들고 적용하지 않는다(관리자 승인·서명은 control).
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
    "terminal-core": {"from": "terminal", "to": "core", "protection": "TLS(mTLS 는 발표 뒤)", "sees": {"core": "요청 전체(업무망 안, 기관 경계 안쪽)"}},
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
    RuleDef("PC05", "릴레이 이상", "오류율·p95 지연 임계 초과, 비캡슐 응답 급증", "경고 후 예비 릴레이 전환 제안(승인)", "P1", False),
    RuleDef("PC06", "비공모 조건 미충족", "릴레이 운영 주체와 AI 운영 주체가 같음", "경고(C1 미충족 표시)", "P1", False),
    RuleDef("PC07", "증거 위반 비율", "D-EVI·D-RPL 비율 임계 초과", "경고 후 보류 정책 제안", "P2", False),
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
    reason_code: str
    ts: float
    requires: str = "관리자 승인 + 정책 서명 키 서명(control, GOV-POL-01·03)"
    applied: bool = False
    detail: dict | None = None  # update_pin: 관측한 공개 값 {key_id, config_sha256}(키 설정 해시, 비밀 아님)

    def __post_init__(self) -> None:
        if self.kind not in OPENING_ACTIONS:
            raise ValueError("제안은 여는 방향 동작만 담는다")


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

    def add(self, event: dict) -> None:
        self.seq += 1
        for seg in segments_of(event):
            self.segments[seg].add(event)
        if event["source"] == "egress" and event.get("relay_id"):
            self.relays.setdefault(event["relay_id"], SegmentStat()).add(event)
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
        self._seen: dict[str, OrderedDict] = {"PC08": OrderedDict(), "PC09": OrderedDict()}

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

    def _hit(self, rule_id: str, event: dict, code: str | None) -> dict:
        st = self.states[rule_id]
        st.hits += 1
        st.last_ts, st.last_dest_id, st.last_code, st.last_policy_version = event["ts"], event.get("dest_id"), code, event.get("policy_version")
        alert = {"rule_id": rule_id, "code": code, "dest_id": event.get("dest_id"), "request_ref": event.get("request_ref"),
                 "stage": event["stage"], "source": event["source"], "transport": event.get("transport"),
                 "policy_version": event.get("policy_version"), "ts": event["ts"], "count": 1, "last_request_ref": event.get("request_ref")}
        self.hit_log.append(alert)
        return alert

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
        if event["source"] == "egress":
            done.extend(self._egress_rules(event, bundle))
        return done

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

    def _propose(self, rule_id: str, kind: str, dest_id: str | None, code: str, detail: dict | None = None) -> None:
        if any(p.kind == kind and p.dest_id == dest_id and p.detail == detail and not p.applied for p in self.proposals):
            return
        self.proposals.append(ControlProposal(len(self.proposals) + 1, rule_id, kind, dest_id, code, self.clock(), detail=detail))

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

    def flow(self) -> dict:
        status = self.rules.dest_status()
        bundle = self.policy()
        dests = sorted(set(status) | set(self.aggregator.destinations))
        return {
            "policy_version": bundle.policy_version,
            "transport_mode": bundle.transport.get("mode"),
            "segments": [{"segment_id": s, **meta, **self.aggregator.segments[s].view()} for s, meta in SEGMENTS.items()],
            "relays": [{"relay_id": r, **v.view()} for r, v in sorted(self.aggregator.relays.items())],
            "destinations": [{"dest_id": d, "status": status.get(d, "unknown"), **self.aggregator.destinations.get(d, SegmentStat()).view()} for d in dests],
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
