"""SDPN 상태(core 프로세스 안, 결정은 한 곳): 단말별 누적 특징·격리·외부 목적지 보류·두 관리자 해제·관측 이벤트.

이벤트는 대시보드가 since=seq 로 끌어간다(질문 원문·응답 원문은 담지 않는다. 단말은 HMAC 참조값 앞 12자만).
격리·보류 상태는 N2SF_RUNTIME_DIR/sdpn-state.json 에 남겨 core 를 다시 띄워도 풀리지 않게 한다.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import threading
import time
from collections import deque
from dataclasses import asdict
from pathlib import Path

from . import engine
from .engine import History, Plan

ADMIN_RE = re.compile(r"^[A-Za-z0-9가-힣._-]{1,32}$")
ACTIONS = ("quarantine", "request_resume", "approve_resume", "suspend_ext", "request_ext_resume", "approve_ext_resume", "reset")
DECISION_KO = {"ALLOW_EXT": "허용(외부)", "ALLOW_INT": "허용(내부)", "RESTRICT_INT": "Restrict(내부 전환)", "BLOCK": "차단",
               "HOLD": "보류", "QUARANTINE": "격리"}


class GovError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code, self.message = code, message


def short(ref: str | None) -> str | None:
    return ref[:12] if isinstance(ref, str) else None


class SdpnState:
    def __init__(self, path: Path | None = None, clock=time.time) -> None:
        self.path = path
        self.clock = clock
        self.lock = threading.RLock()
        self.histories: dict[str, History] = {}
        self.quarantined: dict[str, dict] = {}
        self.resume_requests: dict[str, dict] = {}
        self.ext_hold: dict | None = None
        self.ext_resume_request: dict | None = None
        self.kpis = {"total": 0, "ext": 0, "int": 0, "restrict": 0, "block": 0, "hold": 0, "quarantine": 0, "threat": 0}
        self.events: deque = deque(maxlen=500)
        self.decisions: deque = deque(maxlen=120)
        self.seq = 0
        self._load()

    # 저장 -----------------------------------------------------------------
    def _load(self) -> None:
        if self.path is None or not self.path.exists():
            return
        try:
            doc = json.loads(self.path.read_text(encoding="utf-8"))
            self.quarantined = dict(doc.get("quarantined") or {})
            self.resume_requests = dict(doc.get("resume_requests") or {})
            self.ext_hold = doc.get("ext_hold")
            self.ext_resume_request = doc.get("ext_resume_request")
            for ref, h in (doc.get("histories") or {}).items():
                self.histories[ref] = History(**h)
            self.kpis.update(doc.get("kpis") or {})
        except (OSError, ValueError, TypeError):
            pass  # 읽지 못하면 빈 상태(격리 목록이 사라지는 쪽이므로 이벤트로 알린다)

    def _save(self) -> None:
        if self.path is None:
            return
        doc = {"quarantined": self.quarantined, "resume_requests": self.resume_requests, "ext_hold": self.ext_hold,
               "ext_resume_request": self.ext_resume_request, "kpis": self.kpis,
               "histories": {ref: asdict(h) for ref, h in self.histories.items()}}
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".sdpn-")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(doc, f, ensure_ascii=False)
            os.replace(tmp, self.path)
        except OSError:
            pass

    def _event(self, kind: str, **fields) -> None:
        self.seq += 1
        self.events.append({"seq": self.seq, "ts": round(self.clock(), 3), "type": kind, **fields})

    def _history(self, ref: str) -> History:
        h = self.histories.get(ref)
        if h is None:
            h = self.histories[ref] = History()
        return h

    # 판정 -----------------------------------------------------------------
    def is_quarantined(self, ref: str | None) -> bool:
        with self.lock:
            return bool(ref) and ref in self.quarantined

    @property
    def ext_held(self) -> bool:
        return self.ext_hold is not None

    def plan(self, ref: str, *, request_ref: str | None, grade: str, requested: str, dlp_verdict: str, dlp_reasons: list[str],
             ext_available: bool, int_available: bool) -> Plan:
        with self.lock:
            now = self.clock()
            h = self._history(ref)
            p = engine.decide(h, now, grade=grade, requested=requested, dlp_verdict=dlp_verdict, dlp_reasons=dlp_reasons,
                              quarantined=ref in self.quarantined, ext_available=ext_available and not self.ext_held,
                              int_available=int_available)
            rr = short(request_ref)
            self._event("score.calculated", terminal=short(ref), request=rr, trust=p.trust, level=p.level, grade=p.grade,
                        contributors=[c for c in p.scores["contributors"] if c["delta"] < 0])
            self._event("route.decided", terminal=short(ref), request=rr, decision=p.decision, decision_ko=DECISION_KO.get(p.decision),
                        route=p.route, code=p.code, reason=p.reason, reason_ko=engine.REASON_KO.get(p.reason, p.reason))
            if p.decision == "QUARANTINE" and ref not in self.quarantined:
                self.quarantined[ref] = {"since": round(now, 3), "reason": p.reason, "by": "sdpn"}
                self._event("enforcement.requested", terminal=short(ref), action="quarantine",
                            detail="단말의 AI 경로 전부 차단(core 판정 + 단말 방화벽 n2sf_guard 대상)")
                self._save()
            return p

    def observe(self, ref: str | None, *, request_ref: str | None, plan: dict | None, action: str, codes: list[str],
                grade: str | None, dest_id: str | None, path_mode: str | None, req_bytes: int, resp_bytes: int,
                threats: list[dict] | None = None) -> None:
        if not ref:
            return
        with self.lock:
            now = self.clock()
            h = self._history(ref)
            external = dest_id == "ext-ai"
            kind = "ext" if external else ("int" if dest_id else None)
            engine.observe(h, now, grade=grade, dest_kind=kind, action=action, codes=codes, req_bytes=req_bytes,
                           resp_bytes=resp_bytes, external=external)
            after = engine.score(h, now)
            decision = (plan or {}).get("decision")
            self.kpis["total"] += 1
            if action == "PASS":
                self.kpis["ext" if external else "int"] += 1
                if decision == "RESTRICT_INT":
                    self.kpis["restrict"] += 1
            elif "S-QRN" in codes:
                self.kpis["quarantine"] += 1
            elif action == "HOLD":
                self.kpis["hold"] += 1
            else:
                self.kpis["block"] += 1
            inbound = sorted(set(codes) & engine.INBOUND_CODES)
            if inbound:
                self.kpis["threat"] += 1
                self._event("threat.detected", terminal=short(ref), request=short(request_ref), codes=inbound,
                            rules=[t["rule_id"] for t in threats or []], trust_after=after["ts_combined"],
                            detail="외부 응답 위협 → 같은 단말 신뢰도에 반영")
            row = {"ts": round(now, 3), "request": short(request_ref), "terminal": short(ref), "grade": grade,
                   "requested": (plan or {}).get("requested"), "decision": decision, "decision_ko": DECISION_KO.get(decision or ""),
                   "reason_ko": (plan or {}).get("reason_ko"), "route": dest_id, "path_mode": path_mode, "action": action,
                   "codes": list(codes), "trust_before": (plan or {}).get("trust"), "trust_after": after["ts_combined"],
                   "level_after": engine.level_of(after["ts_combined"]),
                   "candidates": _candidates(plan, dest_id)}
            self.decisions.append(row)
            self._event("request.completed", **{k: row[k] for k in ("terminal", "request", "action", "codes", "route", "trust_after")})
            self._save()

    # 관리 -----------------------------------------------------------------
    def gov(self, action: str, admin: str, terminal: str | None = None) -> dict:
        if action not in ACTIONS:
            raise GovError("action", "모르는 조치")
        if not isinstance(admin, str) or not ADMIN_RE.match(admin):
            raise GovError("admin", "관리자 이름(1~32자, 글자·숫자·._-)이 필요하다")
        with self.lock:
            now = round(self.clock(), 3)
            if action == "reset":
                self.histories.clear(), self.quarantined.clear(), self.resume_requests.clear()
                self.ext_hold = self.ext_resume_request = None
                self.kpis = {k: 0 for k in self.kpis}
                self.decisions.clear()
                self._event("governance.updated", action="reset", admin=admin, detail="시연 초기화")
            elif action in ("suspend_ext", "request_ext_resume", "approve_ext_resume"):
                self._gov_ext(action, admin, now)
            else:
                ref = self._find(terminal)
                if action == "quarantine":
                    self.quarantined[ref] = {"since": now, "reason": "ADMIN", "by": admin}
                    self._event("enforcement.requested", terminal=short(ref), action="quarantine", admin=admin, detail="관리자 수동 격리")
                elif action == "request_resume":
                    if ref not in self.quarantined:
                        raise GovError("state", "격리된 단말이 아니다")
                    self.resume_requests[ref] = {"by": admin, "at": now}
                    self._event("governance.updated", action="request_resume", terminal=short(ref), admin=admin,
                                detail="격리 해제 요청(다른 관리자 승인 필요)")
                else:
                    req = self.resume_requests.get(ref)
                    if req is None:
                        raise GovError("state", "해제 요청이 없다")
                    if req["by"] == admin:
                        raise GovError("two_person", "요청한 관리자는 승인할 수 없다(두 관리자 원칙)")
                    self.quarantined.pop(ref, None)
                    self.resume_requests.pop(ref, None)
                    self.histories[ref] = History()  # 해제하면 누적 위험을 새로 센다(바로 다시 격리되지 않게)
                    self._event("governance.updated", action="approve_resume", terminal=short(ref), admin=admin,
                                requested_by=req["by"], detail="격리 해제(두 관리자 승인)")
            self._save()
            return self.governance()

    def _gov_ext(self, action: str, admin: str, now: float) -> None:
        if action == "suspend_ext":
            self.ext_hold = {"by": admin, "at": now}
            self.ext_resume_request = None
            self._event("destination.suspended", dest="ext-ai", admin=admin, detail="외부 목적지 정지: O 등급도 내부 AI 로 전환")
        elif action == "request_ext_resume":
            if self.ext_hold is None:
                raise GovError("state", "외부 목적지가 정지 상태가 아니다")
            self.ext_resume_request = {"by": admin, "at": now}
            self._event("governance.updated", action="request_ext_resume", admin=admin, detail="외부 목적지 재개 요청")
        else:
            req = self.ext_resume_request
            if req is None:
                raise GovError("state", "재개 요청이 없다")
            if req["by"] == admin:
                raise GovError("two_person", "요청한 관리자는 승인할 수 없다(두 관리자 원칙)")
            self.ext_hold = self.ext_resume_request = None
            self._event("governance.updated", action="approve_ext_resume", admin=admin, requested_by=req["by"], detail="외부 목적지 재개")

    def _find(self, terminal: str | None) -> str:
        if not isinstance(terminal, str) or not re.match(r"^[0-9a-f]{6,64}$", terminal):
            raise GovError("terminal", "단말 참조값이 필요하다")
        hits = [r for r in set(self.histories) | set(self.quarantined) if r.startswith(terminal)]
        if len(hits) != 1:
            raise GovError("terminal", "단말을 찾지 못했다")
        return hits[0]

    # 보기 -----------------------------------------------------------------
    def governance(self) -> dict:
        return {"quarantined": [{"terminal": short(r), **v, "resume_request": self.resume_requests.get(r)} for r, v in self.quarantined.items()],
                "ext_hold": self.ext_hold, "ext_resume_request": self.ext_resume_request}

    def snapshot(self, since: int = 0, ext_policy_status: str | None = None) -> dict:
        with self.lock:
            now = self.clock()
            terminals = []
            for ref, h in self.histories.items():
                sc = engine.score(h, now)
                terminals.append({"terminal": short(ref), "trust": sc["ts_combined"], "ts_flow": sc["ts_flow"],
                                  "level": engine.level_of(sc["ts_combined"]), "grade_hwm": h.grade, "requests": h.requests,
                                  "counters": {"label_mismatches": h.label_mismatches, "policy_risk": h.policy_risk_cnt,
                                               "path_downgrade": h.path_downgrade_cnt, "inbound_fail": h.inbound_fail_cnt,
                                               "response_threat": h.response_threat_cnt, "c_attempts": h.c_attempts,
                                               "egress_bytes": h.egress_bytes},
                                  "contributors": sc["contributors"], "flow": sc["flow"],
                                  "quarantined": ref in self.quarantined})
            terminals.sort(key=lambda t: t["trust"])
            return {"now": round(now, 3), "model_kind": engine.MODEL_KIND, "theta_1": engine.THETA_1, "theta_2": engine.THETA_2,
                    "kpis": dict(self.kpis), "ext": {"policy_status": ext_policy_status, "held": self.ext_hold is not None},
                    "governance": self.governance(), "terminals": terminals, "decisions": list(self.decisions)[-60:],
                    "events": [e for e in self.events if e["seq"] > since][-200:], "last_seq": self.seq}


def _candidates(plan: dict | None, dest_id: str | None) -> list[dict]:
    """후보 표(외부·내부 AI): 쓸 수 있었는지와 제외 사유."""
    if not plan:
        return []
    grade, ts, requested = plan.get("grade"), plan.get("trust") or 0, plan.get("requested")
    ext_ex = []
    if grade in ("S", "C"):
        ext_ex.append(f"{grade} 등급")
    if ts < engine.THETA_1:
        ext_ex.append("신뢰도 θ1 미만")
    if plan.get("reason") == "EXT_SUSPENDED":
        ext_ex.append("목적지 정지")
    int_ex = ["C 등급"] if grade == "C" else []
    if plan.get("decision") == "QUARANTINE":
        ext_ex.append("격리")
        int_ex.append("격리")
    return [{"id": "ext-ai", "zone": "외부(OHTTP)", "eligible": not ext_ex, "exclusions": ext_ex, "selected": dest_id == "ext-ai",
             "requested": requested == "ext"},
            {"id": "int-ai", "zone": "내부", "eligible": not int_ex, "exclusions": int_ex, "selected": dest_id == "int-ai",
             "requested": requested == "int"}]
