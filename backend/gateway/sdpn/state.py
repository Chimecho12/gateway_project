"""SDPN 상태(core 프로세스 안, 결정은 한 곳): 단말별 누적 특징·ML 신뢰도·NetFlow 수집기·n2sf_guard 격리·OIDC 두 관리자 해제·실시간 런타임 추적.

이벤트는 대시보드가 since=seq 또는 SSE 스트림으로 끌어간다(질문 원문·응답 원문은 담지 않는다. 단말은 HMAC 참조값 앞 12자만).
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

from . import engine, ml_model
from .engine import History, Plan
from .flow_collector import FlowCollector, FlowRecord
from .fw_bridge import N2sfGuardBridge
from .integrity import failed_layer

ADMIN_RE = re.compile(r"^[A-Za-z0-9가-힣._:@-]{1,64}$")
ACTIONS = ("quarantine", "request_resume", "approve_resume", "suspend_ext", "request_ext_resume", "approve_ext_resume", "reset")
DECISION_KO = {
    "ALLOW_EXT": "허용(외부)",
    "ALLOW_INT": "허용(내부)",
    "RESTRICT_INT": "Restrict(내부 전환)",
    "BLOCK": "차단",
    "HOLD": "보류",
    "QUARANTINE": "격리",
}


class GovError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code, self.message = code, message


def short(ref: str | None) -> str | None:
    return ref[:12] if isinstance(ref, str) else None


def _integrity_counts() -> dict:
    """요청마다 실시간으로 본 응답 무결성 층의 결과 셈(integrity.integrity_view)."""
    return {"checked": 0, "evidence_ok": 0, "evidence_fail": 0, "transport_fail": 0, "precheck_fail": 0, "skipped": 0}


def _dp_counts() -> dict:
    """DeepProve 사후 표본 감사의 관제용 셈. 요청 참조값·표본 ID 는 담지 않는다(표본별 열람은 감사자 역할, NFR-DPS-02)."""
    return {"seen": 0, "sampled": 0, "not_selected": 0, "excluded": 0, "capped": 0, "off": 0, "error": 0, "exported": 0,
            "rejected": 0, "excluded_by": {}, "results": {}}


DP_OUTCOMES = ("sampled", "not_selected", "excluded", "capped", "off", "error")


class SdpnState:
    def __init__(
        self,
        path: Path | None = None,
        clock=time.time,
        *,
        flow_collector: FlowCollector | None = None,
        fw_bridge: N2sfGuardBridge | None = None,
    ) -> None:
        self.path = path
        self.clock = clock
        self.lock = threading.RLock()
        self.flow_collector = flow_collector or FlowCollector(start_udp=False)
        self.fw_bridge = fw_bridge or N2sfGuardBridge()
        self.histories: dict[str, History] = {}
        self.quarantined: dict[str, dict] = {}
        self.resume_requests: dict[str, dict] = {}
        self.ext_hold: dict | None = None
        self.ext_resume_request: dict | None = None
        self.kpis = {"total": 0, "ext": 0, "int": 0, "restrict": 0, "block": 0, "hold": 0, "quarantine": 0, "threat": 0}
        self.integrity = _integrity_counts()
        self.dp = _dp_counts()
        self.events: deque = deque(maxlen=600)
        self.decisions: deque = deque(maxlen=120)
        self.seq = 0
        self._load()
        if self.fw_bridge.override_dir is not None:
            self.fw_bridge.sync_quarantine(self.quarantined, actor="sdpn-boot", reason="boot-sync")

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
            self.integrity.update({k: v for k, v in (doc.get("integrity") or {}).items() if k in self.integrity})
            self.dp.update({k: v for k, v in (doc.get("dp") or {}).items() if k in self.dp})
        except (OSError, ValueError, TypeError):
            pass

    def _save(self) -> None:
        if self.path is None:
            return
        doc = {
            "quarantined": self.quarantined,
            "resume_requests": self.resume_requests,
            "ext_hold": self.ext_hold,
            "ext_resume_request": self.ext_resume_request,
            "kpis": self.kpis,
            "integrity": self.integrity,
            "dp": self.dp,
            "histories": {ref: asdict(h) for ref, h in self.histories.items()},
        }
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

    def _score_for(self, ref: str, h: History, now: float) -> dict:
        cflow, fsrc = self.flow_collector.features_for(ref, now)
        return engine.score(h, now, collected_flow=cflow, flow_source=fsrc)

    # 판정 -----------------------------------------------------------------
    def is_quarantined(self, ref: str | None) -> bool:
        with self.lock:
            return bool(ref) and ref in self.quarantined

    @property
    def ext_held(self) -> bool:
        return self.ext_hold is not None

    def plan(
        self,
        ref: str,
        *,
        request_ref: str | None,
        grade: str,
        requested: str,
        dlp_verdict: str,
        dlp_reasons: list[str],
        ext_available: bool,
        int_available: bool,
    ) -> Plan:
        with self.lock:
            now = self.clock()
            h = self._history(ref)
            cflow, fsrc = self.flow_collector.features_for(ref, now)
            p = engine.decide(
                h,
                now,
                grade=grade,
                requested=requested,
                dlp_verdict=dlp_verdict,
                dlp_reasons=dlp_reasons,
                quarantined=ref in self.quarantined,
                ext_available=ext_available and not self.ext_held,
                int_available=int_available,
                collected_flow=cflow,
                flow_source=fsrc,
            )
            rr = short(request_ref)
            self._event(
                "score.calculated",
                terminal=short(ref),
                request=rr,
                trust=p.trust,
                ts_flow=p.scores["ts_flow"],
                level=p.level,
                grade=p.grade,
                model_kind=p.scores["model_kind"],
                flow_source=fsrc,
                logit=p.scores["calculation"]["combined_model"]["logit"],
                contributors=[c for c in p.scores["contributors"] if c["delta"] < 0],
            )
            self._event(
                "route.decided",
                terminal=short(ref),
                request=rr,
                decision=p.decision,
                decision_ko=DECISION_KO.get(p.decision),
                route=p.route,
                code=p.code,
                rule_row=p.rule_row,
                reason=p.reason,
                reason_ko=engine.REASON_KO.get(p.reason, p.reason),
            )
            if p.decision == "QUARANTINE" and ref not in self.quarantined:
                self.quarantined[ref] = {"since": round(now, 3), "reason": p.reason, "by": "sdpn-ml"}
                fw_st = self.fw_bridge.sync_quarantine(self.quarantined, actor="sdpn-ml", reason=p.reason)
                self._event(
                    "enforcement.requested",
                    terminal=short(ref),
                    request=rr,
                    action="quarantine",
                    enforcer=fw_st["enforcer"],
                    fw_profile=fw_st["wanted_profile"],
                    detail=f"core S-QRN 차단 + n2sf_guard({fw_st['table']}) isolate 프로필 연동",
                )
                self._save()
            return p

    def observe(
        self,
        ref: str | None,
        *,
        request_ref: str | None,
        plan: dict | None,
        action: str,
        codes: list[str],
        grade: str | None,
        dest_id: str | None,
        path_mode: str | None,
        req_bytes: int,
        resp_bytes: int,
        threats: list[dict] | None = None,
        stages: list[dict] | None = None,
        latency_ms: float = 0.0,
        peer: tuple[str, int] | None = None,
        integrity: dict | None = None,
    ) -> None:
        """integrity: integrity.integrity_view 결과(AI 로 보내지 않은 요청이면 None). 결정 행·완료 이벤트에 그대로 싣는다."""
        if not ref:
            return
        with self.lock:
            now = self.clock()
            h = self._history(ref)
            external = dest_id == "ext-ai"
            kind = "ext" if external else ("int" if dest_id else "none")
            cs = set(codes)

            # 실제 전송 계층 NetFlow 레코드 발행(UDP 수집기 또는 인프로세스 수집기)
            src_ip, src_port = peer if peer else ("10.10.0.10", 44000 + (self.seq % 10000))
            dst_ip = "gateway_egress" if external else ("node_int" if dest_id == "int-ai" else "gateway_core")
            dst_port = 8081 if external else (8084 if dest_id == "int-ai" else 8088)
            flags = "SYN-ACK-FIN" if action == "PASS" else "SYN-RST"
            rec = FlowRecord(
                ts=now,
                terminal_ref=ref,
                src_ip=src_ip,
                src_port=int(src_port),
                dst_ip=dst_ip,
                dst_port=dst_port,
                proto="OHTTP/TLS" if external else ("TCP/mTLS" if dest_id else "TCP/DROP"),
                dest_kind=kind,
                duration_ms=max(0.5, float(latency_ms or sum(float(s.get("latency_ms") or 0.0) for s in (stages or [])))),
                src_bytes=max(0, int(req_bytes)),
                dst_bytes=max(0, int(resp_bytes)),
                pkts_out=max(1, (max(1, int(req_bytes)) + 1459) // 1460),
                pkts_in=max(0, (max(0, int(resp_bytes)) + 1459) // 1460),
                tcp_flags=flags,
                serror=bool(cs & engine.SERVER_ERROR_CODES),
                rerror=bool(cs & engine.REMOTE_ERROR_CODES),
                action=action,
                codes=sorted(cs),
                request_ref=request_ref,
                exporter="gateway-core",
            )
            self.flow_collector.emit_or_ingest(rec)
            # UDP 루프백 패킷이 스레드에 도착하기 직전이라도 즉시 반영되도록 이미 인프로세스 폴백 또는 UDP ingest 보장
            if self.flow_collector._sock is not None:
                self.flow_collector.ingest(asdict(rec), via_udp=True)

            engine.observe(
                h,
                now,
                grade=grade,
                dest_kind=None if kind == "none" else kind,
                action=action,
                codes=codes,
                req_bytes=req_bytes,
                resp_bytes=resp_bytes,
                external=external,
            )
            after = self._score_for(ref, h, now)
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
            inbound = sorted(cs & engine.INBOUND_CODES)
            if inbound:
                self.kpis["threat"] += 1
                self._event(
                    "threat.detected",
                    terminal=short(ref),
                    request=short(request_ref),
                    codes=inbound,
                    rules=[t["rule_id"] for t in threats or []],
                    trust_after=after["ts_combined"],
                    detail=("외부 응답 위협 → 같은 단말 ML 신뢰도에 즉시 반영" if "R-THR" in inbound
                            else "응답 무결성 실패 → 같은 단말 ML 신뢰도에 즉시 반영"),
                )
            self._count_integrity(integrity)
            failed = failed_layer(integrity)
            if failed is not None:
                name, layer = failed
                self._event(
                    "integrity.failed",
                    terminal=short(ref),
                    request=short(request_ref),
                    layer=name,
                    codes=list(layer.get("codes") or ([layer["code"]] if layer.get("code") else [])),
                    failed_step=layer.get("failed_step"),
                    detail=layer.get("detail"),
                    route=dest_id,
                    simulated=bool((integrity or {}).get("simulated")),
                )
            row = {
                "ts": round(now, 3),
                "request": short(request_ref),
                "request_ref_full": request_ref,
                "terminal": short(ref),
                "grade": grade,
                "requested": (plan or {}).get("requested"),
                "decision": decision,
                "decision_ko": DECISION_KO.get(decision or ""),
                "rule_row": (plan or {}).get("rule_row") or "",
                "reason_ko": (plan or {}).get("reason_ko"),
                "route": dest_id,
                "path_mode": path_mode,
                "action": action,
                "codes": list(codes),
                "trust_before": (plan or {}).get("trust"),
                "trust_after": after["ts_combined"],
                "ts_flow_before": ((plan or {}).get("scores") or {}).get("ts_flow"),
                "ts_flow_after": after["ts_flow"],
                "level_after": engine.level_of(after["ts_combined"]),
                "flow_source": after["flow_source"],
                "calculation_before": ((plan or {}).get("scores") or {}).get("calculation"),
                "calculation_after": after["calculation"],
                "risk_check": after["risk_check"],
                "contributors_after": after["contributors"],
                "flow_after": after["flow"],
                "stages": list(stages or []),
                "latency_ms": round(float(latency_ms or sum(float(s.get("latency_ms") or 0.0) for s in (stages or []))), 2),
                "threats": list(threats or []),
                "candidates": _candidates(plan, dest_id),
                "integrity": integrity,
            }
            self.decisions.append(row)
            self._event(
                "request.completed",
                terminal=row["terminal"],
                request=row["request"],
                action=row["action"],
                codes=row["codes"],
                route=row["route"],
                decision=row["decision"],
                grade=row["grade"],
                trust_before=row["trust_before"],
                trust_after=row["trust_after"],
                latency_ms=row["latency_ms"],
                stages=row["stages"],
                integrity=integrity,
            )
            self._save()

    def _count_integrity(self, view: dict | None) -> None:
        if not isinstance(view, dict):
            return
        c = self.integrity
        ev = (view.get("evidence") or {}).get("result")
        if (view.get("transport") or {}).get("result") == "block":
            c["transport_fail"] += 1
        elif (view.get("precheck") or {}).get("result") == "block":
            c["precheck_fail"] += 1
        elif ev == "pass":
            c["evidence_ok"] += 1
        elif ev == "block":
            c["evidence_fail"] += 1
        elif ev == "skipped":
            c["skipped"] += 1
        c["checked"] += 1

    # DeepProve 사후 표본 감사 ------------------------------------------------
    def audit_event(self, kind: str, data: dict) -> None:
        """backend.audit.service.AuditService 가 알리는 사후 감사 진행(응답을 보낸 뒤, 판정은 바꾸지 않는다).

        kind: sample(표본 선정 결과 outcome·reason) | exported(묶음을 outbox 에) | result(팀 PC 결과 반입 code) | rejected(결과 거부 reason).
        관제 화면은 인증 없이 읽으므로 요청 참조값·표본 ID·해시는 버리고 상태·사유·코드·등록 ID 만 남긴다
        (표본별 열람은 control /admin/dp-audit 의 감사자 역할, NFR-DPS-02).
        """
        if not isinstance(data, dict):
            return
        with self.lock:
            d = self.dp
            reg = data.get("dp_reg_id") if isinstance(data.get("dp_reg_id"), str) else None
            if kind == "sample":
                outcome = data.get("outcome") if data.get("outcome") in DP_OUTCOMES else "error"
                reason = data.get("reason") if isinstance(data.get("reason"), str) else None
                d["seen"] += 1
                d[outcome] += 1
                if outcome == "excluded" and reason:
                    d["excluded_by"][reason] = d["excluded_by"].get(reason, 0) + 1
                self._event("audit.sample", outcome=outcome, reason=reason, dp_reg_id=reg, dest_id=data.get("dest_id"),
                            simulated=bool(data.get("simulated")))
            elif kind == "exported":
                d["exported"] += 1
                self._event("audit.exported", dp_reg_id=reg, simulated=bool(data.get("simulated")))
            elif kind == "result":
                code = str(data.get("code") or "-")
                d["results"][code] = d["results"].get(code, 0) + 1
                self._event("audit.result", code=code, dp_reg_id=reg, trust_mode=data.get("trust_mode") or "L",
                            dest_id=data.get("dest_id"), simulated=bool(data.get("simulated")))
            elif kind == "rejected":
                d["rejected"] += 1
                self._event("audit.rejected", reason=data.get("reason"), simulated=bool(data.get("simulated")))
            else:
                return
            self._save()

    # 관리 -----------------------------------------------------------------
    def gov(
        self,
        action: str,
        admin: str,
        terminal: str | None = None,
        *,
        actor_ref: str | None = None,
        auth_mode: str = "oidc",
    ) -> dict:
        if action not in ACTIONS:
            raise GovError("action", "모르는 조치")
        if not isinstance(admin, str) or not ADMIN_RE.match(admin):
            raise GovError("admin", "관리자 식별자(1~64자)가 필요하다")
        principal_key = actor_ref or admin
        with self.lock:
            now = round(self.clock(), 3)
            if action == "reset":
                self.histories.clear()
                self.quarantined.clear()
                self.resume_requests.clear()
                self.ext_hold = self.ext_resume_request = None
                self.kpis = {k: 0 for k in self.kpis}
                self.integrity = _integrity_counts()
                self.dp = _dp_counts()  # 관제 셈만 비운다. 감사 대장·표본(backend.audit)은 그대로
                self.decisions.clear()
                self.flow_collector.clear()
                self.fw_bridge.sync_quarantine(self.quarantined, actor=admin, reason="reset")
                self._event("governance.updated", action="reset", admin=admin, auth_mode=auth_mode, detail="시연 초기화 + n2sf_guard 기준 프로필 복구")
            elif action in ("suspend_ext", "request_ext_resume", "approve_ext_resume"):
                self._gov_ext(action, admin, principal_key, auth_mode, now)
            else:
                ref = self._find(terminal)
                if action == "quarantine":
                    self.quarantined[ref] = {"since": now, "reason": "ADMIN", "by": admin, "by_ref": principal_key, "auth_mode": auth_mode}
                    fw_st = self.fw_bridge.sync_quarantine(self.quarantined, actor=admin, reason="ADMIN")
                    self._event(
                        "enforcement.requested",
                        terminal=short(ref),
                        action="quarantine",
                        admin=admin,
                        auth_mode=auth_mode,
                        enforcer=fw_st["enforcer"],
                        fw_profile=fw_st["wanted_profile"],
                        detail=f"관리자 수동 격리 + n2sf_guard({fw_st['table']}) isolate 적용",
                    )
                elif action == "request_resume":
                    if ref not in self.quarantined:
                        raise GovError("state", "격리된 단말이 아니다")
                    self.resume_requests[ref] = {"by": admin, "by_ref": principal_key, "auth_mode": auth_mode, "at": now}
                    self._event(
                        "governance.updated",
                        action="request_resume",
                        terminal=short(ref),
                        admin=admin,
                        auth_mode=auth_mode,
                        detail="격리 해제 요청(다른 OIDC 관리자 승인 필요)",
                    )
                else:
                    req = self.resume_requests.get(ref)
                    if req is None:
                        raise GovError("state", "해제 요청이 없다")
                    if req.get("by_ref", req.get("by")) == principal_key or req.get("by") == admin:
                        raise GovError("two_person", "요청한 관리자는 승인할 수 없다(두 관리자 원칙)")
                    self.quarantined.pop(ref, None)
                    self.resume_requests.pop(ref, None)
                    self.histories[ref] = History()  # 해제하면 누적 위험을 새로 센다
                    fw_st = self.fw_bridge.sync_quarantine(self.quarantined, actor=admin, reason="approve_resume")
                    self._event(
                        "governance.updated",
                        action="approve_resume",
                        terminal=short(ref),
                        admin=admin,
                        auth_mode=auth_mode,
                        requested_by=req["by"],
                        fw_profile=fw_st["wanted_profile"],
                        detail="격리 해제(OIDC 2인 승인) + n2sf_guard 기준 프로필 복구",
                    )
            self._save()
            return self.governance()

    def _gov_ext(self, action: str, admin: str, principal_key: str, auth_mode: str, now: float) -> None:
        if action == "suspend_ext":
            self.ext_hold = {"by": admin, "by_ref": principal_key, "auth_mode": auth_mode, "at": now}
            self.ext_resume_request = None
            self._event("destination.suspended", dest="ext-ai", admin=admin, auth_mode=auth_mode, detail="외부 목적지 정지: O 등급도 내부 AI 로 전환")
        elif action == "request_ext_resume":
            if self.ext_hold is None:
                raise GovError("state", "외부 목적지가 정지 상태가 아니다")
            self.ext_resume_request = {"by": admin, "by_ref": principal_key, "auth_mode": auth_mode, "at": now}
            self._event("governance.updated", action="request_ext_resume", admin=admin, auth_mode=auth_mode, detail="외부 목적지 재개 요청")
        else:
            req = self.ext_resume_request
            if req is None:
                raise GovError("state", "재개 요청이 없다")
            if req.get("by_ref", req.get("by")) == principal_key or req.get("by") == admin:
                raise GovError("two_person", "요청한 관리자는 승인할 수 없다(두 관리자 원칙)")
            self.ext_hold = self.ext_resume_request = None
            self._event("governance.updated", action="approve_ext_resume", admin=admin, auth_mode=auth_mode, requested_by=req["by"], detail="외부 목적지 재개")

    def _find(self, terminal: str | None) -> str:
        if not isinstance(terminal, str) or not re.match(r"^[0-9a-f]{6,64}$", terminal):
            raise GovError("terminal", "단말 참조값이 필요하다")
        hits = [r for r in set(self.histories) | set(self.quarantined) if r.startswith(terminal)]
        if len(hits) != 1:
            raise GovError("terminal", "단말을 찾지 못했다")
        return hits[0]

    # 보기 -----------------------------------------------------------------
    def governance(self) -> dict:
        return {
            "quarantined": [{"terminal": short(r), **v, "resume_request": self.resume_requests.get(r)} for r, v in self.quarantined.items()],
            "ext_hold": self.ext_hold,
            "ext_resume_request": self.ext_resume_request,
            "n2sf_guard": self.fw_bridge.status(),
        }

    def snapshot(self, since: int = 0, ext_policy_status: str | None = None) -> dict:
        with self.lock:
            now = self.clock()
            terminals = []
            for ref, h in self.histories.items():
                sc = self._score_for(ref, h, now)
                terminals.append({
                    "terminal": short(ref),
                    "trust": sc["ts_combined"],
                    "ts_flow": sc["ts_flow"],
                    "level": engine.level_of(sc["ts_combined"]),
                    "grade_hwm": h.grade,
                    "requests": h.requests,
                    "flow_source": sc["flow_source"],
                    "counters": {
                        "label_mismatches": h.label_mismatches,
                        "policy_risk": h.policy_risk_cnt,
                        "path_downgrade": h.path_downgrade_cnt,
                        "inbound_fail": h.inbound_fail_cnt,
                        "response_threat": h.response_threat_cnt,
                        "c_attempts": h.c_attempts,
                        "egress_bytes": h.egress_bytes,
                    },
                    "contributors": sc["contributors"],
                    "flow": sc["flow"],
                    "calculation": sc["calculation"],
                    "risk_check": sc["risk_check"],
                    "quarantined": ref in self.quarantined,
                })
            terminals.sort(key=lambda t: t["trust"])
            art = ml_model.load_artifact()
            return {
                "now": round(now, 3),
                "model_kind": art["model_kind"],
                "model_algorithm": art["algorithm"],
                "trained": True,
                "model_meta": {
                    "model_kind": art["model_kind"],
                    "algorithm": art["algorithm"],
                    "dataset": art["dataset"],
                    "evaluation": art["evaluation"],
                },
                "theta_1": engine.THETA_1,
                "theta_2": engine.THETA_2,
                "kpis": dict(self.kpis),
                "integrity": {"counts": dict(self.integrity),
                              "dp": {**self.dp, "excluded_by": dict(self.dp["excluded_by"]), "results": dict(self.dp["results"])}},
                "ext": {"policy_status": ext_policy_status, "held": self.ext_hold is not None},
                "governance": self.governance(),
                "flow_collector": self.flow_collector.status(),
                "terminals": terminals,
                "decisions": list(self.decisions)[-60:],
                "events": [e for e in self.events if e["seq"] > since][-200:],
                "last_seq": self.seq,
            }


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
    return [
        {"id": "ext-ai", "zone": "외부(OHTTP)", "eligible": not ext_ex, "exclusions": ext_ex, "selected": dest_id == "ext-ai", "requested": requested == "ext"},
        {"id": "int-ai", "zone": "내부", "eligible": not int_ex, "exclusions": int_ex, "selected": dest_id == "int-ai", "requested": requested == "int"},
    ]
