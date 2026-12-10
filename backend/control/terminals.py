"""단말 상태 보고 수신(IF-API-02 POST /agent/report, FR-ICN-02)과 등록부 기록.

에이전트 수신(lab.services.agent_app, 업무망 전용 수신)이 mTLS 로 확인한 단말 인증서 신원과 보고 본문을 넘기면
보고를 스키마(terminal_report)로 확인하고, 단말 ID 를 기관 HMAC 참조값(terminal_ref)으로 바꿔 등록부에 한 파일로 쓴다.
단말 ID 원값·규칙 원문·호스트 이름은 등록부에 남지 않는다. 수신 시각은 수신 쪽 시계로 남긴다(heartbeat 기준).
이 수신은 관리 API(control 8087, 관리망)와 따로 돈다: /agent/* 만 있고 관리 쓰기 경로는 없다.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from typing import Callable

from backend.common.canonical import hash_obj, hmac_hex
from backend.common.schema import SchemaError
from backend.common.schema import check as schema_check
from backend.common.terminal_state import RECORD_VERSION, RegistryFolder
from backend.common.tls import DeviceIdentity

MAX_REPORT_BYTES = 16 * 1024
HEX64 = re.compile(r"^[0-9a-f]{64}$")


class ReportError(ValueError):
    def __init__(self, code: str, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.status = status


@dataclass(frozen=True)
class TerminalRefKey:
    """단말 참조값 키(기관 HMAC 주 키에서 terminal-ref 칸으로 나눈 하위 키). 에이전트 수신은 주 키를 갖지 않는다."""
    kid: str
    key: bytes

    def ref(self, terminal_id: str) -> str:
        return hmac_hex(self.key, terminal_id.encode("utf-8"))


def _rows(report: dict, name: str) -> list[dict]:
    found = [q for q in report["queries"] if q["name"] == name]
    if len(found) != 1:
        raise ReportError("bad_report", f"질의 {name} 이 하나여야 한다")
    return found[0]["snapshot"]


def summarize(report: dict) -> dict:
    """보고에서 등록부 칸을 뽑는다(osquery 질의 결과 모양: 행 값은 모두 문자열)."""
    os_rows, fw_rows, agent_rows = _rows(report, "os_version"), _rows(report, "n2sf_firewall"), _rows(report, "n2sf_agent")
    if len(fw_rows) != 1 or len(agent_rows) != 1 or len(os_rows) != 1:
        raise ReportError("bad_report", "os_version·n2sf_firewall·n2sf_agent 질의는 행이 하나여야 한다")
    fw, agent, osv = fw_rows[0], agent_rows[0], os_rows[0]
    rules = fw.get("rules_sha256")
    count = fw.get("rule_count", "")
    if rules is not None and not HEX64.match(rules):
        raise ReportError("bad_report", "rules_sha256 형식 오류")
    if not count.isdigit():
        raise ReportError("bad_report", "rule_count 형식 오류")
    self_check = agent.get("self_check")
    if self_check not in ("COMPLIANT", "NONCOMPLIANT"):
        raise ReportError("bad_report", "self_check 형식 오류")
    issue = agent.get("policy_issue", "")
    if issue and not issue.isdigit():
        raise ReportError("bad_report", "policy_issue 형식 오류")
    applied = agent.get("profile")
    enforcer = agent.get("enforcer")
    if applied not in (None, "base", "isolate") or enforcer not in (None, "nft", "sim", "none"):
        raise ReportError("bad_report", "profile·enforcer 형식 오류")
    return {"rules_sha256": rules, "rule_count": int(count), "profile_id": agent.get("profile_id") or None, "self_check": self_check,
            "os": " ".join(v for v in (osv.get("name", ""), osv.get("version", "")) if v)[:128],
            "policy_issue": int(issue) if issue and int(issue) > 0 else None, "applied_profile": applied, "enforcer": enforcer}


class TerminalIntake:
    def __init__(self, registry: RegistryFolder, ref_key: TerminalRefKey, clock: Callable[[], float] = time.time,
                 revoked: Callable[[str], bool] | None = None) -> None:
        self.registry = registry
        self.ref_key = ref_key
        self.clock = clock
        self.revoked = revoked  # 서명 단말 정책에서 인증서를 폐기한 단말(terminal_ref)이면 참: 보고를 받지 않는다(FR-OPS-05)

    def accept(self, device: DeviceIdentity, body: bytes) -> dict:
        if len(body) > MAX_REPORT_BYTES:
            raise ReportError("too_large", "보고가 너무 크다", 413)
        try:
            report = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ReportError("bad_json", "JSON 이 아니다") from exc
        try:
            schema_check("terminal_report", report)
        except SchemaError as exc:
            raise ReportError("schema", str(exc)) from exc
        summary = summarize(report)
        terminal_ref = self.ref_key.ref(device.terminal_id)
        if self.revoked is not None and self.revoked(terminal_ref):
            raise ReportError("revoked", "인증서를 폐기한 단말의 보고는 받지 않는다", 403)
        record = {"record_version": RECORD_VERSION, "terminal_ref": terminal_ref, "ref_kid": self.ref_key.kid,
                  "received_at": round(self.clock(), 3), "seq": report["seq"], "report_sha256": hash_obj(report),
                  "agent_version": report["agent"]["agent_version"], "collector": report["agent"]["collector"],
                  "cert_sha256": device.cert_sha256, **summary}
        self.registry.write(record)
        return {"ok": True, "terminal_ref": terminal_ref[:12], "seq": report["seq"], "received_at": record["received_at"]}
