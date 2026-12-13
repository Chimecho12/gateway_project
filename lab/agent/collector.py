"""상태 수집기(FR-ICN-02): osquery 데몬 기록과 같은 모양(name, action snapshot, unixTime, snapshot 행 배열, 행 값은 문자열)의 보고를 만든다.

실제 osquery 대신 같은 질의 이름·형식을 흉내 낸다(collector osquery-sim). 질의:
  os_version     운영체제 이름·판(호스트 이름은 넣지 않음)
  n2sf_firewall  적용된 방화벽 규칙의 해시와 개수(규칙 원문은 보내지 않음, terminal_state.rules_digest)
  n2sf_agent     에이전트 자체 점검(적용할 프로필 템플릿 해시와 같으면 COMPLIANT), 프로필 ID, 동작 모드,
                 받은 단말 정책 발행 번호(policy_issue), 적용 프로필(profile: base·isolate), 집행 방식(enforcer: nft·sim·none)
  osquery_info   수집기 판
단말 ID 는 보고에 넣지 않는다. 신원은 mTLS 단말 인증서로만 정해진다.
"""
from __future__ import annotations

import platform
import time

from backend.common.terminal_state import normalize_rules, rules_digest

AGENT_VERSION = "sim-1.0"
COLLECTOR = "osquery-sim"


def snapshot(name: str, rows: list[dict], now: int) -> dict:
    return {"name": name, "action": "snapshot", "unixTime": now, "snapshot": [{k: str(v)[:128] for k, v in r.items()} for r in rows]}


def build_report(seq: int, profile: dict, applied_rules: list[str], mode: str, now: float | None = None, extra: dict | None = None) -> dict:
    t = int(time.time() if now is None else now)
    applied = rules_digest(profile["table"], applied_rules)
    expected = rules_digest(profile["table"], profile["rules"])
    return {
        "typ": "n2sf-terminal-report",
        "report_version": "1",
        "seq": seq,
        "sent_at": t,
        "agent": {"agent_version": AGENT_VERSION, "collector": COLLECTOR},
        "queries": [
            snapshot("os_version", [{"name": platform.system() or "unknown", "version": platform.release() or "unknown", "arch": platform.machine() or "unknown"}], t),
            snapshot("n2sf_firewall", [{"table": profile["table"], "rules_sha256": applied, "rule_count": len(normalize_rules(applied_rules))}], t),
            snapshot("n2sf_agent", [{"self_check": "COMPLIANT" if applied == expected else "NONCOMPLIANT", "profile_id": profile["profile_id"], "mode": mode,
                                     **(extra or {})}], t),
            snapshot("osquery_info", [{"version": AGENT_VERSION, "build_platform": "python"}], t),
        ],
    }
