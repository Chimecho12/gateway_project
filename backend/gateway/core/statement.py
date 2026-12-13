"""등급 근거서와 사용자 안내문.

등급 근거서는 dlp-svc 응답(구성요소별 등급·표시·근거 규칙)을 구성요소 순서대로 다시 묶은 기록이다.
게이트웨이는 값을 다시 계산하지 않고 모양만 바꾼다. 원문과 일치한 값은 들어가지 않으며,
근거서 해시(statement_digest)가 내부 확인서에 서명된다.
"""
from __future__ import annotations

from backend.common.canonical import hash_obj
from backend.common.grade import Grade

from .labels.reader import Reading

STATEMENT_VERSION = "3"


def build_statement(reading: Reading, dlp: dict) -> dict:
    out_by_cid = {c["cid"]: c for c in dlp["components"]}
    findings_by_cid: dict[str, list[dict]] = {}
    for f in dlp["findings"]:
        if f["strength"] == "block":
            continue
        rule = dlp["rules"].get(f["rule_id"], {})
        findings_by_cid.setdefault(f["cid"], []).append(
            {
                "rule_id": f["rule_id"],
                "title": rule.get("title", f["rule_id"]),
                "grade": f["grade"],
                "strength": "DECISIVE" if f["strength"] == "decisive" else "ADVISORY",
                "tier": rule.get("tier"),
                "legal_chain": rule.get("legal_chain", []),
                "ho": f["ho"],
            }
        )
    components = []
    for comp in reading.components:
        out = out_by_cid[comp.cid]
        components.append(
            {
                "cid": comp.cid,
                "kind": comp.kind,
                "grade": out["grade"],
                "claimed": str(comp.claimed),
                "basis_kind": out["basis_kind"],
                "basis_hash": comp.basis_hash(out["basis_kind"]),
                "flags": out["flags"],
                "rule_ids": out["rule_ids"],
                "evidence": findings_by_cid.get(comp.cid, []),
            }
        )
    return {
        "statement_version": STATEMENT_VERSION,
        "engine_id": dlp["engines"]["engine_id"],
        "scope_version": dlp["scope_version"],
        "aggregate_grade": dlp["aggregate_grade"],
        "session_floor": str(reading.session_floor),
        "findings_digest": dlp["findings_digest"],
        "components": components,
    }


def statement_digest(statement: dict) -> str:
    return hash_obj(statement)


def notices(statement: dict, only_above: Grade | None = None) -> list[str]:
    """사용자 안내문. 일치한 원문은 보여 주지 않고 규칙 이름과 법적 근거만 보여 준다."""
    lines = []
    for comp in statement["components"]:
        for e in comp["evidence"]:
            if e["grade"] is None:
                continue
            if only_above is not None and Grade.parse(e["grade"]) <= only_above:
                continue
            kind = "결정 근거" if e["strength"] == "DECISIVE" else "경보"
            lines.append(f"[{comp['cid']}] {e['title']} → 최소 {e['grade']} ({kind}): " + " → ".join(e["legal_chain"]))
    return lines
