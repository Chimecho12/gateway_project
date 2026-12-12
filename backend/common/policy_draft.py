"""정책 초안·승인서 공용 규칙(FR-OPS-03, GOV-POL-01, GOV-REF-01, INV-POL-01, 결정 4).

control(초안 보관·차이·2인 승인, backend.control.policy_drafts)과 관리 PC 도구(서명, lab.tools.policy)가 같은 규칙을 쓴다.

  초안 내용(proposed)  묶음 판 6 에서 issue·approval·sig 를 뺀 객체(backend.common.policy.draft_content). 스키마 검증은
                       issue 자리에 1 을 넣어 policy_bundle 스키마로 한다.
  근거 채우기          승인 모델·노드 근거(provenance)의 비운 칸을 채운다. 이전 판에 같은 항목(같은 목적지·model_id·해시,
                       같은 노드 키)이 근거와 함께 있으면 그 근거를 그대로 잇고(처음 등록한 사람이 남는다), 없으면 만들 때
                       registered_by = 작성자, 승인할 때 approved_by = 승인자·approved_in = 초안 번호. 출처(source)는 비울 수 없다.
  승인서               control 의 승인 전용 열쇠(POL-APPROVE-01)로 서명(policy_approval 스키마). draft_hash 는 근거를 채운
                       최종 내용의 해시다. 관리 PC 도구는 verify_for_signing 을 통과한 승인서만 받아 서명한다.
  차이                 이전 판과의 변경점. 목적지는 dest_id, 승인 모델은 model_id@해시 앞 12자, 핀은 dest_id, 릴레이는 relay_id 로
                       맞춰 비교하고 그 밖의 배열은 통째로 비교한다. 값은 짧게 줄인 JSON 문자열(원문·열쇠는 묶음에 없다).
  경로 관제 제안       update_pin(PC03 핀 갱신), switch_relay(PC05 주 릴레이 전환, backend.common.relays.with_primary),
                       hold_destination(PC07 보류 정책: 목적지 status 를 suspended 로 둔 판)을 지금 적재된 판에서 그 부분만 바꾼
                       초안으로 만든다(FR-PTH-11). 모두 같은 2인 승인·관리 PC 서명을 거친다(GOV-POL-03).
"""
from __future__ import annotations

import hmac
import json
import time
from typing import Any

from .canonical import hash_obj
from . import relays as relay_rules
from .policy import (APPROVAL_TYP, APPROVAL_VERSION, BUNDLE_TYP, BUNDLE_VERSION, PROVENANCE_FIELDS, PolicyError, draft_content,
                     missing_provenance, verify_approval_signature)
from .schema import check as schema_check
from .signing import KeyRing, SigningKey, sign_object

APPROVAL_TTL_SECONDS = 24 * 3600  # 승인서 유효기간. 지나면 관리 PC 도구가 서명하지 않는다(초안을 다시 승인받는다)
MAX_CHANGES = 200
VALUE_CHARS = 160
POLICY_VERSION_MAX = 62  # "p-" + 60자(스키마)


class DraftError(Exception):
    def __init__(self, code: str, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


def proposed_of(doc: dict) -> dict:
    """제출된 묶음(또는 초안 내용)에서 초안 내용만. 서명·발행 번호·승인서는 버린다."""
    if not isinstance(doc, dict):
        raise DraftError("bad_draft", "초안 내용은 JSON 객체여야 한다")
    return json.loads(json.dumps(draft_content(doc)))


def validate_proposed(proposed: dict) -> None:
    """초안 내용의 형식(스키마·판·자리표시자). 근거 칸은 비워도 된다(채우기 전)."""
    if proposed.get("typ") != BUNDLE_TYP or proposed.get("bundle_version") != BUNDLE_VERSION:
        raise DraftError("bad_draft", f"초안은 정책 묶음 판 {BUNDLE_VERSION} 이어야 한다")
    try:
        schema_check("policy_bundle", {**proposed, "issue": 1})
    except ValueError as exc:
        raise DraftError("schema", f"스키마 위반(DR-SCH-08): {exc}") from exc
    if any(p["config_sha256"] == "provision" for p in proposed["transport"]["key_pins"]) or proposed.get("scope_sha256") == "provision":
        raise DraftError("bad_draft", "채우지 않은 자리표시자(provision)가 있다")
    terminals = proposed.get("terminals")
    if not isinstance(terminals, dict):
        raise DraftError("bad_draft", "단말 상태 칸(terminals)이 없다")
    if terminals["profile"]["rules_sha256"] == "provision":
        raise DraftError("bad_draft", "채우지 않은 자리표시자(provision)가 있다")
    if terminals["report_interval_seconds"] >= terminals["heartbeat_ttl_seconds"]:
        raise DraftError("bad_draft", "단말 보고 주기는 heartbeat 시한보다 짧아야 한다")
    try:
        relay_rules.validate_relays(proposed["transport"])
    except relay_rules.RelayError as exc:
        raise DraftError("relays", str(exc)) from exc
    if not isinstance(proposed.get("risk_thresholds"), dict):
        raise DraftError("bad_draft", "위험 규칙 임계 칸(risk_thresholds)이 없다")
    for d in proposed["destinations"]:
        kids = d.get("approved_node_kids", [])
        if len(set(kids)) != len(kids):
            raise DraftError("bad_draft", f"{d['dest_id']}: 승인 노드 키가 겹친다")
        if set((d.get("node_provenance") or {})) - set(kids):
            raise DraftError("bad_draft", f"{d['dest_id']}: 승인 목록에 없는 노드의 근거가 있다")
        seen = set()
        for m in d.get("approved_models", []):
            key = (m["model_id"], m["file_sha256"])
            if key in seen:
                raise DraftError("bad_draft", f"{d['dest_id']}: 같은 승인 모델이 두 번 있다")
            seen.add(key)
    ids = [d["dest_id"] for d in proposed["destinations"]]
    if len(set(ids)) != len(ids):
        raise DraftError("bad_draft", "목적지가 겹친다")


# 근거(provenance) 채우기 ----------------------------------------------------------


def _base_provenance(base: dict | None) -> tuple[dict, dict]:
    models: dict[tuple, dict] = {}
    nodes: dict[tuple, dict] = {}
    for d in (base or {}).get("destinations", []):
        for m in d.get("approved_models", []):
            if isinstance(m.get("provenance"), dict) and all(m["provenance"].get(k) for k in PROVENANCE_FIELDS):
                models[(d["dest_id"], m["model_id"], m["file_sha256"])] = dict(m["provenance"])
        for kid, prov in (d.get("node_provenance") or {}).items():
            if isinstance(prov, dict) and all(prov.get(k) for k in PROVENANCE_FIELDS):
                nodes[(d["dest_id"], kid)] = dict(prov)
    return models, nodes


PEOPLE_FIELDS = ("registered_by", "approved_by", "approved_in")


def _fill(prov: dict | None, inherited: dict | None, label: str, *, author: str | None, approver: str | None, draft_id: str | None) -> dict:
    prov = dict(prov or {})
    if inherited is not None and all(prov.get(k) in (None, inherited[k]) for k in PEOPLE_FIELDS):
        if not prov.get("source") or prov.get("source") == inherited["source"]:
            return dict(inherited)  # 이전 판의 근거를 잇는다(처음 등록·승인한 기록이 남는다)
    if not isinstance(prov.get("source"), str) or not prov["source"].strip():
        raise DraftError("provenance", f"{label}: 출처(source)가 없다(GOV-REF-01)")
    if author is not None and any(prov.get(k) is not None for k in PEOPLE_FIELDS):
        # 새로 등록하는(또는 출처가 바뀐) 항목의 등록자·승인자는 control 이 채운다(스스로 적은 값은 받지 않는다)
        raise DraftError("provenance", f"{label}: 새 항목의 등록자·승인자 칸은 비워 둔다(control 이 작성자·승인자로 채운다)")
    if approver is not None and (prov.get("registered_by") is None or prov.get("approved_by") is not None):
        raise DraftError("provenance", f"{label}: 승인할 근거 칸이 작성 때 채운 모양이 아니다")
    for k in PEOPLE_FIELDS:
        prov.setdefault(k, None)
    if author is not None:
        prov["registered_by"] = author
    if approver is not None:
        prov["approved_by"] = approver
        prov["approved_in"] = draft_id
    return {k: prov.get(k) for k in PROVENANCE_FIELDS}


def fill_provenance(proposed: dict, base: dict | None, *, author: str | None = None, approver: str | None = None,
                    draft_id: str | None = None) -> dict:
    """비운 근거 칸을 채운 새 초안 내용. 만들 때는 author 만, 승인할 때는 approver·draft_id 를 준다(둘 중 하나만).
    이전 판(base)에 같은 항목이 근거와 함께 있으면 그 근거를 잇는다. 아니면 만들 때 등록자 = 작성자(스스로 적은 등록자·승인자는
    받지 않는다), 승인할 때 승인자 = 승인자·승인 초안 = 초안 번호."""
    if (author is None) == (approver is None) or (approver is not None and not draft_id):
        raise ValueError("작성(author) 또는 승인(approver·draft_id) 가운데 하나만")
    out = json.loads(json.dumps(proposed))
    base_models, base_nodes = _base_provenance(base)
    for d in out["destinations"]:
        for m in d.get("approved_models", []):
            key = (d["dest_id"], m["model_id"], m["file_sha256"])
            m["provenance"] = _fill(m.get("provenance"), base_models.get(key), f"{d['dest_id']}/{m['model_id']}",
                                    author=author, approver=approver, draft_id=draft_id)
        nodes = d.get("node_provenance") or {}
        filled = {}
        for kid in d.get("approved_node_kids", []):
            filled[kid] = _fill(nodes.get(kid), base_nodes.get((d["dest_id"], kid)), f"{d['dest_id']}/{kid}",
                                author=author, approver=approver, draft_id=draft_id)
        d["node_provenance"] = filled
    return out


# 차이 ---------------------------------------------------------------------------

_KEYED = {"destinations": "dest_id", "key_pins": "dest_id", "relays": "relay_id"}


def _short(value: Any) -> str | None:
    if value is None:
        return None
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return text if len(text) <= VALUE_CHARS else text[: VALUE_CHARS - 1] + "…"


def _key_of(name: str, item: Any) -> str | None:
    if not isinstance(item, dict):
        return None
    if name == "approved_models":
        return f"{item.get('model_id')}@{str(item.get('file_sha256', ''))[:12]}"
    field = _KEYED.get(name)
    return str(item.get(field)) if field and field in item else None


def _walk(before: Any, after: Any, path: str, name: str, out: list[dict]) -> None:
    if before == after:
        return
    if isinstance(before, dict) and isinstance(after, dict):
        for k in sorted(set(before) | set(after)):
            sub = f"{path}.{k}" if path else k
            if k not in before:
                out.append({"path": sub, "change": "added", "before": None, "after": _short(after[k])})
            elif k not in after:
                out.append({"path": sub, "change": "removed", "before": _short(before[k]), "after": None})
            else:
                _walk(before[k], after[k], sub, k, out)
        return
    if isinstance(before, list) and isinstance(after, list) and (name in _KEYED or name == "approved_models"):
        bk = {_key_of(name, x): x for x in before}
        ak = {_key_of(name, x): x for x in after}
        if None not in bk and None not in ak and len(bk) == len(before) and len(ak) == len(after):
            for k in [*bk, *[k for k in ak if k not in bk]]:
                sub = f"{path}[{k}]"
                if k not in ak:
                    out.append({"path": sub, "change": "removed", "before": _short(bk[k]), "after": None})
                elif k not in bk:
                    out.append({"path": sub, "change": "added", "before": None, "after": _short(ak[k])})
                else:
                    _walk(bk[k], ak[k], sub, name, out)
            return
    out.append({"path": path or "(전체)", "change": "changed", "before": _short(before), "after": _short(after)})


def diff(before: dict | None, after: dict) -> list[dict]:
    """이전 판 → 초안 변경점(모두). 화면·기록에는 앞의 MAX_CHANGES 건만 싣는다."""
    out: list[dict] = []
    _walk(before or {}, after, "", "", out)
    return out


# 핀 갱신(PC03, 경로 관제 제안 update_pin) -----------------------------------------------


def with_pins(proposed: dict, pins: list[tuple[str, int, str]]) -> dict:
    """목적지 키 핀을 바꾼 새 초안 내용. 판 이름 끝의 -pin<번호> 를 새 key_id 로 바꾼다(없으면 붙인다)."""
    out = json.loads(json.dumps(proposed))
    for dest_id, key_id, sha in pins:
        rows = [p for p in out["transport"]["key_pins"] if p["dest_id"] == dest_id]
        if len(rows) != 1:
            raise DraftError("pin", f"핀 목록에 없는 목적지: {dest_id}")
        if not (0 < int(key_id) < 256) or len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
            raise DraftError("pin", "핀 형식: key_id 1~255, SHA-256 소문자 16진수 64자")
        rows[0].update(key_id=int(key_id), config_sha256=sha)
        version = out["policy_version"]
        stem, sep, tail = version.rpartition("-pin")
        version = stem if sep and tail.isdigit() else version
        out["policy_version"] = f"{version}-pin{int(key_id)}"
    if len(out["policy_version"]) > POLICY_VERSION_MAX:
        raise DraftError("bad_draft", "policy_version 이 너무 길다")
    return out


def _suffix(version: str, tag: str) -> str:
    """판 이름 끝의 같은 표식(-<tag>)을 한 번만 붙인다."""
    out = version if version.endswith(f"-{tag}") else f"{version}-{tag}"
    if len(out) > POLICY_VERSION_MAX:
        raise DraftError("bad_draft", "policy_version 이 너무 길다")
    return out


def with_relay(proposed: dict, to_relay: str) -> dict:
    """주 릴레이를 바꾼 새 초안 내용(PC05 전환 제안 switch_relay, FR-PTH-08). 전환 대상 규칙(IF-NET-05)을 어기면 DraftError."""
    try:
        return relay_rules.with_primary(proposed, to_relay)
    except relay_rules.RelayError as exc:
        raise DraftError("relay", str(exc), 409) from exc


def with_hold(proposed: dict, dest_id: str) -> dict:
    """목적지를 정지(suspended)로 둔 보류 정책 초안(PC07 증거 위반 비율 제안). 다시 여는 것은 재개 절차(GOV-POL-03)."""
    out = json.loads(json.dumps(proposed))
    rows = [d for d in out["destinations"] if d["dest_id"] == dest_id]
    if len(rows) != 1:
        raise DraftError("hold", f"정책에 없는 목적지: {dest_id}")
    if rows[0]["status"] == "suspended":
        raise DraftError("hold", f"{dest_id} 은 이미 정책에서 정지다", 409)
    rows[0]["status"] = "suspended"
    out["policy_version"] = _suffix(out["policy_version"], "hold")
    return out


# 승인서 ---------------------------------------------------------------------------


def sign_approval(key: SigningKey, *, draft_id: str, final: dict, base_issue: int, base_policy_version: str, author_ref: str,
                  approver_ref: str, now: float | None = None, ttl: int = APPROVAL_TTL_SECONDS) -> dict:
    """control 이 부른다. 작성자 = 승인자면 만들지 않는다(INV-POL-01)."""
    if hmac.compare_digest(author_ref, approver_ref):
        raise DraftError("GOV-POL-01", "작성자와 승인자가 같은 계정", 403)
    at = int(time.time() if now is None else now)
    body = {"typ": APPROVAL_TYP, "approval_version": APPROVAL_VERSION, "draft_id": draft_id, "draft_hash": hash_obj(final),
            "base_issue": int(base_issue), "base_policy_version": base_policy_version, "policy_version": final["policy_version"],
            "author_ref": author_ref, "approver_ref": approver_ref, "approved_at": at, "expires_at": at + int(ttl)}
    approval = sign_object(key, body)
    schema_check("policy_approval", approval)
    return approval


def verify_for_signing(approval: dict, proposed: dict, ring: KeyRing, *, now: float | None = None, used: set[str] | None = None) -> None:
    """관리 PC 도구가 서명하기 전에 부른다. 하나라도 어긋나면 DraftError(서명하지 않는다).

    승인 전용 열쇠 서명, 용도, 작성자 ≠ 승인자(INV-POL-01), 초안 내용 해시, 판 이름, 유효기간, 한 번만 쓰기(used: 이미 서명에 쓴
    초안 번호), 근거 칸이 모두 찼는지(GOV-REF-01)."""
    try:
        schema_check("policy_approval", approval)
    except ValueError as exc:
        raise DraftError("approval", f"승인서 형식 오류: {exc}") from exc
    if not verify_approval_signature(approval, ring):
        raise DraftError("approval", "승인서 서명이 승인 전용 열쇠(POL-APPROVE-01)의 것이 아니다", 403)
    if hmac.compare_digest(approval["author_ref"], approval["approver_ref"]):
        raise DraftError("GOV-POL-01", "작성자와 승인자가 같은 승인서", 403)
    if approval["draft_hash"] != hash_obj(proposed):
        raise DraftError("approval", "승인서가 이 초안 내용을 가리키지 않는다(draft_hash 불일치)", 409)
    if approval["policy_version"] != proposed.get("policy_version"):
        raise DraftError("approval", "승인서의 policy_version 이 초안과 다르다", 409)
    if int(time.time() if now is None else now) > approval["expires_at"]:
        raise DraftError("expired", "승인서 유효기간이 지났다(초안을 다시 승인받는다)", 409)
    if used is not None and approval["draft_id"] in used:
        raise DraftError("used", f"이미 서명에 쓴 승인서다({approval['draft_id']}). 같은 승인으로 두 번 서명하지 않는다", 409)
    missing = missing_provenance(proposed)
    if missing:
        raise DraftError("provenance", "승인 목록 근거가 비었다: " + ", ".join(missing[:5]))
    try:
        schema_check("policy_bundle", {**proposed, "issue": 1, "approval": approval})
    except ValueError as exc:
        raise DraftError("schema", f"스키마 위반(DR-SCH-08): {exc}") from exc


def approved_bundle_body(proposed: dict, approval: dict, issue: int) -> dict:
    """서명 직전 묶음 몸체(서명 전): 초안 내용 + 발행 번호 + 승인서."""
    if issue < 1:
        raise PolicyError("발행 번호는 1 이상")
    return {**proposed, "issue": int(issue), "approval": approval}
