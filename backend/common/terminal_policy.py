"""서명 단말 정책(FR-OPS-05, FR-ICN-04·07, IF-API-02): 내용, 고정 동작, 서명·적재, 승인서, 운영 중 감시(롤백 거부).

흐름(결정 4 와 같은 방식, D3 의 정책 묶음 흐름을 그대로 따른다)
  1. 관리자 A 가 대시보드(control)에서 단말 하나에 고정 동작 하나를 초안으로 낸다(격리 제안을 불러올 수도 있다).
  2. 관리자 B(작성자와 다른 계정)가 승인하면 control 이 지금 적재된 단말 정책에 그 동작을 적용한 내용(apply_action)의 해시에
     승인 전용 열쇠(POL-APPROVE-01)로 승인서(typ n2sf-terminal-approval)를 서명한다.
  3. 관리 PC 도구(lab.tools.policy terminal-sign)가 승인서를 확인하고 정책 서명 열쇠로 단말 정책(typ n2sf-terminal-policy)에 서명해
     운영 중 단말 정책 폴더(N2SF_TERMINAL_POLICY_DIR)에 쓴다. 서명 열쇠는 어느 컨테이너에도 없다(R2-M4).
  4. core·에이전트 수신·control 은 파일을 수정 시각으로 다시 읽고(서명·용도·형식·승인서 결속 확인, 낮은 발행 번호 거부),
     에이전트는 GET /agent/policy 로 가져가 같은 확인 + 유효기간(지난 정책 거부)을 본 뒤 적용한다.
고정 동작(FR-OPS-05): allow(허용), isolate(격리), release(해제: 격리 되돌림), end_session(세션 종료: 그 시각 전 토큰 B-AUT),
refresh_list(목록 갱신: 적용기 다시 걸기), notice(공지), revoke_cert(인증서 폐기: B-AUT, 보고 거부, 격리 프로필. 되돌릴 수 없다).
용도(typ) 분리: 정책 묶음과 같은 서명 열쇠를 쓰지만 typ 이 달라 묶음 적재(load_bundle)는 단말 정책을, 이 적재는 묶음을 받지 않는다.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
import time
from dataclasses import dataclass
from pathlib import Path

from .canonical import hash_obj
from .filelock import atomic_write
from .schema import SchemaError
from .schema import check as schema_check
from .signing import KeyRing, SigningKey, sign_object, strip_signature, verify_object
from .terminal_state import PROFILE_FILE, load_profile, rules_digest

log = logging.getLogger("n2sf.terminal_policy")
TYP = "n2sf-terminal-policy"
VERSION = "1"
APPROVAL_TYP = "n2sf-terminal-approval"
APPROVAL_VERSION = "1"
ACTIONS = ("allow", "isolate", "release", "end_session", "refresh_list", "notice", "revoke_cert")
STATES = ("allowed", "isolated")
POLICY_FILE = "terminal_policy.json"
FLOOR_FILE = "terminal-policy-floor.json"
ISSUE_FILE = "terminal_policy_issue.json"  # 관리 PC(admin/): 마지막으로 서명한 단말 정책 발행 번호
ISOLATE_FILE = PROFILE_FILE.with_name("isolate.json")
DEFAULT_ADVISOR = {"threshold": 3, "window_seconds": 600, "codes": ["B-RSK", "D-COV", "B-AUT"]}
DEFAULT_TTL_SECONDS = 30 * 86400
APPROVAL_TTL_SECONDS = 24 * 3600
CONTENT_STRIP = ("issue", "issued_at", "expires_at", "approval", "sig")
NOTICE_MAX = 200
REF_RE = re.compile(r"^[0-9a-f]{64}$")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")


class TerminalPolicyError(Exception):
    def __init__(self, code: str, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


def profile_hashes(base: Path = PROFILE_FILE, isolate: Path = ISOLATE_FILE) -> dict:
    out = {}
    for name, path in (("base", base), ("isolate", isolate)):
        doc = load_profile(path)
        out[name] = {"profile_id": str(doc["profile_id"]), "rules_sha256": rules_digest(doc["table"], doc["rules"])}
    return out


def baseline_content(advisor: dict | None = None) -> dict:
    """기준 판(provision) 내용: 프로필 해시, 격리 제안 시작값, 단말 항목 없음(모두 허용 = 상태 판단은 등록부로)."""
    return {"typ": TYP, "terminal_policy_version": VERSION, "profiles": profile_hashes(), "advisor": dict(advisor or DEFAULT_ADVISOR),
            "terminals": []}


def content_of(doc: dict) -> dict:
    """승인서가 가리키는 내용: 정책에서 발행 번호·발행·만료 시각·승인서·서명을 뺀 것."""
    return {k: v for k, v in strip_signature(doc).items() if k not in CONTENT_STRIP}


def clean_notice(text) -> str | None:
    if text is None:
        return None
    out = " ".join(_CTRL.sub(" ", str(text)).split())[:NOTICE_MAX]
    return out or None


def _entry(ref: str, at: int, draft_id: str | None) -> dict:
    return {"terminal_ref": ref, "state": "allowed", "action": "allow", "at": at, "draft_id": draft_id, "sessions_not_before": None,
            "notice": None, "cert_revoked": False, "refresh": None}


def apply_action(content: dict, terminal_ref: str, action: str, *, at: int, draft_id: str | None, notice: str | None = None) -> dict:
    """지금 내용에 고정 동작 하나를 적용한 새 내용. 앞선 조건이 맞지 않으면 TerminalPolicyError(409)."""
    if action not in ACTIONS:
        raise TerminalPolicyError("action", "고정 동작 집합에 없는 동작")
    if not isinstance(terminal_ref, str) or not REF_RE.match(terminal_ref):
        raise TerminalPolicyError("terminal_ref", "단말 참조값 형식 오류")
    entries = {e["terminal_ref"]: dict(e) for e in content.get("terminals", [])}
    cur = entries.get(terminal_ref)
    e = dict(cur) if cur else _entry(terminal_ref, at, draft_id)
    revoked = bool(cur and cur.get("cert_revoked"))
    isolated = bool(cur and cur.get("state") == "isolated")
    if revoked and action != "notice":
        raise TerminalPolicyError("revoked", "인증서를 폐기한 단말이다(새 인증서를 발급해 새 단말로 등록한다)", 409)
    if action == "isolate":
        if isolated:
            raise TerminalPolicyError("state", "이미 격리된 단말", 409)
        e["state"] = "isolated"
    elif action == "release":
        if not isolated:
            raise TerminalPolicyError("state", "격리된 단말만 해제한다", 409)
        e["state"] = "allowed"
    elif action == "allow":
        if isolated:
            raise TerminalPolicyError("state", "격리된 단말은 해제(release)로 되돌린다", 409)
        e["state"] = "allowed"
    elif action == "end_session":
        e["sessions_not_before"] = int(at)
    elif action == "refresh_list":
        e["refresh"] = secrets.token_hex(8)
    elif action == "notice":
        text = clean_notice(notice)
        if text is None:
            raise TerminalPolicyError("notice", "공지 문구가 비었다")
        e["notice"] = text
    elif action == "revoke_cert":
        e["cert_revoked"], e["state"] = True, "isolated"
    e.update(action=action, at=int(at), draft_id=draft_id)
    entries[terminal_ref] = e
    out = {k: v for k, v in content.items() if k != "terminals"}
    out["terminals"] = [entries[k] for k in sorted(entries)]
    return out


@dataclass(frozen=True)
class TerminalPolicy:
    issue: int
    issued_at: int
    expires_at: int
    profiles: dict
    advisor: dict
    entries: dict
    policy_hash: str | None
    signer_key_id: str | None
    draft_id: str | None
    signed_doc: dict | None

    def entry(self, terminal_ref: str | None) -> dict | None:
        return self.entries.get(terminal_ref) if terminal_ref else None

    def state_of(self, terminal_ref: str | None) -> str:
        e = self.entry(terminal_ref)
        return "isolated" if e and (e["state"] == "isolated" or e["cert_revoked"]) else "allowed"

    def expired(self, now: float) -> bool:
        return self.signed_doc is not None and now > self.expires_at

    def view(self) -> dict:
        return {"issue": self.issue, "issued_at": self.issued_at, "expires_at": self.expires_at, "draft_id": self.draft_id,
                "policy_hash": self.policy_hash, "advisor": dict(self.advisor), "profiles": json.loads(json.dumps(self.profiles)),
                "isolated": sum(1 for e in self.entries.values() if e["state"] == "isolated"),
                "revoked": sum(1 for e in self.entries.values() if e["cert_revoked"]), "entries": len(self.entries)}


EMPTY = TerminalPolicy(0, 0, 0, {}, dict(DEFAULT_ADVISOR), {}, None, None, None, None)


def sign_policy(key: SigningKey, body: dict) -> dict:
    """단말 정책 서명(관리 PC 도구·provision 만 부른다)."""
    body = strip_signature(body)
    try:
        schema_check("terminal_policy", {**body, "sig": {"key_id": key.key_id, "value": ""}})
    except SchemaError as exc:
        raise TerminalPolicyError("schema", f"단말 정책 형식 오류: {exc}") from exc
    check_approval_binding(body)
    return sign_object(key, body)


def check_approval_binding(body: dict) -> None:
    approval = body.get("approval")
    if approval is None:
        return
    try:
        schema_check("terminal_approval", approval)
    except SchemaError as exc:
        raise TerminalPolicyError("approval", f"승인서 형식 오류: {exc}") from exc
    if hmac.compare_digest(approval["author_ref"], approval["approver_ref"]):
        raise TerminalPolicyError("GOV-POL-01", "작성자와 승인자가 같은 승인서", 403)
    if approval["draft_hash"] != hash_obj(content_of(body)):
        raise TerminalPolicyError("approval", "승인서가 이 단말 정책 내용을 가리키지 않는다", 409)
    e = {x["terminal_ref"]: x for x in body.get("terminals", [])}.get(approval["terminal_ref"])
    if e is None or e.get("draft_id") != approval["draft_id"] or e.get("action") != approval["action"]:
        raise TerminalPolicyError("approval", "승인서의 단말·동작이 정책 항목과 다르다", 409)


def load_policy(signed: dict, ring: KeyRing, approval_ring: KeyRing | None = None) -> TerminalPolicy:
    """서명·용도·형식·승인서 결속을 확인하고 적재한다. 어긋나면 TerminalPolicyError(받는 쪽은 이전 정책을 유지한다)."""
    if not isinstance(signed, dict) or not verify_object(ring, signed):
        raise TerminalPolicyError("signature", "단말 정책 서명 불일치")
    if signed.get("typ") != TYP:
        raise TerminalPolicyError("typ", "단말 정책 용도(typ)가 아님")
    try:
        schema_check("terminal_policy", signed)
    except SchemaError as exc:
        raise TerminalPolicyError("schema", str(exc)) from exc
    check_approval_binding(strip_signature(signed))
    approval = signed.get("approval")
    if approval is not None and approval_ring is not None and not verify_object(approval_ring, approval):
        raise TerminalPolicyError("approval", "승인서 서명 불일치(승인 전용 열쇠가 아님)")
    refs = [e["terminal_ref"] for e in signed["terminals"]]
    if len(set(refs)) != len(refs):
        raise TerminalPolicyError("schema", "같은 단말 항목이 둘")
    return TerminalPolicy(int(signed["issue"]), int(signed["issued_at"]), int(signed["expires_at"]), signed["profiles"], signed["advisor"],
                          {e["terminal_ref"]: e for e in signed["terminals"]}, hash_obj(signed), signed["sig"]["key_id"],
                          approval.get("draft_id") if isinstance(approval, dict) else None, signed)


def sign_approval(key: SigningKey, *, draft_id: str, final: dict, base_issue: int, action: str, terminal_ref: str, author_ref: str,
                  approver_ref: str, now: float | None = None, ttl: int = APPROVAL_TTL_SECONDS) -> dict:
    """control 이 부른다. 작성자 = 승인자면 만들지 않는다(INV-POL-01)."""
    if hmac.compare_digest(author_ref, approver_ref):
        raise TerminalPolicyError("GOV-POL-01", "작성자와 승인자가 같은 계정", 403)
    at = int(time.time() if now is None else now)
    body = {"typ": APPROVAL_TYP, "approval_version": APPROVAL_VERSION, "draft_id": draft_id, "draft_hash": hash_obj(final),
            "base_issue": int(base_issue), "action": action, "terminal_ref": terminal_ref, "author_ref": author_ref,
            "approver_ref": approver_ref, "approved_at": at, "expires_at": at + int(ttl)}
    approval = sign_object(key, body)
    schema_check("terminal_approval", approval)
    return approval


def verify_for_signing(approval: dict, content: dict, ring: KeyRing, *, now: float | None = None, used: set[str] | None = None) -> None:
    """관리 PC 도구가 서명하기 전에 부른다. 하나라도 어긋나면 TerminalPolicyError(서명하지 않는다)."""
    try:
        schema_check("terminal_approval", approval)
    except SchemaError as exc:
        raise TerminalPolicyError("approval", f"승인서 형식 오류: {exc}") from exc
    if not verify_object(ring, approval):
        raise TerminalPolicyError("approval", "승인서 서명이 승인 전용 열쇠(POL-APPROVE-01)의 것이 아니다", 403)
    if hmac.compare_digest(approval["author_ref"], approval["approver_ref"]):
        raise TerminalPolicyError("GOV-POL-01", "작성자와 승인자가 같은 승인서", 403)
    if approval["draft_hash"] != hash_obj(content):
        raise TerminalPolicyError("approval", "승인서가 이 초안 내용을 가리키지 않는다(draft_hash 불일치)", 409)
    if int(time.time() if now is None else now) > approval["expires_at"]:
        raise TerminalPolicyError("expired", "승인서 유효기간이 지났다(초안을 다시 승인받는다)", 409)
    if used is not None and approval["draft_id"] in used:
        raise TerminalPolicyError("used", f"이미 서명에 쓴 승인서다({approval['draft_id']})", 409)
    check_approval_binding({**content, "approval": approval})


def adopt_reason(current: TerminalPolicy | None, candidate: TerminalPolicy, now: float) -> str | None:
    """에이전트가 새 정책을 받을지: 낮은 발행 번호(롤백), 같은 번호의 다른 내용, 유효기간 지남(동결)이면 거부 이유."""
    if current is not None and current.signed_doc is not None:
        if candidate.issue < current.issue:
            return "rollback"
        if candidate.issue == current.issue:
            return None if candidate.policy_hash == current.policy_hash else "replay"
    if candidate.expired(now):
        return "expired"
    return None


def _stat(path: Path) -> tuple[int, int] | None:
    try:
        st = path.stat()
    except FileNotFoundError:
        return None
    return st.st_mtime_ns, st.st_size


class TerminalPolicyWatcher:
    """운영 중 단말 정책을 다시 읽는다(core·에이전트 수신·control). 서명·형식이 틀리거나 발행 번호가 받은 번호보다 낮으면(같은
    번호의 다른 내용도) 받지 않고 이전 정책을 유지한다(롤백 거부). 파일이 없어지면 지금 정책을 유지한다. floor_path(서비스만 쓰는
    runtime 폴더)에 받은 가장 큰 번호와 그 서명 정책을 남겨, 재시작 때 운영 중 파일이 낮은 번호로 바뀌어 있어도 기준 판이 아니라
    마지막으로 받은 정책으로 이어 간다(재시작 + 롤백으로 격리가 풀리지 않게)."""

    def __init__(self, path: Path | None, ring: KeyRing, fallback: TerminalPolicy | None = None, floor_path: Path | None = None,
                 approval_ring: KeyRing | None = None) -> None:
        self.path, self.ring, self.approval_ring, self.floor_path = path, ring, approval_ring, floor_path
        self.policy = fallback or EMPTY
        self.rejected = 0
        self.last_rejection: dict | None = None
        self._stat: tuple[int, int] | None = None
        floor, saved = self._read_floor()
        if saved is not None and saved.issue > self.policy.issue:
            self.policy = saved
        self.floor = max(self.policy.issue, floor)
        self.current()

    def _read_floor(self) -> tuple[int, TerminalPolicy | None]:
        if self.floor_path is None or not self.floor_path.exists():
            return 0, None
        try:
            doc = json.loads(self.floor_path.read_text(encoding="utf-8"))
            issue = int(doc["issue"])
        except (OSError, ValueError, KeyError, TypeError):
            return 0, None
        saved = None
        if isinstance(doc.get("policy"), dict):
            try:
                saved = load_policy(doc["policy"], self.ring, self.approval_ring)
            except TerminalPolicyError:
                saved = None
            if saved is not None and saved.issue != issue:
                saved = None
        return issue, saved

    def _write_floor(self) -> None:
        if self.floor_path is not None:
            try:
                self.floor_path.parent.mkdir(parents=True, exist_ok=True)
                atomic_write(self.floor_path, json.dumps({"issue": self.floor, "policy": self.policy.signed_doc}).encode("utf-8"))
            except OSError:
                log.warning("단말 정책 발행 번호 표식을 쓰지 못했다")

    def _reject(self, kind: str, reason: str) -> None:
        self.rejected += 1
        sha = None
        try:
            raw = self.path.read_bytes() if self.path is not None else b""
            sha = hashlib.sha256(raw).hexdigest() if raw else None
        except OSError:
            pass
        self.last_rejection = {"at": round(time.time(), 3), "kind": kind, "reason": reason[:160], "file_sha256": sha}
        log.warning("단말 정책을 받지 않았다(%s): 이전 정책을 유지한다", kind)

    def current(self) -> TerminalPolicy:
        if self.path is None:
            return self.policy
        stat = _stat(self.path)
        if stat == self._stat:
            return self.policy
        self._stat = stat
        if stat is None:
            return self.policy
        try:
            candidate = load_policy(json.loads(self.path.read_text(encoding="utf-8")), self.ring, self.approval_ring)
        except (OSError, ValueError, TerminalPolicyError) as exc:
            self._reject("verify", getattr(exc, "message", None) or type(exc).__name__)
            return self.policy
        if candidate.issue > self.floor or (candidate.issue == self.floor and self.policy.signed_doc is None):
            self.policy, self.floor = candidate, candidate.issue
            self._write_floor()
        elif candidate.issue == self.policy.issue and candidate.policy_hash == self.policy.policy_hash:
            pass
        else:
            self._reject("rollback", "발행 번호가 낮거나 같은 번호의 다른 단말 정책")
        return self.policy

    def status(self) -> dict:
        p = self.current()
        return {"issue": p.issue, "policy_hash": p.policy_hash, "draft_id": p.draft_id, "rejected": self.rejected,
                "last_rejection": dict(self.last_rejection) if self.last_rejection else None}
