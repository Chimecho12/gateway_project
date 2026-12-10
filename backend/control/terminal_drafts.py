"""단말 제어 초안·2인 승인(FR-OPS-05, FR-ICN-04, GOV-POL-01, INV-POL-01, 결정 4 와 같은 흐름).

대시보드(control)는 단말 하나에 고정 동작 하나(허용·격리·해제·세션 종료·목록 갱신·공지·인증서 폐기)를 초안으로 받고, 작성자와 다른
관리자의 승인까지만 한다. 승인하면 지금 적재된 서명 단말 정책에 그 동작을 적용한 내용(backend.common.terminal_policy.apply_action)의
해시에 승인 전용 열쇠(POL-APPROVE-01)로 승인서(typ n2sf-terminal-approval)를 서명한다. 서명·배포는 관리 PC 도구(lab.tools.policy
terminal-sign)가 승인된 초안만 받아 한다(서명 열쇠는 컨테이너에 없다). 도구는 승인서의 바탕 발행 번호가 지금 배포된 번호와 다르면
서명하지 않는다(그 사이 다른 단말 정책이 배포됐으면 다시 승인받는다: 다른 변경을 되돌리지 않게).

  만들기   관리자 역할. 동작의 앞선 조건을 지금 정책으로 미리 본다(격리된 단말만 해제 등). origin advisor 는 격리 제안에서 만든 초안
  승인     작성자와 다른 관리자만(같으면 GOV-POL-01 로 거부하고 기록). 승인 시점 정책에 적용한 최종 내용과 승인서를 한 번만 쓴다
  거절     대기 중인 초안만
  상태     pending → approved → deployed(그 초안 번호의 승인서가 든 단말 정책을 control 이 적재). rejected, expired, corrupt

보관: control 데이터 폴더 terminal_drafts/<초안 번호>.approved.json(승인서와 최종 내용, 한 번만 씀). 조작은 control 조작 기록 사슬
(CTL-AUDIT-01)에 파일 해시와 함께 남기고, 다시 띄우면 기록 사슬에서 상태를 되살린다. 단말은 참조값(HMAC)으로만 다룬다.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from backend.common import terminal_policy as tp
from backend.common.audit_trail import AuditTrail
from backend.common.canonical import hash_obj
from backend.common.filelock import atomic_write
from backend.common.schema import check as schema_check
from backend.common.signing import SigningKey

from .approvals import ADMIN_ROLE, Actor

DRAFT_VERSION = "1"
ORIGINS = ("dashboard", "tool", "advisor")
KINDS = ("terminal_draft", "terminal_draft_approve", "terminal_draft_approve_rejected", "terminal_draft_reject", "terminal_policy_loaded")


class TerminalDraftError(Exception):
    def __init__(self, code: str, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


@dataclass
class TerminalDraft:
    draft_id: str
    created_at: float
    author_ref: str
    origin: str
    action: str
    terminal_ref: str
    notice: str | None
    reason: str
    base_issue: int
    status: str = "pending"
    final: dict | None = None
    approval: dict | None = None
    approver_ref: str | None = None
    decided_at: float | None = None
    decision_reason: str | None = None
    deployed_issue: int | None = None

    def summary(self, now: float) -> dict:
        status = self.status
        if status == "approved" and self.approval is not None and now > self.approval["expires_at"]:
            status = "expired"
        return {"draft_version": DRAFT_VERSION, "draft_id": self.draft_id, "status": status, "created_at": self.created_at,
                "author_ref": self.author_ref, "origin": self.origin, "action": self.action, "terminal_ref": self.terminal_ref,
                "notice": self.notice, "reason": self.reason, "base_issue": self.base_issue,
                "draft_hash": self.approval["draft_hash"] if self.approval else None, "approver_ref": self.approver_ref,
                "decided_at": self.decided_at, "decision_reason": self.decision_reason,
                "expires_at": self.approval["expires_at"] if self.approval else None, "deployed_issue": self.deployed_issue}


class TerminalDraftBook:
    def __init__(self, *, policy: Callable[[], tp.TerminalPolicy], directory: Path, signer: Callable[[], SigningKey | None],
                 trail: AuditTrail | None = None, clock: Callable[[], float] = time.time) -> None:
        self.policy = policy
        self.directory = directory
        self.signer = signer
        self.trail = trail
        self.clock = clock
        self.drafts: dict[str, TerminalDraft] = {}
        self._memory_rows: list[dict] = []
        self._lock = threading.Lock()
        self._load()

    # 보관 -------------------------------------------------------------------------

    def _rows(self, kinds: tuple[str, ...]) -> list[dict]:
        if self.trail is not None:
            return self.trail.rows(kinds=kinds)
        return [r for r in self._memory_rows if r["kind"] in kinds]

    def _append(self, kind: str, *, actor_ref: str | None, **fields) -> dict:
        if self.trail is not None:
            return self.trail.append(kind, actor_ref=actor_ref, **fields)
        row = {"seq": len(self._memory_rows) + 1, "ts": round(self.clock(), 3), "kind": kind, "actor_ref": actor_ref, **fields}
        self._memory_rows.append(row)
        return row

    def _path(self, draft_id: str) -> Path:
        return self.directory / f"{draft_id}.approved.json"

    def _write_once(self, path: Path, doc: dict) -> str:
        data = (json.dumps(doc, ensure_ascii=False, indent=1) + "\n").encode("utf-8")
        if path.exists():
            raise TerminalDraftError("exists", "같은 초안 파일이 이미 있다(다시 쓰지 않는다)", 409)
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(path, data, durable=True)
        return hashlib.sha256(data).hexdigest()

    def _read_checked(self, path: Path, file_sha256: str | None) -> dict | None:
        try:
            data = path.read_bytes()
        except OSError:
            return None
        if not file_sha256 or not hmac.compare_digest(hashlib.sha256(data).hexdigest(), file_sha256):
            return None
        try:
            doc = json.loads(data)
        except ValueError:
            return None
        return doc if isinstance(doc, dict) else None

    def _load(self) -> None:
        for row in self._rows(KINDS[:4]):
            did = row.get("draft_id")
            if not isinstance(did, str):
                continue
            kind = row["kind"]
            if kind == "terminal_draft":
                self.drafts[did] = TerminalDraft(did, float(row.get("ts", 0)), str(row.get("actor_ref") or ""),
                                                 str(row.get("origin") or "dashboard"), str(row.get("action") or ""),
                                                 str(row.get("terminal_ref") or ""), row.get("notice"), str(row.get("reason") or ""),
                                                 int(row.get("base_issue") or 0))
            elif did in self.drafts:
                d = self.drafts[did]
                if kind == "terminal_draft_approve" and d.status == "pending":
                    doc = self._read_checked(self._path(did), row.get("file_sha256"))
                    if doc is None or not isinstance(doc.get("final"), dict) or not isinstance(doc.get("approval"), dict) \
                            or hash_obj(doc["final"]) != doc["approval"].get("draft_hash"):
                        d.status = "corrupt"
                        continue
                    d.status, d.final, d.approval = "approved", doc["final"], doc["approval"]
                    d.approver_ref, d.decided_at = row.get("actor_ref"), float(row.get("ts", 0))
                elif kind == "terminal_draft_reject" and d.status == "pending":
                    d.status, d.approver_ref, d.decided_at, d.decision_reason = "rejected", row.get("actor_ref"), float(row.get("ts", 0)), row.get("reason")

    def note_loaded(self) -> None:
        """지금 적재된 단말 정책이 새 판이면 terminal_policy_loaded 한 행을 남긴다(배포 상태의 근거)."""
        p = self.policy()
        if p.signed_doc is None:
            return
        last = self._rows(("terminal_policy_loaded",))
        if last and last[-1].get("policy_hash") == p.policy_hash:
            return
        self._append("terminal_policy_loaded", actor_ref=None, issue=p.issue, policy_hash=p.policy_hash, draft_id=p.draft_id,
                     signer_key_id=p.signer_key_id)

    def _refresh_deployed(self) -> None:
        deployed = {r.get("draft_id"): r.get("issue") for r in self._rows(("terminal_policy_loaded",)) if r.get("draft_id")}
        for d in self.drafts.values():
            if d.status == "approved" and d.draft_id in deployed:
                d.status, d.deployed_issue = "deployed", deployed[d.draft_id]

    # 조작 ---------------------------------------------------------------------------

    def _ready(self, actor: Actor) -> None:
        if ADMIN_ROLE not in actor.roles:
            raise TerminalDraftError("role", "관리자 역할이 필요하다", 403)
        if self.trail is not None and self.trail.broken is not None:
            raise TerminalDraftError("audit_trail", "조작 기록 사슬이 깨져 단말 제어 초안을 받지 않는다", 503)

    def _content(self) -> tuple[tp.TerminalPolicy, dict]:
        p = self.policy()
        if p.signed_doc is None:
            raise TerminalDraftError("no_policy", "적재된 서명 단말 정책이 없다(provision 의 기준 판을 확인한다)", 503)
        return p, tp.content_of(p.signed_doc)

    def create(self, actor: Actor, terminal_ref: str, action: str, *, notice: str | None = None, reason: str = "",
               origin: str = "dashboard") -> dict:
        self._ready(actor)
        if origin not in ORIGINS:
            raise TerminalDraftError("bad_draft", "알 수 없는 초안 출처")
        notice = tp.clean_notice(notice) if action == "notice" else None
        with self._lock:
            p, content = self._content()
            try:  # 앞선 조건을 지금 정책으로 미리 본다(승인 때 다시 본다)
                tp.apply_action(content, terminal_ref, action, at=int(self.clock()), draft_id="T0000", notice=notice)
            except tp.TerminalPolicyError as exc:
                raise TerminalDraftError(exc.code, exc.message, exc.status) from exc
            pending = [d for d in self.drafts.values() if d.terminal_ref == terminal_ref and d.status == "pending"]
            if pending:
                raise TerminalDraftError("pending", f"이 단말에 승인 대기 초안이 있다({pending[0].draft_id})", 409)
            n = max((int(d[1:]) for d in self.drafts), default=0) + 1
            while self._path(f"T{n:04d}").exists():
                n += 1
            did = f"T{n:04d}"
            d = TerminalDraft(did, round(self.clock(), 3), actor.ref, origin, action, terminal_ref, notice, reason[:200], p.issue)
            self._append("terminal_draft", actor_ref=actor.ref, draft_id=did, origin=origin, action=action, terminal_ref=terminal_ref,
                         notice=notice, reason=reason[:200], base_issue=p.issue)
            self.drafts[did] = d
            return self._view(d)

    def approve(self, actor: Actor, draft_id: str) -> dict:
        self._ready(actor)
        with self._lock:
            d = self.drafts.get(draft_id)
            if d is None:
                raise TerminalDraftError("draft", "없는 초안", 404)
            if d.status != "pending":
                raise TerminalDraftError("state", f"승인할 수 없는 상태({d.status})", 409)
            if hmac.compare_digest(d.author_ref, actor.ref):
                self._append("terminal_draft_approve_rejected", actor_ref=actor.ref, draft_id=draft_id, reason="GOV-POL-01")
                raise TerminalDraftError("GOV-POL-01", "작성자와 승인자가 같은 계정", 403)
            p, content = self._content()
            now = self.clock()
            try:
                final = tp.apply_action(content, d.terminal_ref, d.action, at=int(now), draft_id=draft_id, notice=d.notice)
            except tp.TerminalPolicyError as exc:
                raise TerminalDraftError(exc.code, exc.message, exc.status) from exc
            key = self.signer()
            if key is None:
                raise TerminalDraftError("approval_key", "승인 전용 열쇠가 없다. 상태 폴더를 다시 프로비저닝한다", 503)
            approval = tp.sign_approval(key, draft_id=draft_id, final=final, base_issue=p.issue, action=d.action, terminal_ref=d.terminal_ref,
                                        author_ref=d.author_ref, approver_ref=actor.ref, now=now)
            file_sha = self._write_once(self._path(draft_id), {"draft_id": draft_id, "final": final, "approval": approval})
            self._append("terminal_draft_approve", actor_ref=actor.ref, draft_id=draft_id, draft_hash=approval["draft_hash"],
                         base_issue=p.issue, approval_hash=hash_obj(approval), expires_at=approval["expires_at"], file_sha256=file_sha)
            d.status, d.final, d.approval = "approved", final, approval
            d.approver_ref, d.decided_at = actor.ref, round(now, 3)
            return self._view(d)

    def reject(self, actor: Actor, draft_id: str, reason: str = "") -> dict:
        self._ready(actor)
        with self._lock:
            d = self.drafts.get(draft_id)
            if d is None:
                raise TerminalDraftError("draft", "없는 초안", 404)
            if d.status != "pending":
                raise TerminalDraftError("state", f"거절할 수 없는 상태({d.status})", 409)
            self._append("terminal_draft_reject", actor_ref=actor.ref, draft_id=draft_id, reason=reason[:200])
            d.status, d.approver_ref, d.decided_at, d.decision_reason = "rejected", actor.ref, round(self.clock(), 3), reason[:200]
            return self._view(d)

    # 읽기 ---------------------------------------------------------------------------

    def _view(self, d: TerminalDraft) -> dict:
        view = d.summary(self.clock())
        schema_check("terminal_draft", view)
        return view

    def list(self, limit: int = 50) -> list[dict]:
        with self._lock:
            self._refresh_deployed()
            return [self._view(d) for d in sorted(self.drafts.values(), key=lambda x: x.draft_id, reverse=True)[:limit]]

    def pending_for(self, terminal_ref: str) -> str | None:
        with self._lock:
            return next((d.draft_id for d in self.drafts.values() if d.terminal_ref == terminal_ref and d.status == "pending"), None)

    def get(self, draft_id: str) -> dict:
        """초안 상세: 요약, 승인된 최종 내용, 승인서. 관리 PC 도구가 이것을 받아 서명한다."""
        with self._lock:
            self._refresh_deployed()
            d = self.drafts.get(draft_id)
            if d is None:
                raise TerminalDraftError("draft", "없는 초안", 404)
            if d.status == "corrupt":
                raise TerminalDraftError("corrupt", "초안 파일이 기록과 다르다(내려주지 않는다)", 409)
            return {"draft": self._view(d), "final": d.final, "approval": d.approval}


def suggestions(policy: tp.TerminalPolicy, incidents: list[dict], pending: Callable[[str], str | None]) -> list[dict]:
    """격리 제안(IsolationAdvisor, FR-ICN-04): 정책 advisor 칸의 기준(시작값 3건·600초) 이상인 단말 중 격리·폐기되지 않은 것."""
    threshold = int(policy.advisor.get("threshold", tp.DEFAULT_ADVISOR["threshold"]))
    out = []
    for row in incidents:
        ref = row.get("terminal_ref")
        if not isinstance(ref, str) or not tp.REF_RE.match(ref) or int(row.get("count", 0)) < threshold:
            continue
        if policy.state_of(ref) == "isolated":
            continue
        out.append({"terminal_ref": ref, "count": int(row["count"]), "last_at": row.get("last_at"), "threshold": threshold,
                    "pending_draft": pending(ref)})
    return sorted(out, key=lambda r: -r["count"])
