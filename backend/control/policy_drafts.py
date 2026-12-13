"""정책 초안 보관·차이·2인 승인(PolicyBundleStore, FR-OPS-03, GOV-POL-01·02, GOV-REF-01, INV-POL-01, 결정 4).

대시보드(control)는 초안 작성·차이 보기·2인 승인까지만 한다. 서명·배포는 관리 PC 도구(lab.tools.policy, n2sf.ps1)가 승인된
초안만 받아 한다. 정책 묶음 서명 열쇠는 어느 컨테이너에도 없다(R2-M4). control 은 승인 전용 열쇠(POL-APPROVE-01)로
승인서에만 서명한다.

  만들기   관리자(n2sf-admin)가 묶음 판 6 초안 내용을 낸다. 스키마 검증(DR-SCH-08), 자리표시자 없음, 근거 칸 채우기(이전 판의 같은
           항목은 근거를 잇고 새 항목은 등록자 = 작성자), 이전 판(지금 적재된 판)과의 차이. 내용이 바뀌었는데 policy_version 이
           같으면 받지 않는다(판정 기록의 판으로 구분할 수 없으므로).
  승인     작성자와 다른 관리자만(같은 계정은 GOV-POL-01 로 거부하고 기록). 초안을 만든 뒤 적재된 판이 바뀌었으면 받지 않는다(다시
           만든다). 근거의 승인자 칸을 채운 최종 내용에 승인서를 서명한다(유효기간 backend.common.policy_draft.APPROVAL_TTL_SECONDS).
  거절     대기 중인 초안만.
  상태     pending → approved → deployed(그 초안 번호의 승인서가 든 묶음을 control 이 적재) → superseded(다음 판 적재).
           rejected, expired(승인서 유효기간이 지났는데 적재되지 않음), load_rejected(그 초안의 묶음이 적재에서 거부됨,
           이전 정책 유지), corrupt(초안 파일이 기록 사슬에 남긴 해시와 다름: 승인·내려받기를 하지 않는다).

보관: control 데이터 폴더 policy_drafts/<초안 번호>.json(만들 때), <초안 번호>.approved.json(승인서와 최종 내용). 한 번 쓴
파일은 다시 쓰지 않는다. 조작은 추가 전용 조작 기록(backend.common.audit_trail, control 사슬 CTL-AUDIT-01)에 파일 해시와 함께
남기고, 다시 띄우면 기록 사슬에서 상태를 되살린다(기록 없는 파일은 무시, 해시가 다르면 corrupt). 기록 사슬이 깨졌으면 조작하지 않는다.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from backend.common.audit_trail import AuditTrail
from backend.common.canonical import hash_obj
from backend.common.filelock import atomic_write
from backend.common.policy import BUNDLE_VERSION, PolicyBundle, draft_content, missing_provenance
from backend.common.policy_draft import (MAX_CHANGES, DraftError, diff, fill_provenance, proposed_of, sign_approval, validate_proposed,
                                         with_hold, with_pins, with_relay)
from backend.common.schema import check as schema_check
from backend.common.signing import SigningKey

from .approvals import ADMIN_ROLE, Actor

DRAFT_VERSION = "1"
ORIGINS = ("dashboard", "tool", "proposal")
DRAFT_KINDS = ("policy_draft", "policy_draft_approve", "policy_draft_approve_rejected", "policy_draft_reject")
LOAD_KINDS = ("policy_loaded", "policy_rejected")
SEMANTIC_IGNORE = ("description", "bundle_version", "scope_sha256")  # 내용 비교에서 뺀다(판정에 쓰이지 않는 칸)


def _semantic(proposed: dict) -> str:
    """판정에 쓰이는 내용만의 해시(설명·판 번호·근거·범위표 해시 제외). policy_version 을 바꿔야 하는지 가린다."""
    body = {k: v for k, v in proposed.items() if k not in SEMANTIC_IGNORE and k != "policy_version"}
    body = json.loads(json.dumps(body))
    for d in body.get("destinations", []):
        d.pop("node_provenance", None)
        d.pop("description", None)
        for m in d.get("approved_models", []):
            m.pop("provenance", None)
    return hash_obj(body)


@dataclass
class Draft:
    draft_id: str
    created_at: float
    author_ref: str
    origin: str
    proposal_id: int | None
    reason: str
    base_issue: int
    base_policy_version: str
    proposed: dict
    proposed_hash: str
    changes: list[dict]
    status: str = "pending"
    final: dict | None = None
    approval: dict | None = None
    approver_ref: str | None = None
    decided_at: float | None = None
    decision_reason: str | None = None
    deployed_issue: int | None = None
    loaded_at: float | None = None
    extra: dict = field(default_factory=dict)

    def summary(self, now: float) -> dict:
        status = self.status
        if status == "approved" and self.approval is not None and now > self.approval["expires_at"]:
            status = "expired"
        return {
            "draft_version": DRAFT_VERSION, "draft_id": self.draft_id, "status": status, "created_at": self.created_at,
            "author_ref": self.author_ref, "origin": self.origin, "proposal_id": self.proposal_id, "reason": self.reason,
            "base_issue": self.base_issue, "base_policy_version": self.base_policy_version,
            "policy_version": self.proposed.get("policy_version", ""), "scope_version": self.proposed.get("scope_version", ""),
            "proposed_hash": self.proposed_hash, "draft_hash": self.approval["draft_hash"] if self.approval else None,
            "changes": self.changes[:MAX_CHANGES], "changes_total": len(self.changes), "approver_ref": self.approver_ref,
            "decided_at": self.decided_at, "decision_reason": self.decision_reason,
            "expires_at": self.approval["expires_at"] if self.approval else None,
            "approval_key_id": (self.approval.get("sig") or {}).get("key_id") if self.approval else None,
            "deployed_issue": self.deployed_issue, "loaded_at": self.loaded_at,
        }


class DraftBook:
    def __init__(self, *, policy: Callable[[], PolicyBundle], directory: Path, signer: Callable[[], SigningKey | None],
                 trail: AuditTrail | None = None, clock: Callable[[], float] = time.time) -> None:
        self.policy = policy
        self.directory = directory
        self.signer = signer
        self.trail = trail
        self.clock = clock
        self.drafts: dict[str, Draft] = {}
        self._memory_rows: list[dict] = []  # 조작 기록 없이 쓰는 경우(시험)
        self._lock = threading.Lock()
        self._load()

    # 보관 -------------------------------------------------------------------------

    def _rows(self, kinds: tuple[str, ...]) -> list[dict]:
        if self.trail is not None:
            return self.trail.rows(kinds=kinds)
        return [r for r in self._memory_rows if r["kind"] in kinds]

    def _append(self, kind: str, *, actor_ref: str | None, **fields) -> dict:
        version = self.policy().policy_version
        if self.trail is not None:
            return self.trail.append(kind, actor_ref=actor_ref, policy_version=version, **fields)
        row = {"seq": len(self._memory_rows) + 1, "ts": round(self.clock(), 3), "kind": kind, "actor_ref": actor_ref, "policy_version": version, **fields}
        self._memory_rows.append(row)
        return row

    def note(self, kind: str, **fields) -> None:
        """조작 기록 없이 쓰는 경우(시험)의 적재 기록. control 은 조작 기록 사슬에 직접 쓴다."""
        if self.trail is None:
            self._append(kind, actor_ref=None, **fields)

    def _path(self, draft_id: str, approved: bool = False) -> Path:
        return self.directory / (f"{draft_id}.approved.json" if approved else f"{draft_id}.json")

    def _write_once(self, path: Path, doc: dict) -> str:
        data = (json.dumps(doc, ensure_ascii=False, indent=1) + "\n").encode("utf-8")
        if path.exists():
            raise DraftError("exists", "같은 초안 파일이 이미 있다(다시 쓰지 않는다)", 409)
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
        for row in self._rows(DRAFT_KINDS):
            did = row.get("draft_id")
            if not isinstance(did, str):
                continue
            kind = row["kind"]
            if kind == "policy_draft":
                doc = self._read_checked(self._path(did), row.get("file_sha256"))
                proposed = (doc or {}).get("proposed")
                draft = Draft(did, float(row.get("ts", 0)), str(row.get("actor_ref") or ""), str(row.get("origin") or "dashboard"),
                              row.get("proposal_id"), str(row.get("reason") or ""), int(row.get("base_issue") or 0),
                              str(row.get("base_policy_version") or ""), proposed if isinstance(proposed, dict) else {},
                              str(row.get("proposed_hash") or ""), list((doc or {}).get("changes") or []))
                if not isinstance(proposed, dict) or hash_obj(proposed) != draft.proposed_hash:
                    draft.status = "corrupt"
                self.drafts[did] = draft
            elif did in self.drafts:
                draft = self.drafts[did]
                if kind == "policy_draft_approve" and draft.status == "pending":
                    doc = self._read_checked(self._path(did, True), row.get("file_sha256"))
                    if doc is None or not isinstance(doc.get("final"), dict) or not isinstance(doc.get("approval"), dict) \
                            or hash_obj(doc["final"]) != doc["approval"].get("draft_hash"):
                        draft.status = "corrupt"
                        continue
                    draft.status, draft.final, draft.approval = "approved", doc["final"], doc["approval"]
                    draft.approver_ref, draft.decided_at = row.get("actor_ref"), float(row.get("ts", 0))
                elif kind == "policy_draft_reject" and draft.status == "pending":
                    draft.status, draft.approver_ref, draft.decided_at = "rejected", row.get("actor_ref"), float(row.get("ts", 0))
                    draft.decision_reason = row.get("reason")

    def refresh_loads(self) -> None:
        """적재 기록(policy_loaded·policy_rejected, control 사슬)으로 배포·대체·적재 거부 상태를 맞춘다."""
        rows = self._rows(LOAD_KINDS)
        loaded = [r for r in rows if r["kind"] == "policy_loaded"]
        current = loaded[-1].get("draft_id") if loaded else None
        with self._lock:
            for draft in self.drafts.values():
                if draft.status in ("deployed", "superseded", "load_rejected"):
                    draft.status = "approved"
                draft.extra.pop("loaded", None)
            for r in rows:
                did = r.get("draft_id")
                draft = self.drafts.get(did) if isinstance(did, str) else None
                if draft is None or draft.status not in ("approved", "load_rejected"):
                    continue
                if r["kind"] == "policy_loaded":
                    draft.status, draft.deployed_issue, draft.loaded_at = "approved", r.get("issue"), float(r.get("ts", 0))
                    draft.extra["loaded"] = True
                elif not draft.extra.get("loaded"):
                    draft.status = "load_rejected"
            for draft in self.drafts.values():
                if draft.extra.pop("loaded", False):
                    draft.status = "deployed" if draft.draft_id == current else "superseded"

    # 조작 ---------------------------------------------------------------------------

    def _ready(self, actor: Actor) -> None:
        if ADMIN_ROLE not in actor.roles:
            raise DraftError("role", "관리자 역할이 필요하다", 403)
        if self.trail is not None and self.trail.broken is not None:
            raise DraftError("audit_trail", "조작 기록 사슬이 깨져 정책 초안을 받지 않는다", 503)

    def base(self) -> tuple[PolicyBundle, dict]:
        bundle = self.policy()
        return bundle, draft_content(bundle.signed_doc) if bundle.signed_doc else {}

    def create(self, actor: Actor, doc: dict, *, reason: str = "", origin: str = "dashboard", proposal_id: int | None = None) -> dict:
        self._ready(actor)
        if origin not in ORIGINS:
            raise DraftError("bad_draft", "알 수 없는 초안 출처")
        proposed = proposed_of(doc)
        validate_proposed(proposed)
        with self._lock:
            bundle, base = self.base()
            proposed = fill_provenance(proposed, base, author=actor.ref)
            validate_proposed(proposed)
            if base and proposed["policy_version"] == base.get("policy_version") and _semantic(proposed) != _semantic(base):
                raise DraftError("policy_version", "내용이 바뀌면 policy_version 도 바꿔야 한다(판정 기록의 판으로 구분)")
            changes = diff(base, proposed)
            n = max((int(d[1:]) for d in self.drafts), default=0) + 1
            while self._path(f"D{n:04d}").exists():  # 기록하지 못하고 남은 파일(기록 없는 파일은 무시한다)은 건너뛴다
                n += 1
            did = f"D{n:04d}"
            proposed_hash = hash_obj(proposed)
            file_sha = self._write_once(self._path(did), {"draft_version": DRAFT_VERSION, "draft_id": did, "proposed": proposed,
                                                          "changes": changes})
            draft = Draft(did, round(self.clock(), 3), actor.ref, origin, proposal_id, reason[:200], bundle.issue, bundle.policy_version,
                          proposed, proposed_hash, changes)
            self._append("policy_draft", actor_ref=actor.ref, draft_id=did, origin=origin, proposal_id=proposal_id, reason=reason[:200],
                         base_issue=bundle.issue, base_policy_version=bundle.policy_version, draft_policy_version=proposed["policy_version"],
                         proposed_hash=proposed_hash, changes_total=len(changes), file_sha256=file_sha)
            self.drafts[did] = draft
            return self._view(draft)

    def _proposal_base(self) -> dict:
        _, base = self.base()
        if not base or base.get("bundle_version") != BUNDLE_VERSION:
            # 판 4~7 기준 판에서는 근거·단말 상태·릴레이 역할·임계 칸이 없어 바로 이을 수 없다. 관리 PC 도구로 새 판 초안을 낸다
            raise DraftError("base", f"지금 적재된 판이 판 {BUNDLE_VERSION} 이 아니다(관리 PC 도구로 판 {BUNDLE_VERSION} 초안을 먼저 낸다)", 409)
        return base

    def create_pin_update(self, actor: Actor, dest_id: str, key_id: int, config_sha256: str, *, proposal_id: int | None, reason: str = "") -> dict:
        """경로 관제 제안(update_pin)을 초안으로 불러온다: 지금 적재된 판에서 그 목적지의 핀만 바꾼다(UC-03 정상 2, FR-PTH-11)."""
        proposed = with_pins(self._proposal_base(), [(dest_id, int(key_id), config_sha256)])
        return self.create(actor, proposed, reason=reason or f"경로 관제 핀 갱신 제안 #{proposal_id}", origin="proposal", proposal_id=proposal_id)

    def create_relay_switch(self, actor: Actor, to_relay: str, *, proposal_id: int | None, reason: str = "") -> dict:
        """릴레이 전환 제안(switch_relay, PC05)을 초안으로: 지금 판에서 주 릴레이만 바꾼다. 여는 방향이라 2인 승인·관리 PC 서명을
        거친 새 판으로만 반영된다(GOV-POL-03). 전환 대상 규칙(IF-NET-05)은 지금 판으로 다시 본다."""
        proposed = with_relay(self._proposal_base(), to_relay)
        return self.create(actor, proposed, reason=reason or f"경로 관제 릴레이 전환 제안 #{proposal_id}", origin="proposal", proposal_id=proposal_id)

    def create_hold(self, actor: Actor, dest_id: str, *, proposal_id: int | None, reason: str = "") -> dict:
        """보류 정책 제안(hold_destination, PC07)을 초안으로: 지금 판에서 그 목적지 status 를 suspended 로."""
        proposed = with_hold(self._proposal_base(), dest_id)
        return self.create(actor, proposed, reason=reason or f"경로 관제 보류 정책 제안 #{proposal_id}", origin="proposal", proposal_id=proposal_id)

    def approve(self, actor: Actor, draft_id: str) -> dict:
        self._ready(actor)
        with self._lock:
            draft = self.drafts.get(draft_id)
            if draft is None:
                raise DraftError("draft", "없는 초안", 404)
            if draft.status != "pending":
                raise DraftError("state", f"승인할 수 없는 상태({draft.status})", 409)
            if hmac.compare_digest(draft.author_ref, actor.ref):
                self._append("policy_draft_approve_rejected", actor_ref=actor.ref, draft_id=draft_id, reason="GOV-POL-01")
                raise DraftError("GOV-POL-01", "작성자와 승인자가 같은 계정", 403)
            if len(draft.changes) > MAX_CHANGES:
                # 화면·응답은 앞 MAX_CHANGES 건만 싣는다. 승인자가 보지 못한 변경이 있는 초안은 승인하지 않는다(W4 A-H3)
                self._append("policy_draft_approve_rejected", actor_ref=actor.ref, draft_id=draft_id, reason="too_many_changes")
                raise DraftError("too_many_changes", f"변경 {len(draft.changes)}건이 한 번에 보이는 상한({MAX_CHANGES}건)을 넘는다(초안을 나눠 낸다)", 409)
            bundle, base = self.base()
            if bundle.issue != draft.base_issue:
                raise DraftError("stale", "초안을 만든 뒤 적재된 정책 판이 바뀌었다(초안을 다시 만든다)", 409)
            final = fill_provenance(draft.proposed, base, approver=actor.ref, draft_id=draft_id)
            missing = missing_provenance(final)
            if missing:
                raise DraftError("provenance", "승인 목록 근거가 비었다: " + ", ".join(missing[:5]))
            key = self.signer()
            if key is None:
                raise DraftError("approval_key", "승인 전용 열쇠(keys/policy_approval_signing.json)가 없다. 상태 폴더를 다시 프로비저닝한다", 503)
            approval = sign_approval(key, draft_id=draft_id, final=final, base_issue=draft.base_issue,
                                     base_policy_version=draft.base_policy_version, author_ref=draft.author_ref, approver_ref=actor.ref,
                                     now=self.clock())
            file_sha = self._write_once(self._path(draft_id, True), {"draft_id": draft_id, "final": final, "approval": approval})
            self._append("policy_draft_approve", actor_ref=actor.ref, draft_id=draft_id, draft_hash=approval["draft_hash"],
                         approval_hash=hash_obj(approval), approval_key_id=approval["sig"]["key_id"], expires_at=approval["expires_at"],
                         file_sha256=file_sha)
            draft.status, draft.final, draft.approval = "approved", final, approval
            draft.approver_ref, draft.decided_at = actor.ref, round(self.clock(), 3)
            return self._view(draft)

    def reject(self, actor: Actor, draft_id: str, reason: str = "") -> dict:
        self._ready(actor)
        with self._lock:
            draft = self.drafts.get(draft_id)
            if draft is None:
                raise DraftError("draft", "없는 초안", 404)
            if draft.status != "pending":
                raise DraftError("state", f"거절할 수 없는 상태({draft.status})", 409)
            self._append("policy_draft_reject", actor_ref=actor.ref, draft_id=draft_id, reason=reason[:200])
            draft.status, draft.approver_ref, draft.decided_at, draft.decision_reason = "rejected", actor.ref, round(self.clock(), 3), reason[:200]
            return self._view(draft)

    # 읽기 ---------------------------------------------------------------------------

    def _view(self, draft: Draft) -> dict:
        view = draft.summary(self.clock())
        schema_check("policy_draft", view)
        return view

    def list(self, limit: int = 50) -> list[dict]:
        self.refresh_loads()
        with self._lock:
            drafts = sorted(self.drafts.values(), key=lambda d: d.draft_id, reverse=True)[:limit]
            return [self._view(d) for d in drafts]

    def get(self, draft_id: str) -> dict:
        """초안 상세: 요약, 내용(승인됐으면 근거를 채운 최종 내용), 승인서. 관리 PC 도구가 이것을 받아 서명한다."""
        self.refresh_loads()
        with self._lock:
            draft = self.drafts.get(draft_id)
            if draft is None:
                raise DraftError("draft", "없는 초안", 404)
            if draft.status == "corrupt":
                raise DraftError("corrupt", "초안 파일이 기록과 다르다(내려주지 않는다)", 409)
            return {"draft": self._view(draft), "proposed": draft.final if draft.final is not None else draft.proposed,
                    "approval": draft.approval}


class PolicyArchive:
    """정책 판 보존(GOV-POL-02): control 이 적재한 서명 묶음을 발행 번호마다 한 번만 써 두고, 그 판의 범위표(scope.yaml)를
    내용 해시 이름으로 함께 둔다. 판정 기록의 policy_version·scope_version·시각으로 그 당시 기준을 다시 찾는다.
    파일: <폴더>/<발행 번호 6자리>.json(서명 묶음 그대로), <폴더>/scope/<scope_sha256>.yaml. 열쇠·원문은 없다."""

    def __init__(self, directory: Path, scope_file: Path | None = None) -> None:
        self.directory = directory
        self.scope_file = scope_file

    def _path(self, issue: int) -> Path:
        return self.directory / f"{int(issue):06d}.json"

    def keep(self, bundle: PolicyBundle) -> str | None:
        """적재한 묶음을 보존한다(같은 번호가 이미 있으면 그대로 둔다). 보존한 파일의 SHA-256 을 돌려준다."""
        if not bundle.signed_doc:
            return None
        path = self._path(bundle.issue)
        if path.exists():
            data = path.read_bytes()
        else:
            data = (json.dumps(bundle.signed_doc, ensure_ascii=False, indent=1) + "\n").encode("utf-8")
            path.parent.mkdir(parents=True, exist_ok=True)
            atomic_write(path, data, durable=True)
        self.keep_scope(bundle.scope_sha256)
        return hashlib.sha256(data).hexdigest()

    def keep_scope(self, scope_sha256: str | None) -> bool:
        """지금 범위표의 내용 해시가 묶음의 scope_sha256 과 같으면 그 범위표를 보존한다(다르면 보존하지 않는다)."""
        if not scope_sha256 or self.scope_file is None:
            return False
        target = self.directory / "scope" / f"{scope_sha256}.yaml"
        if target.exists():
            return True
        try:
            from backend.common.policy import scope_digest

            if scope_digest(self.scope_file) != scope_sha256:
                return False
            data = self.scope_file.read_bytes()
        except (OSError, ValueError):
            return False
        target.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(target, data, durable=True)
        return True

    def read(self, issue: int) -> dict | None:
        try:
            doc = json.loads(self._path(issue).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return doc if isinstance(doc, dict) else None

    def has_scope(self, scope_sha256: str | None) -> bool:
        return bool(scope_sha256) and (self.directory / "scope" / f"{scope_sha256}.yaml").is_file()

    def scope_text(self, scope_sha256: str) -> str | None:
        if len(scope_sha256) != 64 or any(c not in "0123456789abcdef" for c in scope_sha256):
            return None
        try:
            return (self.directory / "scope" / f"{scope_sha256}.yaml").read_text(encoding="utf-8")
        except OSError:
            return None
