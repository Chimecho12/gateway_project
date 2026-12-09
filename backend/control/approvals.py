"""목적지 정지·재개와 승인 이력(FR-PTH-06·07, GOV-POL-01·03).

  정지(닫는 방향)   관리자(n2sf-admin)가 바로 적용한다. 서명 없이 상태 파일에 쓴다.
  재개(여는 방향)   작성자가 요청을 만들고, 다른 관리자가 승인해야 적용된다.
                    같은 계정이 작성과 승인을 함께 하면 거부한다(GOV-POL-01).
                    승인되면 재개 전용 열쇠(POL-RESUME-01)로 서명한 재개 항목을 상태 파일에 쓴다(GOV-POL-03, R2-M4).
                    core 는 서명 없는 재개, 정책 묶음 서명 열쇠로 서명한 재개, 사슬에 맞지 않는 재개를 무시한다.
이력은 추가 전용 조작 기록(backend.common.audit_trail, HMAC 사슬, FR-LOG-08)에 남기며 행위자는 HMAC 참조값으로만 남긴다
(sub 원값 없음). 기록 사슬이 깨져 있으면 조작을 하지 않는다(기록 없는 조작을 만들지 않는다).
옛 판 이력 파일(history_path, 평문 JSONL)은 읽기만 해서 요청 상태를 되살린다. trail 이 없으면(시험) 옛 방식대로 그 파일에 쓴다.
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

from backend.common.audit_trail import AuditTrail
from backend.common.policy import PolicyBundle, StatusMark, effective_status, read_status
from backend.common.policy_live import append_status_locked
from backend.common.signing import KeyRing, SigningKey

ADMIN_ROLE = "n2sf-admin"
AUTHOR_ROLES = ("n2sf-user", "n2sf-admin")
APPROVAL_KINDS = ("suspend", "request_resume", "approve", "approve_rejected", "reject")


class ApprovalError(Exception):
    def __init__(self, code: str, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


@dataclass(frozen=True)
class Actor:
    ref: str
    roles: tuple[str, ...]


def actor_ref(key: bytes, sub: str) -> str:
    return hmac.new(key, sub.encode("utf-8"), hashlib.sha256).hexdigest()[:16]


class ApprovalBook:
    def __init__(self, *, policy: Callable[[], PolicyBundle], ring: KeyRing, status_path: Path, signer: Callable[[], SigningKey],
                 history_path: Path | None = None, clock: Callable[[], float] = time.time, mark: StatusMark | None = None,
                 trail: AuditTrail | None = None) -> None:
        self.mark = mark if mark is not None else StatusMark()
        self.policy = policy
        self.ring = ring
        self.status_path = status_path
        self.signer = signer
        self.history_path = history_path
        self.trail = trail
        self.clock = clock
        self.proposals: dict[int, dict] = {}
        self.history: list[dict] = []
        self._lock = threading.Lock()
        self._load()

    def _load(self) -> None:
        rows: list[dict] = []
        if self.history_path is not None and self.history_path.exists():
            rows += [json.loads(line) for line in self.history_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        if self.trail is not None:
            rows += self.trail.rows(kinds=APPROVAL_KINDS)
        for rec in rows:
            self.history.append(rec)
            if rec.get("proposal"):
                self.proposals[rec["proposal_id"]] = dict(rec["proposal"])

    def _ready(self) -> None:
        """기록 사슬이 깨졌으면 조작 전에 막는다(실패 시 닫힘)."""
        if self.trail is not None and self.trail.broken is not None:
            raise ApprovalError("audit_trail", "조작 기록 사슬이 깨져 관리 조작을 받지 않는다", 503)

    def _log(self, kind: str, **fields) -> dict:
        if self.trail is not None:
            actor = fields.pop("actor_ref", None)
            if actor is None and isinstance(fields.get("proposal"), dict):
                proposal = fields["proposal"]
                actor = proposal.get("approver_ref") or proposal.get("author_ref")
            version = fields.pop("policy_version", None)
            if version is None and isinstance(fields.get("proposal"), dict):
                version = fields["proposal"].get("policy_version")
            rec = self.trail.append(kind, actor_ref=actor, policy_version=version, **fields)
            self.history.append(rec)
            return rec
        rec = {"seq": len(self.history) + 1, "ts": round(self.clock(), 3), "kind": kind, **fields}
        self.history.append(rec)
        if self.history_path is not None:
            self.history_path.parent.mkdir(parents=True, exist_ok=True)
            with self.history_path.open("a", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n")
        return rec

    def destinations(self) -> dict[str, str]:
        return effective_status(self.policy(), read_status(self.status_path), self.ring, self.mark)

    @staticmethod
    def _require(actor: Actor, roles: tuple[str, ...]) -> None:
        if not set(actor.roles) & set(roles):
            raise ApprovalError("role", "권한이 없는 역할", 403)

    def suspend(self, actor: Actor, dest_id: str, reason_code: str = "MANUAL") -> dict:
        self._require(actor, (ADMIN_ROLE,))
        self._ready()
        with self._lock:
            bundle = self.policy()
            if dest_id not in bundle.destinations:
                raise ApprovalError("dest", "알 수 없는 목적지", 404)
            entry = append_status_locked(self.status_path, dest_id=dest_id, status="suspended", reason_code=reason_code,
                                         actor=f"control:{actor.ref}", policy_version=bundle.policy_version, clock=self.clock)
            return self._log("suspend", dest_id=dest_id, reason_code=reason_code, actor_ref=actor.ref,
                             policy_version=bundle.policy_version, status_seq=entry["seq"])

    def request_resume(self, actor: Actor, dest_id: str, reason: str = "") -> dict:
        self._require(actor, AUTHOR_ROLES)
        self._ready()
        with self._lock:
            bundle = self.policy()
            if dest_id not in bundle.destinations:
                raise ApprovalError("dest", "알 수 없는 목적지", 404)
            if self.destinations().get(dest_id) != "suspended":
                raise ApprovalError("state", "정지 상태가 아닌 목적지", 409)
            pid = max(self.proposals, default=0) + 1
            proposal = {"proposal_id": pid, "kind": "resume_destination", "dest_id": dest_id, "status": "pending", "author_ref": actor.ref,
                        "approver_ref": None, "policy_version": bundle.policy_version, "reason": reason[:120],
                        "created_at": round(self.clock(), 3), "decided_at": None, "signature_key_id": None, "status_seq": None}
            self.proposals[pid] = proposal
            self._log("request_resume", proposal_id=pid, proposal=dict(proposal))
            return dict(proposal)

    def approve(self, pid: int, actor: Actor) -> dict:
        self._require(actor, (ADMIN_ROLE,))
        self._ready()
        with self._lock:
            proposal = self.proposals.get(pid)
            if proposal is None:
                raise ApprovalError("proposal", "없는 요청", 404)
            if proposal["status"] != "pending":
                raise ApprovalError("state", "이미 처리된 요청", 409)
            if hmac.compare_digest(proposal["author_ref"], actor.ref):
                self._log("approve_rejected", proposal_id=pid, actor_ref=actor.ref, reason="GOV-POL-01")
                raise ApprovalError("GOV-POL-01", "작성자와 승인자가 같은 계정", 403)
            bundle = self.policy()
            if proposal["policy_version"] != bundle.policy_version:
                raise ApprovalError("policy", "정책 판이 바뀌어 요청을 다시 만들어야 한다", 409)
            key = self.signer()
            entry = append_status_locked(self.status_path, dest_id=proposal["dest_id"], status="active", reason_code="APPROVED",
                                         actor=f"control:{actor.ref}", policy_version=bundle.policy_version, signer=key, clock=self.clock)
            proposal.update(status="approved", approver_ref=actor.ref, decided_at=round(self.clock(), 3), signature_key_id=key.key_id, status_seq=entry["seq"])
            self._log("approve", proposal_id=pid, proposal=dict(proposal))
            return dict(proposal)

    def reject(self, pid: int, actor: Actor) -> dict:
        self._require(actor, (ADMIN_ROLE,))
        self._ready()
        with self._lock:
            proposal = self.proposals.get(pid)
            if proposal is None:
                raise ApprovalError("proposal", "없는 요청", 404)
            if proposal["status"] != "pending":
                raise ApprovalError("state", "이미 처리된 요청", 409)
            proposal.update(status="rejected", approver_ref=actor.ref, decided_at=round(self.clock(), 3))
            self._log("reject", proposal_id=pid, proposal=dict(proposal))
            return dict(proposal)
