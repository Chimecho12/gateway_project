"""운영 중 정책 갱신(FR-OPS-04, FR-PTH-05·06).

  BundleWatcher         서명된 정책 묶음 파일을 수정 시각으로 보고 다시 읽는다. 서명이 맞지 않으면 이전 묶음을 그대로 쓴다
                        (E06 과 같은 원칙: 검증되지 않은 정책은 적용하지 않는다). 발행 번호가 낮은 묶음과 파일 삭제로
                        기동 때 묶음으로 되돌리는 것은 롤백으로 보고 받지 않는다(R2-M4). 거부한 마지막 묶음은 last_rejection
                        (시각·이유·파일 해시·읽을 수 있으면 발행 번호·판·초안 번호, 내용 없음)으로 남겨 정책 묶음 상태 Rejected 를
                        드러낸다(NFR-AVL-03). 묶음 판 6 의 승인서 규칙은 load_bundle 이 본다(approval_ring 을 주면 서명까지).
  status_mark           상태 사슬의 마지막 위치를 서비스 쓰기 폴더에 기억해 상태 파일 잘라내기를 잡는다(R2-M4).
  append_status_locked  상태 파일(정지·재개 기록) 갱신을 잠금 파일로 한 번에 하나씩 한다(pathmon·control 이 함께 쓴다).
                        잠금은 backend.common.filelock(소유 토큰·fsync). 오래 놓지 않은 잠금은 회수하되, 회수당한 쪽은
                        교체 직전에 소유를 다시 확인하고 쓰지 않는다(R1-L7).
실험 정책 판(ohttp_required, ohttp_only 등)은 lab/tools/policy.py 가 정책 서명 키로 서명해 N2SF_POLICY_LIVE_DIR 에 쓴다.
"""
from __future__ import annotations

import hashlib
import json
import logging
import time
from pathlib import Path

from .filelock import atomic_write, locked
from .policy import PolicyBundle, PolicyError, StatusMark, append_status, load_bundle
from .signing import KeyRing

log = logging.getLogger("n2sf.policy")
BUNDLE_FILE = "policy_bundle.json"
STATUS_FILE = "policy_status.json"
FLOOR_FILE = "policy-bundle-floor.json"  # 서비스 쓰기 폴더(N2SF_RUNTIME_DIR 등)에 둔다. 운영 중 정책 폴더와 다른 곳
MARK_FILE = "policy-status-mark.json"


def floor_path(directory: str | Path | None) -> Path | None:
    return Path(directory) / FLOOR_FILE if directory else None


def status_mark(directory: str | Path | None) -> StatusMark:
    """서비스 쓰기 폴더가 있으면 거기에 남기는 상태 사슬 표식, 없으면 메모리 표식."""
    return StatusMark(Path(directory) / MARK_FILE if directory else None)


def _stat(path: Path) -> tuple[int, int] | None:
    try:
        st = path.stat()
    except FileNotFoundError:
        return None
    return st.st_mtime_ns, st.st_size


class BundleWatcher:
    """운영 중 정책 묶음을 다시 읽는다. 발행 번호(issue)가 지금까지 받은 가장 큰 번호보다 낮은 묶음, 같은 번호인데
    내용이 다른 묶음은 받지 않는다(롤백·재생 거부, R2-M4). 운영 중 파일을 지우면 기동 때 묶음(낮은 번호)으로
    돌아가려는 것이므로 역시 받지 않고 지금 묶음을 유지한다. 관리자 도구는 'default' 도 새 번호로 서명해 쓴다.

    floor_path 를 주면 받은 가장 큰 번호를 그 파일(서비스 쓰기 폴더)에 남겨 재시작 뒤에도 이어 본다. 재시작 때
    남긴 번호보다 낮은 묶음밖에 없으면 PolicyError 로 기동하지 않는다(닫는 방향)."""

    def __init__(self, path: Path | None, ring: KeyRing, fallback: PolicyBundle, floor_path: Path | None = None,
                 approval_ring: KeyRing | None = None) -> None:
        self.path = path
        self.ring = ring
        self.approval_ring = approval_ring
        self.fallback = fallback
        self.floor_path = floor_path
        self.rejected = 0
        self.rollbacks = 0
        self.last_rejection: dict | None = None
        self._stat: tuple[int, int] | None = None
        self._bundle = fallback
        self.floor = fallback.issue
        saved = self._read_floor()
        if path is not None:
            self._stat = _stat(path)
            if self._stat is not None:
                try:
                    candidate = self._load()
                except Exception as exc:
                    self._reject("verify", exc)
                    log.warning("정책 묶음 검증 실패: 기동 때 정책으로 시작한다")
                else:
                    if candidate.issue >= self.floor:
                        self._bundle, self.floor = candidate, candidate.issue
        if saved > self.floor:
            raise PolicyError(f"정책 묶음 롤백 감지: 받은 적 있는 발행 번호 {saved} 보다 낮은 묶음({self.floor})뿐이다")
        self._write_floor()

    def _read_floor(self) -> int:
        if self.floor_path is None or not self.floor_path.exists():
            return 0
        try:
            return int(json.loads(self.floor_path.read_text(encoding="utf-8"))["issue"])
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise PolicyError("정책 발행 번호 표식 파일 형식 오류") from exc

    def _write_floor(self) -> None:
        if self.floor_path is not None:
            self.floor_path.parent.mkdir(parents=True, exist_ok=True)
            atomic_write(self.floor_path, json.dumps({"issue": self.floor}).encode("utf-8"))

    def _load(self) -> PolicyBundle:
        assert self.path is not None
        return load_bundle(json.loads(self.path.read_text(encoding="utf-8")), self.ring, self.approval_ring)

    def _reject(self, kind: str, exc: Exception | None = None, candidate: PolicyBundle | None = None) -> None:
        """거부 기록(값은 담지 않는다): 이유, 파일 해시, 읽을 수 있으면 발행 번호·판·초안 번호."""
        self.rejected += 1
        info: dict = {"at": round(time.time(), 3), "kind": kind, "reason": (str(exc)[:160] if exc is not None else "발행 번호가 낮거나 같은 번호의 다른 묶음"),
                      "file_sha256": None, "issue": None, "policy_version": None, "draft_id": None}
        try:
            raw = self.path.read_bytes() if self.path is not None else b""
            info["file_sha256"] = hashlib.sha256(raw).hexdigest() if raw else None
            doc = candidate.signed_doc if candidate is not None else json.loads(raw)
            if isinstance(doc, dict):
                issue = doc.get("issue")
                info["issue"] = issue if isinstance(issue, int) else None
                pv = doc.get("policy_version")
                info["policy_version"] = pv[:64] if isinstance(pv, str) else None
                approval = doc.get("approval")
                did = approval.get("draft_id") if isinstance(approval, dict) else None
                info["draft_id"] = did if isinstance(did, str) and len(did) <= 12 else None
        except (OSError, ValueError):
            pass
        self.last_rejection = info

    def _offer(self, candidate: PolicyBundle) -> None:
        if candidate.issue > self.floor:
            self._bundle, self.floor = candidate, candidate.issue
            self._write_floor()
        elif candidate.issue == self.floor and candidate.bundle_hash == self._bundle.bundle_hash:
            return
        else:
            self.rollbacks += 1
            self._reject("rollback", candidate=candidate if candidate is not self.fallback else None)
            log.warning("정책 묶음 발행 번호가 낮거나 같은 번호의 다른 묶음: 이전 정책을 유지한다")

    def status(self) -> dict:
        """적재 상태(화면·healthz): 지금 판, 발행 번호, 거부 수, 마지막 거부(정책 묶음 상태 Rejected, NFR-AVL-03)."""
        b = self._bundle
        return {"policy_version": b.policy_version, "issue": b.issue, "bundle_hash": b.bundle_hash, "rejected": self.rejected,
                "rollbacks": self.rollbacks, "last_rejection": dict(self.last_rejection) if self.last_rejection else None}

    def current(self) -> PolicyBundle:
        if self.path is None:
            return self.fallback
        stat = _stat(self.path)
        if stat != self._stat:
            self._stat = stat
            if stat is None:
                self._offer(self.fallback)
            else:
                try:
                    candidate = self._load()
                except Exception as exc:
                    self._reject("verify", exc)
                    log.warning("정책 묶음 검증 실패: 이전 정책을 유지한다")
                else:
                    self._offer(candidate)
        return self._bundle


STATUS_LOCK_STALE = 10.0  # 이보다 오래 놓지 않은 잠금은 회수한다(회수당한 쓰기는 버려진다)


def append_status_locked(path: Path, *, stale: float = STATUS_LOCK_STALE, **kw) -> dict:
    with locked(path, timeout=5.0, stale=stale) as lock:
        return append_status(path, still_held=lock.still_held, **kw)
