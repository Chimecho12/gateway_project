"""core 가 쓰는 정책 상태(PolicyStore).

서명 검증을 마친 정책 묶음 위에 목적지 상태 파일(정지·재개 기록)을 겹쳐 현재 상태를 낸다.
core·pathmon·control 이 같은 상태 파일을 갱신한다. core 는 PC02 정지를 관제 전송 전에 기록한다.
요청마다 수정 시각을 보고 상태가 바뀌면 다시 읽는다. 승인 목록 밖이거나 정지된 목적지는 B-APV.
bundle_watch(BundleWatcher)를 주면 서명된 정책 묶음 파일도 같은 방식으로 다시 읽는다(실험 정책 판 전환).
"""
from __future__ import annotations

import json
import logging
import threading
from collections.abc import Collection
from dataclasses import replace
from pathlib import Path

from backend.common.canonical import hash_obj
from backend.common.filelock import atomic_write
from backend.common.policy import Destination, PolicyBundle, PolicyError, StatusMark, effective_status, read_status
from backend.common.policy_live import BundleWatcher, append_status_locked
from backend.common.signing import KeyRing
from backend.common.telemetry import SUSPEND_CODES

log = logging.getLogger("n2sf.policy")


class PolicyStore:
    def __init__(self, bundle: PolicyBundle, ring: KeyRing, status_path: Path | None = None, bundle_watch: BundleWatcher | None = None,
                 mark: StatusMark | None = None, failure_path: Path | None = None) -> None:
        """ring 은 재개 검증 링(재개 전용 열쇠)이다. mark 는 상태 사슬 잘라내기 감지 표식(R2-M4)."""
        self._mark = mark if mark is not None else StatusMark()
        self._bundle = bundle
        self._ring = ring
        self._status_path = status_path
        self._watch = bundle_watch
        self._mtime: tuple[int, int] | None = None
        self._status_loaded = False
        self._current = bundle
        self._lock = threading.RLock()
        self._failure_path = failure_path if failure_path is not None else (
            status_path.with_name("pc02-pending.json") if status_path is not None else None
        )
        self._pending = self._read_pending()

    def _read_pending(self) -> dict[str, int]:
        if self._failure_path is None:
            return {}
        try:
            pending = json.loads(self._failure_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        if not isinstance(pending, dict) or any(type(seq) is not int or seq < 0 for seq in pending.values()):
            raise PolicyError("PC02 정지 표식 파일 형식 오류")
        return pending

    def _save_pending(self, pending: dict[str, int]) -> None:
        if self._failure_path is not None:
            atomic_write(self._failure_path, json.dumps(pending).encode("utf-8"), durable=True)

    def _clear_pending(self, destinations: Collection[str]) -> None:
        remaining = {dest: seq for dest, seq in self._pending.items() if dest not in destinations}
        if remaining != self._pending:
            self._save_pending(remaining)
            self._pending = remaining

    def suspension_stats(self) -> dict:
        with self._lock:
            return {"pending": len(self._pending)}

    def current(self) -> PolicyBundle:
        with self._lock:
            self._refresh()
            if self._pending:
                overrides = {**self._current.status_overrides, **dict.fromkeys(self._pending, "suspended")}
                return replace(self._current, status_overrides=overrides)
            return self._current

    def _refresh(self) -> None:
        if self._watch is not None:
            self._bundle = self._watch.current()
        if self._status_path is None:
            self._current = self._bundle
            return
        try:
            st = self._status_path.stat()
            mtime = st.st_mtime_ns, st.st_size
        except FileNotFoundError:
            mtime = None
        if not self._status_loaded or self._current.bundle_hash != self._bundle.bundle_hash or mtime != self._mtime:
            applied: dict[str, dict] = {}
            status = effective_status(self._bundle, read_status(self._status_path), self._ring, self._mark, applied=applied)
            overrides = {d: s for d, s in status.items() if s != self._bundle.destinations[d].status}
            self._current = replace(self._bundle, status_overrides=overrides)
            resumed = {dest for dest, seq in self._pending.items()
                       if status.get(dest) == "active" and applied.get(dest, {}).get("seq", 0) > seq}
            try:
                self._clear_pending(resumed)
            except OSError:
                log.error("PC02 정지 표식을 지우지 못해 목적지 차단을 유지한다")
                self._status_loaded = False
                return
            self._mtime = mtime
            self._status_loaded = True

    def suspend_on_import(self, dest_id: str, code: str | None) -> None:
        """PC02: 반입 실패 직후 정지하고, 관제 이벤트는 이후에 보낸다."""
        if code not in SUSPEND_CODES or self._status_path is None:
            return
        with self._lock:
            try:
                policy = self.current()
            except (OSError, ValueError, PolicyError, RuntimeError):
                policy = self._bundle
            if (code not in policy.auto_rules.get("suspend_on", [])
                    or policy.status_of(dest_id) != "active" or dest_id in self._pending):
                return
            self._pending[dest_id] = self._mark.seq
            try:
                self._save_pending(self._pending)
            except OSError:
                log.error("PC02 정지 표식 쓰기 실패")
            try:
                entry = append_status_locked(self._status_path, dest_id=dest_id, status="suspended", reason_code=code,
                                             actor="core:PC02", policy_version=policy.policy_version)
                self._refresh()
                if (self._mark.seq, self._mark.hash) == (entry["seq"], hash_obj(entry)):
                    self._clear_pending({dest_id})
            except (OSError, ValueError, PolicyError, RuntimeError):
                log.error("PC02 정지 저장 실패, core 에서 목적지를 차단한다")

    def resolve(self, model: str) -> tuple[Destination | None, PolicyBundle, str | None]:
        """(목적지, 현재 정책, 거부 코드). 거부 코드는 승인 목록 밖·정지면 B-APV."""
        policy = self.current()
        dest = policy.destination_for(model)
        if dest is None or policy.status_of(dest.dest_id) != "active":
            return dest, policy, "B-APV"
        return dest, policy, None
