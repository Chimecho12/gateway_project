"""판정 기록(FR-LOG-03~06)과 확인서·등급 이력 보관.

요청마다 판정 기록 v3(verdict_record.schema.json) 한 건을 경계 VM 저장소(감사 위치, compose 의 S_STORE)에
JSON Lines 로 덧붙이고, 발급한 내부 확인서도 같은 곳에 둔다. 기록에는 요청 원문, 탐지된 값,
사용자 sub·단말 ID·요청 ID 원값을 넣지 않는다(HMAC 참조값·해시·코드·등급·규칙 ID 만).
외부용 확인서의 커밋먼트를 여는 c_salt(FR-CRT-05)는 내부 확인서 보관소의 별도 파일(commitment_salts.jsonl,
{cert_hash, c_salt})에만 둔다. 판정 기록·읽기 API·텔레메트리에는 넣지 않는다.
등급 이력 원장(grade_history.jsonl, FR-VER-09, N2SF-ORG1-2): 전달한 턴마다 반입 라벨 등급·세션 하한 전후·턴 참조값을
봉인해 남긴다(응답 원문·해시 없음, NFR-SEC-02). 하향 시도(세션 하한보다 낮은 갱신)도 event=downgrade_refused 로 남긴다.
판 1·2 판정 기록은 그대로 읽는다(판이 달라도 봉인 사슬은 저장소 판 3 하나다).
사후 표본 감사(FR-LOG-09, FR-DPL·DPC): 감사 결과 첨부(audit_results.jsonl, 봉인 종류 audit-result)와 감사 대장
(dp_ledger.jsonl, 봉인 종류 dp-ledger)을 같은 사슬 규칙으로 덧붙인다. 둘 다 해시·코드·상태·참조값만 담고 표본 원문·토큰 열은
담지 않는다(표본 자체는 사슬 밖 표본 저장소 backend.audit.store). 판정 기록 행은 바꾸지 않고, 읽기 API 가 audit 칸에 최근 첨부를 붙인다.
증적 집계(evidence, FR-LOG-07): 색인만으로 통제 ID 별 건수·처리별 건수·최근 사례·기록 위치(조각 파일과 위치)를 만든다.

저장 형식(저장소 판 3)
  - 파일 종류별로 순번과 직전까지의 해시를 봉인하고, 마지막 위치를 별도로 봉인한다.
    기동 시 모든 조각을 검증한다. 판 1·2는 읽고 다음 쓰기부터 판 3 사슬에 포함한다.
  - 파일이 ROTATE_BYTES 를 넘으면 audit-000001.jsonl 처럼 번호를 붙여 넘기고 새 audit.jsonl 에 이어 쓴다.
  - 기동 때 한 번 모든 조각을 읽어 메모리 색인(시각·참조값·처리·코드·목적지·경로·파일·위치)을 만든다.
    읽기 API(core GET /v1/verdicts, /v1/verdicts/{request_ref})는 색인으로 고른 줄만 위치로 읽어 연다.
"""
from __future__ import annotations

import json
import math
import os
import re
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path

from backend.common.canonical import hash_obj, sha256_hex
from backend.common.codes import control_of
from backend.common.filelock import (
    FileLockBusy,
    FileLockPlatformError,
    atomic_write,
    close_exclusive_directory_lock,
    open_exclusive_directory_lock,
    sync_directory,
)
from backend.common.schema import check as schema_check
from backend.common.sealed import STORE_VERSION, SealedError, StoreKey, open_row, seal

VERDICTS_FILE = "audit.jsonl"  # 이전 판과 같은 활성 파일 이름(가이드의 감사 기록 확인 명령 호환)
CERTIFICATES_FILE = "certificates.jsonl"
COMMITMENT_SALTS_FILE = "commitment_salts.jsonl"
GRADES_FILE = "grade_history.jsonl"
AUDIT_RESULTS_FILE = "audit_results.jsonl"  # 사후 표본 감사 결과 첨부(FR-LOG-09)
DP_LEDGER_FILE = "dp_ledger.jsonl"  # 사후 표본 감사 대장(상태·해시만, FR-DPL-02)
AUDIT_ATTACH_KEYS = frozenset({"request_ref", "sample_id", "dp_reg_id", "dest_id", "code", "trust_mode", "proof_sha256", "vk_sha256",
                               "verify_exit", "prove_sec", "verify_sec", "first_divergence", "match_len", "baseline_id", "aggregate",
                               "aux_check", "attached_at", "result_sha256"})
DP_LEDGER_KEYS = frozenset({"ts", "event", "sample_id", "request_ref", "dest_id", "dp_reg_id", "reason", "code", "bundle_sha256",
                            "result_sha256", "proposal_id", "proposal", "expires_at", "window", "policy_version"})
KINDS = {VERDICTS_FILE: "verdict", CERTIFICATES_FILE: "certificate", COMMITMENT_SALTS_FILE: "commitment-salt", GRADES_FILE: "grade-history",
         AUDIT_RESULTS_FILE: "audit-result", DP_LEDGER_FILE: "dp-ledger"}
LABEL_CONTROL = "N2SF-ORG1-1"  # 반입 라벨(요청 등급 상속)
LEDGER_CONTROL = "N2SF-ORG1-2"  # 응답 반입 이력(등급 이력 원장)
MAX_RECENT = 20
MAX_LIST = 200
ROTATE_BYTES = 4 * 1024 * 1024
RECHECK_SECONDS = 5.0
GENESIS = "0" * 64
_opening_reads = ThreadPoolExecutor(max_workers=1, thread_name_prefix="sealed-opening")


@dataclass(frozen=True)
class RowLocation:
    segment: int
    offset: int
    length: int
    digest: str


@dataclass(frozen=True)
class IndexEntry:
    ts: float
    request_ref: str | None
    action: str
    codes: tuple[str, ...]
    dest_id: str | None
    path_mode: str | None
    location: RowLocation | None
    labeled: bool = False  # 반입 라벨을 붙여 전달한 기록(판 3)
    defaults_used: tuple[str, ...] = ()  # 기관이 정하지 않은 범위표 칸(status default)을 쓴 판정의 "항목@대상"(FR-OPS-08)
    scope_version: str | None = None
    terminal_ref: str | None = None  # 단말 참조값(HMAC). 격리 제안 계수(FR-ICN-04)에만 쓴다

    def matches(self, action: str | None, code: str | None, dest_id: str | None, path_mode: str | None, since: float | None) -> bool:
        return not ((action and self.action != action) or (code and code not in self.codes) or (dest_id and self.dest_id != dest_id)
                    or (path_mode and self.path_mode != path_mode) or (since is not None and self.ts < since))


def _entry(record: dict, location: RowLocation | None = None) -> IndexEntry:
    return IndexEntry(float(record["ts"]), record.get("request_ref"), record["action"], tuple(record.get("codes", [])),
                      record.get("dest_id"), record.get("path_mode"), location, isinstance(record.get("response_label"), dict),
                      tuple(str(c)[:64] for c in (record.get("defaults_used") or ())[:64]), record.get("scope_version"),
                      record.get("terminal_ref") if isinstance(record.get("terminal_ref"), str) else None)


class VerdictStoreLockError(SealedError):
    """봉인 저장소의 배타 잠금을 잡을 수 없다."""


class VerdictStore:
    def __init__(self, directory: Path | None = None, key: StoreKey | None = None, keep_in_memory: int = 1000,
                 rotate_bytes: int = ROTATE_BYTES, *, repair_tail: bool = False, recheck_seconds: float = RECHECK_SECONDS,
                 lock_wait_seconds: float = 0) -> None:
        if directory is not None and key is None:
            raise ValueError("디스크 저장소에는 저장소 열쇠가 필요하다(keys/store_key.json)")
        if not math.isfinite(recheck_seconds) or recheck_seconds <= 0:
            raise ValueError("저장소 재검증 간격은 유한한 양수여야 한다")
        if not math.isfinite(lock_wait_seconds) or lock_wait_seconds < 0:
            raise ValueError("저장소 잠금 대기 시간은 유한한 0 이상이어야 한다")
        self._dir = directory
        self._key = key
        self._rotate = rotate_bytes
        self._lock = threading.Lock()
        self._memory: deque[dict] = deque(maxlen=keep_in_memory)
        self._certs: deque[dict] = deque(maxlen=keep_in_memory)
        self._grades: list[float] = []  # 등급 이력 행의 시각(증적 집계용, 값은 봉인 파일에만)
        self._grade_memory: deque[dict] = deque(maxlen=keep_in_memory)
        self._audits: dict[str, dict] = {}  # request_ref → 최근 감사 첨부(작은 요약 행, 원문 없음)
        self._audit_rows: list[dict] = []
        self._dp_rows: list[dict] = []  # 감사 대장(상태·해시만)
        self._index: list[IndexEntry] = []
        self._by_ref: dict[str, IndexEntry] = {}
        self._heads = {name: (0, GENESIS) for name in KINDS}
        self._active_numbers = dict.fromkeys(KINDS, 1)
        self._pending: dict[str, tuple[RowLocation, RowLocation] | tuple[dict, str]] = {}
        self._failed_write: str | None = None
        self._recheck_seconds = recheck_seconds
        self._retry_after = 0.0
        self._directory_lock = None
        if directory is not None:
            directory.mkdir(parents=True, exist_ok=True)
            self._acquire_directory_lock(directory / ".verdict-store.lock", lock_wait_seconds)
            try:
                if repair_tail:
                    self._repair_tails()
                for name in KINDS:
                    self._reload(name)
            except BaseException:
                self.close()
                raise

    def _acquire_directory_lock(self, lock_dir: Path, wait_seconds: float) -> None:
        deadline = time.monotonic() + wait_seconds
        while True:
            try:
                self._directory_lock = open_exclusive_directory_lock(lock_dir)
                return
            except FileLockBusy:
                remaining = deadline - time.monotonic()
                if remaining > 0:
                    time.sleep(min(0.1, remaining))
                    if time.monotonic() < deadline:
                        continue
                raise VerdictStoreLockError("봉인 저장소가 사용 중이다. core 또는 복구 도구를 먼저 종료한다") from None
            except FileLockPlatformError:
                raise VerdictStoreLockError(
                    "봉인 저장소의 잠금 환경이 다르다. core를 끄고 감사 폴더를 백업한 뒤 "
                    ".verdict-store.lock 폴더를 옮기고(삭제하지 않는다) core와 같은 환경에서 다시 연다"
                ) from None

    def __enter__(self) -> VerdictStore:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        with self._lock:
            handle = self._directory_lock
            if handle is not None:
                self._directory_lock = None
                close_exclusive_directory_lock(handle)

    def _require_open(self) -> None:
        if self._directory_lock is None:
            raise SealedError("봉인 저장소가 닫혀 있다")

    def _repair_tails(self) -> None:
        cuts: list[tuple[Path, int]] = []
        for name in KINDS:
            for obj, location in self._scan(name, cuts=cuts):
                if name == VERDICTS_FILE:
                    _entry(obj, location)
        for path, offset in cuts:
            with path.open("rb+") as f:
                f.truncate(offset)
                os.fsync(f.fileno())

    def _reload(self, name: str, *, recover: bool = True) -> None:
        if name == VERDICTS_FILE:
            rows = [_entry(obj, location) for obj, location in self._scan(name, recover=recover)]
            self._index = rows
            self._by_ref = {entry.request_ref: entry for entry in rows if entry.request_ref}
        elif name == GRADES_FILE:
            self._grades = [float(obj.get("ts", 0)) for obj, _ in self._scan(name, recover=recover)]
        elif name == AUDIT_RESULTS_FILE:
            self._audit_rows = [obj for obj, _ in self._scan(name, recover=recover)]
            self._audits = {r["request_ref"]: r for r in self._audit_rows if r.get("request_ref")}
        elif name == DP_LEDGER_FILE:
            self._dp_rows = [obj for obj, _ in self._scan(name, recover=recover)]
        else:
            for _ in self._scan(name, recover=recover):
                pass

    def _reload_failed_write(self, name: str, *, recover: bool) -> None:
        try:
            self._reload(name, recover=recover)
        finally:
            self._retry_after = time.monotonic() + self._recheck_seconds

    def recheck_write_failure(self) -> None:
        """건강 확인에서는 디스크를 바꾸지 않고 실패한 사슬을 재검증한다."""
        with self._lock:
            name = self._failed_write
            if name is None or time.monotonic() < self._retry_after:
                return
            try:
                self._reload_failed_write(name, recover=False)
            except (OSError, SealedError):
                return
            self._failed_write = None

    # 조각 파일 -----------------------------------------------------------------

    def _segments(self, name: str) -> list[Path]:
        assert self._dir is not None
        self._require_open()
        stem = name[: -len(".jsonl")]
        pattern = re.compile(rf"^{re.escape(stem)}-(\d{{6}})\.jsonl$")
        rotated = sorted((p for p in self._dir.iterdir() if pattern.match(p.name)), key=lambda p: p.name)
        active = self._dir / name
        return rotated + ([active] if active.exists() else [])

    def _rotate_if_needed(self, name: str) -> None:
        assert self._dir is not None
        active = self._dir / name
        if not active.exists() or active.stat().st_size < self._rotate:
            return
        active.rename(self._rotated(name, self._active_numbers[name]))
        sync_directory(self._dir)
        self._active_numbers[name] += 1

    def _rotated(self, name: str, segment: int) -> Path:
        assert self._dir is not None
        return self._dir / f"{Path(name).stem}-{segment:06d}.jsonl"

    def _head(self, name: str) -> Path:
        assert self._dir is not None
        return self._dir / f".{name}.head"

    def _write_head(self, name: str, count: int, digest: str) -> None:
        head = seal(self._key, f"{KINDS[name]}-head", {}, seq=count, prev=digest)
        atomic_write(self._head(name), json.dumps(head).encode("utf-8"), durable=True)

    def _append(self, name: str, obj: dict) -> RowLocation | None:
        if self._dir is None:
            return None
        self._require_open()
        assert self._key is not None
        if self._failed_write is not None:
            if time.monotonic() < self._retry_after:
                raise SealedError("봉인 저장소 쓰기 실패 후 재검증 대기 중이다")
            self._reload_failed_write(self._failed_write, recover=True)
        count, prev = self._heads[name]
        row = seal(self._key, KINDS[name], obj, seq=count + 1, prev=prev)
        line = (json.dumps(row, separators=(",", ":")) + "\n").encode("utf-8")
        digest = sha256_hex(prev.encode("ascii") + line)
        try:
            if not self._head(name).exists():
                self._write_head(name, count, prev)
            self._rotate_if_needed(name)
            with (self._dir / name).open("ab") as f:
                offset = f.tell()
                f.write(line)
                f.flush()
                os.fsync(f.fileno())
            self._write_head(name, count + 1, digest)
        except OSError:
            self._failed_write = name
            self._retry_after = time.monotonic() + self._recheck_seconds
            raise
        self._failed_write = None
        self._heads[name] = count + 1, digest
        return RowLocation(self._active_numbers[name], offset, len(line), sha256_hex(line))

    def _scan(self, name: str, *, recover: bool = False, cuts: list[tuple[Path, int]] | None = None):
        count, prev = 0, GENESIS
        checkpoint = self._read_head(name)
        previous = None
        chained = False
        partial = None
        last_path = None
        segments = self._segments(name)
        rotated = [int(p.stem.rsplit("-", 1)[1]) for p in segments if p.name != name]
        active = rotated[-1] + 1 if rotated else 1
        if rotated != list(range(1, active)):
            raise SealedError("저장소 조각 번호 누락")
        for path in segments:
            segment = active if path.name == name else int(path.stem.rsplit("-", 1)[1])
            offset = 0
            with path.open("rb") as f:
                for raw in f:
                    if not raw.endswith(b"\n"):
                        if cuts is None or path.name != name:
                            raise SealedError("저장소에 쓰다 끊긴 행이 있다")
                        partial = path, offset
                        break
                    try:
                        row = json.loads(raw)
                    except (UnicodeError, ValueError):
                        raise SealedError("저장소 행의 형식 오류") from None
                    if not isinstance(row, dict):
                        raise SealedError("저장소 행의 형식 오류")
                    count += 1
                    current_format = row.get("store_version") == STORE_VERSION
                    if current_format:
                        chained = True
                        if row.get("seq") != count or row.get("prev") != prev:
                            raise SealedError("저장소 행의 순서 또는 사슬 해시 불일치")
                    elif chained:
                        raise SealedError("사슬 뒤의 이전 형식 행")
                    previous = (count - 1, prev) if current_format else None
                    prev = sha256_hex(prev.encode("ascii") + raw)
                    last_path = path
                    yield open_row(self._key, KINDS[name], row), RowLocation(segment, offset, len(raw), sha256_hex(raw))
                    offset += len(raw)
        if checkpoint is None:
            if chained or partial is not None:
                raise SealedError("저장소 사슬의 마지막 표식 누락")
        elif checkpoint != (count, prev):
            if checkpoint != previous or partial is not None or not (recover or cuts is not None):
                raise SealedError("저장소 사슬의 마지막 위치 불일치")
            if recover:
                with last_path.open("rb+") as f:
                    os.fsync(f.fileno())
                self._write_head(name, count, prev)
        if partial is not None:
            cuts.append(partial)
        self._heads[name] = count, prev
        self._active_numbers[name] = active

    def _read_head(self, name: str) -> tuple[int, str] | None:
        try:
            head = json.loads(self._head(name).read_bytes())
        except FileNotFoundError:
            return None
        except (UnicodeError, ValueError):
            raise SealedError("저장소 사슬의 마지막 표식 형식 오류") from None
        if not isinstance(head, dict) or head.get("store_version") != STORE_VERSION:
            raise SealedError("저장소 사슬의 마지막 표식 형식 오류")
        open_row(self._key, f"{KINDS[name]}-head", head)
        return head["seq"], head["prev"]

    def _read(self, name: str, location: RowLocation) -> dict:
        assert self._dir is not None
        self._require_open()
        path = self._dir / name if location.segment == self._active_numbers[name] else self._rotated(name, location.segment)
        with path.open("rb") as f:
            f.seek(location.offset)
            raw = f.read(location.length)
        if sha256_hex(raw) != location.digest:
            raise SealedError("색인 위치에서 읽은 행의 해시 불일치")
        return open_row(self._key, KINDS[name], json.loads(raw))

    def _read_verdict(self, entry: IndexEntry) -> dict:
        assert entry.location is not None
        return self._read(VERDICTS_FILE, entry.location)

    def _index_record(self, obj: dict, location: RowLocation) -> None:
        entry = _entry(obj, location)
        self._index.append(entry)
        if entry.request_ref:
            self._by_ref[entry.request_ref] = entry

    # 쓰기 ---------------------------------------------------------------------

    def append(self, record: dict) -> None:
        schema_check("verdict_record", record)
        with self._lock:
            if self._dir is None:
                self._memory.append(record)
                return
            where = self._append(VERDICTS_FILE, record)
            assert where is not None
            self._index_record(record, where)

    def append_grade(self, row: dict) -> None:
        """등급 이력 원장 한 행(원문 없음). 실패하면 예외(호출자는 전달하지 않는다)."""
        allowed = {"ts", "event", "turn_ref", "session_ref", "request_ref", "grade", "floor_before", "floor_after", "policy_version", "ref_kid"}
        if set(row) - allowed:
            raise ValueError("등급 이력에 둘 수 없는 칸")
        with self._lock:
            if self._dir is None:
                self._grade_memory.append(dict(row))
                self._grades.append(float(row["ts"]))
                return
            self._append(GRADES_FILE, row)
            self._grades.append(float(row["ts"]))

    def append_audit(self, row: dict) -> None:
        """감사 결과 첨부 한 행(FR-LOG-09). 정한 칸만 받는다(원문·토큰 열 없음). 실패하면 예외."""
        if set(row) - AUDIT_ATTACH_KEYS or not isinstance(row.get("request_ref"), str):
            raise ValueError("감사 첨부에 둘 수 없는 칸")
        with self._lock:
            self._append(AUDIT_RESULTS_FILE, row)
            self._audit_rows.append(dict(row))
            self._audits[row["request_ref"]] = dict(row)

    def audit_of(self, request_ref: str) -> dict | None:
        with self._lock:
            row = self._audits.get(request_ref)
            return dict(row) if row else None

    def audit_rows(self, limit: int | None = None) -> list[dict]:
        with self._lock:
            rows = [dict(r) for r in self._audit_rows]
        return rows[-limit:] if limit else rows

    def append_dp(self, row: dict) -> None:
        """감사 대장 한 행(상태·해시·참조값만, FR-DPL-02). 정한 칸만 받는다."""
        if set(row) - DP_LEDGER_KEYS or not isinstance(row.get("event"), str):
            raise ValueError("감사 대장에 둘 수 없는 칸")
        with self._lock:
            self._append(DP_LEDGER_FILE, row)
            self._dp_rows.append(dict(row))

    def dp_rows(self, *, events: tuple[str, ...] | None = None, limit: int | None = None) -> list[dict]:
        with self._lock:
            rows = [dict(r) for r in self._dp_rows if events is None or r.get("event") in events]
        return rows[-limit:] if limit else rows

    def store_certificate(self, cert: dict, c_salt_hex: str | None = None, *, pending: bool = False) -> None:
        with self._lock:
            cert_row = self._append(CERTIFICATES_FILE, cert)
            self._certs.append(cert)
            if c_salt_hex is not None:
                cert_hash = hash_obj(cert)
                salt_row = self._append(COMMITMENT_SALTS_FILE, {"cert_hash": cert_hash, "c_salt": c_salt_hex})
                if pending:
                    self._pending[cert_hash] = (cert_row, salt_row) if cert_row and salt_row else (deepcopy(cert), c_salt_hex)

    def commitment_opening(self, cert_hash: str) -> tuple[dict | None, str | None]:
        with self._lock:
            rows = self._pending.get(cert_hash)
            if rows is None:
                return None, None
            cert, salt = rows
            if isinstance(cert, dict):
                return cert, salt
            try:
                # 두 봉인 행은 독립적으로 읽는다. 조각 회전 전에 두 읽기가 모두 끝나야 한다.
                salt_read = _opening_reads.submit(self._read, COMMITMENT_SALTS_FILE, salt)
                try:
                    cert = self._read(CERTIFICATES_FILE, cert)
                finally:
                    salt = salt_read.result()
                if hash_obj(cert) == cert_hash == salt.get("cert_hash"):
                    return cert, salt["c_salt"]
            except (SealedError, OSError, ValueError, KeyError, TypeError):
                pass
            return None, None

    def release_opening(self, cert_hash: str) -> None:
        with self._lock:
            self._pending.pop(cert_hash, None)

    # 읽기 ---------------------------------------------------------------------

    def query(
        self,
        *,
        limit: int = 50,
        action: str | None = None,
        code: str | None = None,
        dest_id: str | None = None,
        path_mode: str | None = None,
        since: float | None = None,
    ) -> list[dict]:
        """최신 순. 조건은 모두 같음 비교(code 는 codes 에 포함). 디스크 저장소는 색인으로 고른 줄만 읽는다."""
        want = max(1, min(limit, MAX_LIST))
        if self._dir is None:
            with self._lock:
                rows = list(self._memory)
            out = [r for r in reversed(rows) if _entry(r).matches(action, code, dest_id, path_mode, since)]
            return out[:want]
        with self._lock:
            picked: list[IndexEntry] = []
            for e in reversed(self._index):
                if e.matches(action, code, dest_id, path_mode, since):
                    picked.append(e)
                    if len(picked) >= want:
                        break
            return [self._read_verdict(e) for e in picked]

    def get(self, request_ref: str) -> dict | None:
        if self._dir is None:
            with self._lock:
                return next((r for r in reversed(self._memory) if r["request_ref"] == request_ref), None)
        with self._lock:
            entry = self._by_ref.get(request_ref)
            return self._read_verdict(entry) if entry else None

    def scope_usage(self, *, since: float | None = None, until: float | None = None) -> dict:
        """범위표 기본값 칸으로 판정된 건수(FR-OPS-08). 색인만 쓴다: 기록 수, 기본값을 하나라도 쓴 기록 수, 칸("항목@대상")별 건수,
        범위표 판별 건수."""
        with self._lock:
            entries = list(self._index) if self._dir is not None else [_entry(r) for r in self._memory]
        picked = [e for e in entries if (since is None or e.ts >= since) and (until is None or e.ts < until)]
        by_cell: dict[str, int] = {}
        by_version: dict[str, int] = {}
        with_defaults = 0
        for e in picked:
            if e.defaults_used:
                with_defaults += 1
            for cell in set(e.defaults_used):
                by_cell[cell] = by_cell.get(cell, 0) + 1
            version = e.scope_version or "-"
            by_version[version] = by_version.get(version, 0) + 1
        return {"records": len(picked), "with_defaults": with_defaults, "by_cell": dict(sorted(by_cell.items())),
                "by_scope_version": dict(sorted(by_version.items())), "since": since, "until": until}

    def terminal_incidents(self, *, since: float | None = None, codes: tuple[str, ...] = ("B-RSK", "D-COV", "B-AUT")) -> dict:
        """단말별 격리 제안 대상 판정 건수(IsolationAdvisor, FR-ICN-04). 색인만 쓴다. 단말은 참조값(HMAC)으로만 돌려준다."""
        want = set(codes)
        with self._lock:
            entries = list(self._index) if self._dir is not None else [_entry(r) for r in self._memory]
        counts: dict[str, list] = {}
        for e in entries:
            if e.terminal_ref and (since is None or e.ts >= since) and want.intersection(e.codes):
                row = counts.setdefault(e.terminal_ref, [0, 0.0])
                row[0] += 1
                row[1] = max(row[1], e.ts)
        rows = [{"terminal_ref": ref, "count": n, "last_at": round(at, 3)} for ref, (n, at) in sorted(counts.items())]
        return {"since": since, "codes": sorted(want), "terminals": rows}

    def evidence(self, *, since: float | None = None, until: float | None = None, recent: int = 5) -> dict:
        """통제 ID 별 판정 건수·처리별 건수·코드별 건수·최근 사례·기록 위치(FR-LOG-07). 색인만 쓰고 봉인 행은 열지 않는다.

        한 기록이 같은 통제 ID 의 코드를 여럿 가져도 그 통제에는 한 건으로 센다. PASS 만 있는 기록은 통제 '-' 로 센다.
        N2SF-ORG1-1 은 반입 라벨을 붙여 전달한 기록, N2SF-ORG1-2 는 등급 이력 원장 행으로 센다."""
        want = max(0, min(recent, MAX_RECENT))
        with self._lock:
            entries = list(self._index) if self._dir is not None else [_entry(r) for r in self._memory]
            grades = [t for t in self._grades if (since is None or t >= since) and (until is None or t < until)]
            segments = self._segment_names() if self._dir is not None else []
            active = self._active_numbers[VERDICTS_FILE]
        picked = [e for e in entries if (since is None or e.ts >= since) and (until is None or e.ts < until)]
        controls: dict[str, dict] = {}

        def bucket(control_id: str) -> dict:
            return controls.setdefault(control_id, {"control_id": control_id, "count": 0, "by_action": {}, "by_code": {}, "recent": []})

        for e in picked:
            ids: dict[str, list[str]] = {}
            for code in e.codes:
                ids.setdefault(control_of(code), []).append(code)
            if e.labeled:
                ids.setdefault(LABEL_CONTROL, [])
            for control_id, codes in ids.items():
                b = bucket(control_id)
                b["count"] += 1
                b["by_action"][e.action] = b["by_action"].get(e.action, 0) + 1
                for code in codes:
                    b["by_code"][code] = b["by_code"].get(code, 0) + 1
                b["recent"].append(e)
        for b in controls.values():
            b["recent"] = [self._case(e, active) for e in sorted(b["recent"], key=lambda e: e.ts, reverse=True)[:want]]
        ledger = bucket(LEDGER_CONTROL)
        ledger["count"] = len(grades)
        ledger["by_action"] = {"PASS": len(grades)} if grades else {}
        ledger["location"] = GRADES_FILE
        return {"records": len(picked), "since": since, "until": until, "controls": sorted(controls.values(), key=lambda b: b["control_id"]),
                "location": {"store": "core 판정 기록 봉인 저장소(감사 위치 S_STORE)", "verdicts": VERDICTS_FILE, "grade_history": GRADES_FILE,
                             "segments": segments}}

    @staticmethod
    def _case(e: IndexEntry, active: int) -> dict:
        where = None
        if e.location is not None:
            name = VERDICTS_FILE if e.location.segment == active else f"{Path(VERDICTS_FILE).stem}-{e.location.segment:06d}.jsonl"
            where = f"{name}@{e.location.offset}"
        return {"request_ref": e.request_ref, "ts": e.ts, "action": e.action, "codes": list(e.codes), "location": where}

    def _segment_names(self) -> list[str]:
        try:
            return [p.name for p in self._segments(VERDICTS_FILE)]
        except (OSError, SealedError):
            return []

    def rows(self, name: str) -> list[dict]:
        """보관 파일 하나(조각 포함)를 모두 열어 돌려준다. 감사 도구·시험용(읽기 API 는 쓰지 않는다)."""
        if self._dir is None:
            if name == GRADES_FILE:
                return list(self._grade_memory)
            return list(self._memory) if name == VERDICTS_FILE else list(self._certs) if name == CERTIFICATES_FILE else []
        with self._lock:
            return [obj for obj, _ in self._scan(name)]

    def certificates(self) -> list[dict]:
        return list(self._certs)

    def stats(self) -> dict:
        try:
            segments = len(self._segments(VERDICTS_FILE)) if self._dir else 0
        except (OSError, SealedError):
            segments = None
        return {"indexed": len(self._index), "segments": segments,
                "sealed": STORE_VERSION if self._key else None, "write_failed": self.write_failed}

    @property
    def write_failed(self) -> bool:
        return self._failed_write is not None
