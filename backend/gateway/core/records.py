"""판정 기록(FR-LOG-03~06)과 확인서 보관.

요청마다 판정 기록 v2(verdict_record.schema.json) 한 건을 경계 VM 저장소(감사 위치, compose 의 S_STORE)에
JSON Lines 로 덧붙이고, 발급한 내부 확인서도 같은 곳에 둔다. 기록에는 요청 원문, 탐지된 값,
사용자 sub·단말 ID·요청 ID 원값을 넣지 않는다(HMAC 참조값·해시·코드·등급·규칙 ID 만).
외부용 확인서의 커밋먼트를 여는 c_salt(FR-CRT-05)는 내부 확인서 보관소의 별도 파일(commitment_salts.jsonl,
{cert_hash, c_salt})에만 둔다. 판정 기록·읽기 API·텔레메트리에는 넣지 않는다.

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
KINDS = {VERDICTS_FILE: "verdict", CERTIFICATES_FILE: "certificate", COMMITMENT_SALTS_FILE: "commitment-salt"}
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

    def matches(self, action: str | None, code: str | None, dest_id: str | None, path_mode: str | None, since: float | None) -> bool:
        return not ((action and self.action != action) or (code and code not in self.codes) or (dest_id and self.dest_id != dest_id)
                    or (path_mode and self.path_mode != path_mode) or (since is not None and self.ts < since))


def _entry(record: dict, location: RowLocation | None = None) -> IndexEntry:
    return IndexEntry(float(record["ts"]), record.get("request_ref"), record["action"], tuple(record.get("codes", [])),
                      record.get("dest_id"), record.get("path_mode"), location)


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

    def rows(self, name: str) -> list[dict]:
        """보관 파일 하나(조각 포함)를 모두 열어 돌려준다. 감사 도구·시험용(읽기 API 는 쓰지 않는다)."""
        if self._dir is None:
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
