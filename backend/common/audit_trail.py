"""추가 전용 조작·조회 기록(AdminAuditTrail, FR-LOG-08, GOV-PRV-02).

관리 조작(정지·재개 요청·승인·거절, 정책 적재·서명, 핀 갱신, HMAC 키 교체)과 감사 조회·내보내기를 한 형식으로 남긴다.
행은 JSON Lines 한 줄이며 직전 행의 MAC 을 담아 사슬을 이룬다(w2 CRT-31).

  행 = {"trail_version": "1", "seq": n, "ts": 초, "kind": 종류, "actor_ref": 행위자 HMAC 참조값|null,
        "policy_version": 판|null, ...종류별 칸, "kid": 키 ID, "prev": 직전 행 MAC(첫 행은 0 64개), "mac": MAC}
  mac = HMAC-SHA256(기록 키, "n2sf-trail:1:" + JCS(mac 을 뺀 행))
        키 ID(kid)는 행마다 적는다(RFC 7515 kid 관례). 키를 바꾼 뒤에도 옛 키로 옛 행을 검증한다
  .<파일>.head = 마지막 seq·mac 과 그 MAC. 끝 행을 통째로 잘라 내도 드러난다(봉인 저장소의 마지막 위치 표식과 같은 방식)

이 모듈에는 덮어쓰기·삭제 경로가 없다. 사슬 검증이 실패하면 TrailError 로 닫고, 쓰기도 거부한다(실패 시 닫힘).
옛 행(trail_version 없는 JSON, 예: 승인 이력 approvals.jsonl 의 판 1 행)은 사슬 앞에 있을 때만 읽고 MAC 검증에서 뺀다.
원문, 탐지된 값, sub·단말 ID·request_id 원값, 토큰·열쇠는 넣지 않는다(FORBIDDEN_FIELDS 이름이 있으면 쓰기 거부).
"""
from __future__ import annotations

import base64
import hmac
import json
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable

from .canonical import canonical_json, hmac_hex
from .filelock import atomic_write

TRAIL_VERSION = "1"
GENESIS = "0" * 64
KEY_FILE = "audit_hmac.json"  # control/keys/, admin/keys/
MAX_FIELD_CHARS = 512
# 행 어디에도 있으면 안 되는 칸 이름(원문·식별자 원값·비밀). 화면의 RAW_FIELDS 와 같은 취지
FORBIDDEN_FIELDS = frozenset({
    "text", "texts", "content", "messages", "prompt", "body", "raw", "plaintext", "sub", "terminal_id", "user_id",
    "request_id", "token", "password", "key", "secret", "c_salt", "authorization",
})
RESERVED = frozenset({"trail_version", "seq", "ts", "kind", "kid", "prev", "mac"})


class TrailError(Exception):
    """사슬이 깨졌거나 기록 키가 맞지 않는다. 쓰기·읽기 모두 닫는다."""


@dataclass(frozen=True)
class TrailKey:
    kid: str
    key: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if len(self.key) < 32:
            raise ValueError("기록 키는 32바이트 이상이어야 한다")

    @classmethod
    def generate(cls, kid: str) -> "TrailKey":
        return cls(kid, os.urandom(32))

    @classmethod
    def from_record(cls, record: dict) -> "TrailKey":
        return cls(str(record["kid"]), base64.b64decode(record["key"], validate=True))

    def to_record(self) -> dict:
        return {"kid": self.kid, "alg": "HS256", "key": base64.b64encode(self.key).decode("ascii")}


def load_keys(path: Path) -> list[TrailKey]:
    """키 파일: {"kid", "key"} 하나 또는 {"active": kid, "keys": [{"kid","key"}, ...]}(교체 뒤 옛 키는 검증 전용)."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and "keys" in data:
        keys = [TrailKey.from_record(k) for k in data["keys"]]
        active = data.get("active")
        keys.sort(key=lambda k: k.kid != active)  # 쓰기 키가 맨 앞
        return keys
    return [TrailKey.from_record(data)]


def _check_fields(obj: object, depth: int = 0) -> None:
    if depth > 6:
        raise ValueError("기록 칸이 너무 깊다")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str) or k.lower() in FORBIDDEN_FIELDS:
                raise ValueError(f"기록에 쓸 수 없는 칸: {k}")
            _check_fields(v, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            _check_fields(v, depth + 1)
    elif isinstance(obj, str) and len(obj) > MAX_FIELD_CHARS:
        raise ValueError("기록 칸 값이 너무 길다")


class AuditTrail:
    """파일 하나의 추가 전용 사슬. 같은 파일에 쓰는 프로세스는 하나여야 한다(control, 또는 관리 PC 도구)."""

    def __init__(self, path: Path, keys: Iterable[TrailKey], *, clock: Callable[[], float] = time.time) -> None:
        self.path = path
        self._keys = list(keys)
        if not self._keys:
            raise ValueError("기록 키가 없다")
        self._by_kid = {k.kid: k for k in self._keys}
        self.clock = clock
        self._lock = threading.Lock()
        self._rows: list[dict] = []
        self._legacy: list[dict] = []
        self._seq, self._prev = 0, GENESIS
        self._broken: str | None = None
        self.reload()

    @property
    def writer(self) -> TrailKey:
        return self._keys[0]

    @property
    def head_path(self) -> Path:
        return self.path.with_name(f".{self.path.name}.head")

    def _mac(self, kid: str, row: dict) -> str:
        key = self._by_kid.get(kid)
        if key is None:
            raise TrailError("기록 키 ID 를 모른다")
        return hmac_hex(key.key, b"n2sf-trail:1:" + canonical_json(row))

    @staticmethod
    def _head_mac(key: TrailKey, seq: int, mac: str) -> str:
        return hmac_hex(key.key, f"n2sf-trail-head:1:{seq}:{mac}".encode("ascii"))

    # 읽기·검증 -------------------------------------------------------------------

    def reload(self) -> None:
        with self._lock:
            try:
                self._load()
                self._broken = None
            except TrailError as exc:
                self._broken = str(exc)
                raise

    def _load(self) -> None:
        rows: list[dict] = []
        legacy: list[dict] = []
        seq, prev = 0, GENESIS
        if self.path.exists():
            data = self.path.read_bytes()
            if data and not data.endswith(b"\n"):
                raise TrailError("기록 끝에 쓰다 끊긴 행이 있다")
            for raw in data.splitlines():
                if not raw.strip():
                    continue
                try:
                    row = json.loads(raw)
                except ValueError:
                    raise TrailError("기록 행의 형식 오류") from None
                if not isinstance(row, dict):
                    raise TrailError("기록 행의 형식 오류")
                if row.get("trail_version") != TRAIL_VERSION:
                    if rows:
                        raise TrailError("사슬 뒤의 이전 형식 행")
                    legacy.append(row)
                    continue
                unsigned = {k: v for k, v in row.items() if k != "mac"}
                if row.get("seq") != seq + 1 or row.get("prev") != prev:
                    raise TrailError("기록 행의 순서 또는 사슬 불일치")
                if not isinstance(row.get("mac"), str) or not hmac.compare_digest(self._mac(str(row.get("kid")), unsigned), row["mac"]):
                    raise TrailError("기록 행의 MAC 불일치(변조 또는 다른 키)")
                seq, prev = row["seq"], row["mac"]
                rows.append(row)
        head = self._read_head()
        if head is None:
            if rows:
                raise TrailError("기록 사슬의 마지막 표식 누락")
        elif head != (seq, prev):
            # 행을 쓰고 표식을 쓰기 전에 끊겼으면 표식이 한 행 앞이다. 그 경우만 표식을 다시 쓴다
            if rows and head == (seq - 1, rows[-1]["prev"]):
                self._write_head(seq, prev)
            else:
                raise TrailError("기록 사슬의 마지막 위치 불일치(끝 행 삭제 또는 교체)")
        self._rows, self._legacy, self._seq, self._prev = rows, legacy, seq, prev

    def _read_head(self) -> tuple[int, str] | None:
        try:
            head = json.loads(self.head_path.read_bytes())
        except FileNotFoundError:
            return None
        except ValueError:
            raise TrailError("기록 마지막 표식 형식 오류") from None
        if not isinstance(head, dict) or not isinstance(head.get("seq"), int) or not isinstance(head.get("mac"), str):
            raise TrailError("기록 마지막 표식 형식 오류")
        for key in self._keys:  # 키를 바꾼 직후에는 옛 키로 쓴 표식일 수 있다
            if hmac.compare_digest(self._head_mac(key, head["seq"], head["mac"]), str(head.get("head_mac"))):
                return head["seq"], head["mac"]
        raise TrailError("기록 마지막 표식의 MAC 불일치")

    def _write_head(self, seq: int, mac: str) -> None:
        data = json.dumps({"seq": seq, "mac": mac, "head_mac": self._head_mac(self.writer, seq, mac)}).encode("ascii")
        atomic_write(self.head_path, data, durable=True)

    def verify(self) -> dict:
        """파일을 처음부터 다시 검증한다. 요약만 돌려준다(행 값은 담지 않는다)."""
        try:
            self.reload()
        except TrailError as exc:
            return {"ok": False, "reason": str(exc), "rows": None, "legacy_rows": None, "head": None}
        with self._lock:
            return {"ok": True, "reason": None, "rows": self._seq, "legacy_rows": len(self._legacy), "head": self._prev}

    @property
    def broken(self) -> str | None:
        return self._broken

    def rows(self, *, kinds: Iterable[str] | None = None, limit: int | None = None, since: float | None = None) -> list[dict]:
        """오래된 것부터. kinds 를 주면 그 종류만, limit 를 주면 마지막 limit 건."""
        want = set(kinds) if kinds is not None else None
        with self._lock:
            out = [dict(r) for r in self._rows if (want is None or r["kind"] in want) and (since is None or r["ts"] >= since)]
        return out[-limit:] if limit else out

    def legacy_rows(self) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._legacy]

    def stats(self) -> dict:
        with self._lock:
            return {"trail_version": TRAIL_VERSION, "rows": self._seq, "legacy_rows": len(self._legacy), "head": self._prev,
                    "kid": self.writer.kid, "broken": self._broken}

    # 쓰기 ---------------------------------------------------------------------------

    def append(self, kind: str, *, actor_ref: str | None = None, policy_version: str | None = None, **fields) -> dict:
        if not kind or not isinstance(kind, str) or len(kind) > 64:
            raise ValueError("기록 종류 형식 오류")
        if RESERVED & set(fields):
            raise ValueError("예약된 칸 이름")
        _check_fields(fields)
        with self._lock:
            if self._broken is not None:
                raise TrailError(f"기록 사슬이 깨져 쓰지 않는다: {self._broken}")
            row = {"trail_version": TRAIL_VERSION, "seq": self._seq + 1, "ts": round(self.clock(), 3), "kind": kind,
                   "actor_ref": actor_ref, "policy_version": policy_version, **fields, "kid": self.writer.kid, "prev": self._prev}
            row["mac"] = self._mac(self.writer.kid, row)
            line = (json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
            self.path.parent.mkdir(parents=True, exist_ok=True)
            try:
                if not self.head_path.exists():
                    self._write_head(self._seq, self._prev)
                with self.path.open("ab") as f:
                    f.write(line)
                    f.flush()
                    os.fsync(f.fileno())
                self._write_head(row["seq"], row["mac"])
            except OSError:
                self._broken = "기록 파일 쓰기 실패"
                raise
            self._rows.append(row)
            self._seq, self._prev = row["seq"], row["mac"]
            return dict(row)


def open_trail(path: Path, key_file: Path, *, clock: Callable[[], float] = time.time) -> AuditTrail:
    return AuditTrail(path, load_keys(key_file), clock=clock)
