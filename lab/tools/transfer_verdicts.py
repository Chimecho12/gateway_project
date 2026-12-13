"""실습용 core 판정 관측기. 저장소를 열어 잠그거나 복구하지 않고 신규 봉인 행만 읽는다."""
import hashlib
import json
import os
import re
import select
import sys
import time

try:
    from backend.common.sealed import STORE_VERSION, SealedError, StoreKey, open_row
    from lab import config
except Exception:
    sys.exit(1)


def _ref(value):
    if value is not None and not (isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)):
        raise ValueError()
    return value


def project(record):
    checked = record["detail"].get("import") or {}
    send = next(s["result"] for s in record["stages"] if s["stage"] == "send")
    if (record["action"] not in ("PASS", "BLOCK", "HOLD") or record["dest_id"] not in (None, "ext-ai", "int-ai")
            or record["aggregate_grade"] not in (None, "O", "S", "C")
            or send not in ("pass", "block", "hold", "skipped", "unknown", "error", "not_reached")):
        raise ValueError()
    model = checked.get("model_id")
    if model not in ("mock-llm-1", "mock-llm-2", "gpt2", "distilgpt2", "gemma-3-270m-it"):
        model = None
    return {"kind": "verdict", "req": _ref(record["request_ref"]), "cert": _ref(record["cert_hash"]),
            "evidence": _ref(record["evidence_hash"]), "dest": record["dest_id"], "action": record["action"],
            "grade": record["aggregate_grade"], "ok": checked.get("ok") is True, "model": model, "send": send}


class Tail:
    """기준점은 봉인된 head. 쓰기 도중인 끝 행은 head가 바뀌고 줄이 완성된 뒤에만 연다."""

    def __init__(self, folder, key):
        self.folder, self.key = folder, key
        if not folder.is_dir():
            raise SealedError()
        self.active = folder / "audit.jsonl"
        # 초기 위치를 잡는 중 회전·추가가 일어나면 새 끝에서 다시 시작한다.
        for _ in range(20):
            self.seq, self.prev = self._head()
            self.segment = 1 + max((int(p.stem[6:]) for p in folder.glob("audit-??????.jsonl")
                                    if p.stem[6:].isdigit()), default=0)
            self.offset = 0
            try:
                with self.active.open("rb") as f:
                    size = f.seek(0, os.SEEK_END)
                    if size:
                        # fsync 후 head 교체 전인 짧은 구간도 과거 행으로 취급한다.
                        start = size
                        while start > 0:
                            end, start = start, max(0, start - 8192)
                            f.seek(start)
                            pos = f.read(end - start).rfind(b"\n", 0, size - start - 1)
                            if pos >= 0:
                                start += pos + 1
                                break
                        f.seek(start)
                        raw = f.read(size - start)
                        if not raw.endswith(b"\n") or json.loads(raw).get("seq") != self.seq:
                            time.sleep(0.05)
                            continue
                    self.offset = size
            except FileNotFoundError:
                pass
            if not self._rotated().exists() and self._head() == (self.seq, self.prev):
                return
        raise SealedError()

    def _rotated(self):
        return self.folder / f"audit-{self.segment:06d}.jsonl"

    def _head(self):
        try:
            head = json.loads((self.folder / ".audit.jsonl.head").read_bytes())
        except FileNotFoundError:
            return 0, "0" * 64
        if head.get("store_version") != STORE_VERSION:
            raise SealedError()
        open_row(self.key, "verdict-head", head)
        return head["seq"], head["prev"]

    def poll(self):
        target, digest = self._head()
        pending = []
        while self.seq < target:
            rotated = self._rotated()
            path = rotated if rotated.exists() else self.active
            try:
                f = path.open("rb")
            except FileNotFoundError:
                if path == self.active and rotated.exists():
                    continue
                raise
            with f:
                if path == self.active and rotated.exists():
                    continue
                f.seek(self.offset)
                while self.seq < target:
                    raw = f.readline(4 * 1024 * 1024)
                    if not raw and path == rotated:
                        self.segment += 1
                        self.offset = 0
                        break
                    if not raw.endswith(b"\n"):
                        raise SealedError()
                    row = json.loads(raw)
                    if (row.get("store_version") != STORE_VERSION or row["seq"] != self.seq + 1
                            or row["prev"] != self.prev):
                        raise SealedError()
                    pending.append(project(open_row(self.key, "verdict", row)))
                    self.prev = hashlib.sha256(self.prev.encode("ascii") + raw).hexdigest()
                    self.seq += 1
                    self.offset = f.tell()
        if self.seq != target or self.prev != digest:
            raise SealedError()
        return pending


def emit(event):
    print(json.dumps(event, separators=(",", ":")), flush=True)


def main():
    key_file = config.STATE_DIR / "keys" / config.STORE_KEY_FILE
    tail = Tail(config.AUDIT_DIR, StoreKey.from_record(json.loads(key_file.read_bytes())))
    emit({"kind": "ready"})
    ping = time.monotonic() + 5
    while True:
        if select.select([sys.stdin], [], [], 0.2)[0] and not os.read(sys.stdin.fileno(), 4096):
            return
        for event in tail.poll():
            emit(event)
        if time.monotonic() >= ping:
            emit({"kind": "ping"})
            ping = time.monotonic() + 5


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt):
        sys.exit(1)
