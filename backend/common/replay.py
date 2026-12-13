"""재전송 장부(R2-L1, R1-L1). 텔레메트리 서명, 반입 판정 nonce, 노드 nonce, core→egress 봉투 nonce 가 같은 장부를 쓴다.

값(nonce·서명)마다 만료 시각을 두고 한 번만 받는다. 만료가 지난 값은 어차피 신선도 검사에서 거부되므로 지운다.
재시작에도 같은 값을 다시 받지 않도록 두 방식 중 하나를 쓴다.
  - 파일 장부(path): 받은 값을 잠금 아래 한 줄씩 덧붙이고, 기동 때 다시 읽는다. 줄이 많아지면 살아 있는 값만
    임시 파일에 써서 원자적으로 바꿔 넣는다. 덧붙이기에 실패하면 받지 않는다(실패 시 닫힘).
  - 재시작 울타리(not_before): 파일이 없으면 기동 시각보다 앞선 시각(at: 발급·전송 시각)의 값은 받지 않는다.
    재시작 전에 받았을 수 있기 때문이다. 정상 발행자는 새 시각으로 다시 서명해 보내면 된다.
둘 다 주지 않으면 메모리 장부다(한 프로세스 안 시험용).
"""
from __future__ import annotations

import json
import math
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Callable

from .filelock import atomic_write, locked

MAX_ENTRIES = 100_000


class ReplayLedger:
    def __init__(self, path: Path | None = None, *, not_before: float | None = None, clock: Callable[[], float] = time.time,
                 max_entries: int = MAX_ENTRIES) -> None:
        self.path = path
        self.not_before = not_before if path is None else None
        self._clock = clock
        self._max = max_entries
        self._seen: OrderedDict[str, float] = OrderedDict()
        self._lines = 0
        self._lock = threading.Lock()
        self.refused = {"replay": 0, "fence": 0, "full": 0, "io": 0}
        if path is not None:
            self._load()

    def _load(self) -> None:
        assert self.path is not None
        if not self.path.exists():
            return
        now = self._clock()
        for line in self.path.read_text(encoding="utf-8").splitlines():
            try:
                row = json.loads(line)
                value, expires = str(row["v"]), float(row["e"])
            except (ValueError, KeyError, TypeError):
                continue  # 끝이 잘린 줄(쓰는 중 중단)은 건너뛴다
            self._lines += 1
            if expires >= now:
                self._seen[value] = max(expires, self._seen.get(value, expires))

    def _prune(self, now: float) -> None:
        for value in [v for v, exp in self._seen.items() if exp < now]:
            del self._seen[value]

    def consume(self, value: str, *, at: float, expires_at: float) -> bool:
        """처음 보는 값이면 기록하고 True. 재사용·울타리 앞·장부 가득 참·기록 실패면 False."""
        with self._lock:
            now = self._clock()
            if self.not_before is not None and at < self.not_before:
                self.refused["fence"] += 1
                return False
            self._prune(now)
            if value in self._seen:
                self.refused["replay"] += 1
                return False
            if len(self._seen) >= self._max:
                self.refused["full"] += 1
                return False
            if self.path is not None and not self._append(value, expires_at):
                self.refused["io"] += 1
                return False
            self._seen[value] = expires_at
            return True

    def _append(self, value: str, expires_at: float) -> bool:
        assert self.path is not None
        line = json.dumps({"v": value, "e": round(expires_at, 3)}, separators=(",", ":")) + "\n"
        try:
            with locked(self.path) as lock:
                with self.path.open("a", encoding="utf-8", newline="\n") as f:
                    f.write(line)
                self._lines += 1
                if self._lines > max(1024, 2 * (len(self._seen) + 1)):
                    live = [(v, e) for v, e in self._seen.items()] + [(value, expires_at)]
                    data = "".join(json.dumps({"v": v, "e": round(e, 3)}, separators=(",", ":")) + "\n" for v, e in live)
                    atomic_write(self.path, data.encode("utf-8"), still_held=lock.still_held)
                    self._lines = len(live)
        except (OSError, RuntimeError, TimeoutError):
            return False
        return True

    def __contains__(self, value: str) -> bool:
        with self._lock:
            self._prune(self._clock())
            return value in self._seen

    def __len__(self) -> int:
        return len(self._seen)

    def stats(self) -> dict:
        return {"live": len(self._seen), "persistent": self.path is not None, "fence": self.not_before is not None, "refused": dict(self.refused)}


def ledger_for(directory: Path | str | None, name: str, *, clock: Callable[[], float] = time.time, fence_slack: int = 0) -> ReplayLedger:
    """서비스용 장부. 쓰기 폴더(N2SF_RUNTIME_DIR)가 있으면 파일 장부, 없으면 재시작 울타리.

    fence_slack: 값의 시각이 내림된 단위(초). 확인서 시각은 10초 단위로 내리므로(xcert.TIME_QUANTUM) 확인서 nonce 장부는
    울타리를 그만큼 앞당긴다. 그 몫(재시작 직전 10초 안에 받은 값)은 울타리로 가리지 못하므로 서비스 배치는 파일 장부를 쓴다."""
    if directory:
        path = Path(directory) / f"replay-{name}.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        return ReplayLedger(path, clock=clock)
    # 발급·전송 시각은 초 단위 정수로 오므로 울타리도 기동한 초의 시작으로 둔다(같은 초 안에 재시작을 마치는 일은 없다)
    return ReplayLedger(not_before=math.floor(clock()) - fence_slack, clock=clock)
