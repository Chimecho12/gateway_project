"""시험 관측 보관(FR-PTH-10, IF-NET-07, O01). 실험자 전용 자원이며 운영 관제 자료와 섞지 않는다.

호스트 수집기(lab/tools/collect_observations.py)가 relay·node 의 기록을 읽어 올린다. 받을 때 v2 필드만 남기고
본문·필드 값은 받지 않는다(해시와 이름만). 모든 응답에 "실제 운영에서는 볼 수 없음" 배너를 붙인다.
릴레이 관측자 이름은 별칭을 맞춘다(예전 relay-lab-1 기록은 relay-a 로, backend.common.relays). 릴레이 A·B 는 따로 센다.
"""
from __future__ import annotations

import json
import threading
from collections import Counter, deque
from pathlib import Path

from backend.common import relays as relay_rules
from backend.common.observation import BANNER, OBS_VERSION

FIELDS = {
    "obs_version": str, "ts": (int, float), "observer": str, "observer_id": str, "endpoint": str, "path": str,
    "src_addr": (str, type(None)), "content_type": (str, type(None)), "bytes": int, "body_sha256": str,
    "plaintext_visible": bool, "inst_fields_present": bool, "inst_fields": list, "inst_fields_prev": list,
}


def clean(rec: object) -> dict | None:
    if not isinstance(rec, dict) or rec.get("obs_version") != OBS_VERSION or rec.get("observer") not in ("relay", "node"):
        return None
    out = {}
    for name, kind in FIELDS.items():
        if not isinstance(rec.get(name), kind):
            return None
        out[name] = rec[name]
    if len(out["body_sha256"]) != 64 or not all(isinstance(f, str) and len(f) <= 64 for f in out["inst_fields"] + out["inst_fields_prev"]):
        return None
    out["observer_id"] = out["observer_id"][:40]
    if out["observer"] == "relay":
        out["observer_id"] = relay_rules.canonical(out["observer_id"])
    out["endpoint"] = out["endpoint"][:40]
    out["content_type"] = out["content_type"][:80] if out["content_type"] else None
    return out


class ObservationStore:
    def __init__(self, path: Path | None, keep: int = 2000) -> None:
        self.path = path
        self.records: deque[dict] = deque(maxlen=keep)
        self._seen: set[tuple] = set()
        self._lock = threading.Lock()
        if path is not None and path.exists():
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    rec = json.loads(line)
                    self.records.append(rec)
                    self._seen.add(self._key(rec))

    @staticmethod
    def _key(rec: dict) -> tuple:
        return rec["observer_id"], rec["ts"], rec["body_sha256"], rec["endpoint"]

    def add(self, records: list) -> tuple[int, int]:
        accepted = rejected = 0
        with self._lock:
            for raw in records:
                rec = clean(raw)
                if rec is None:
                    rejected += 1
                    continue
                if self._key(rec) in self._seen:
                    continue
                self._seen.add(self._key(rec))
                self.records.append(rec)
                accepted += 1
                if self.path is not None:
                    self.path.parent.mkdir(parents=True, exist_ok=True)
                    with self.path.open("a", encoding="utf-8", newline="\n") as f:
                        f.write(json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n")
        return accepted, rejected

    def view(self, observer: str | None = None, limit: int = 200) -> dict:
        rows = [r for r in self.records if observer in (None, r["observer"])][-max(1, min(limit, 2000)):]
        summary: dict[str, Counter] = {}
        for r in self.records:
            c = summary.setdefault(r["observer_id"], Counter())
            c["records"] += 1
            c["plaintext_visible"] += int(r["plaintext_visible"])
            c["inst_fields_present"] += int(r["inst_fields_present"])
            c[f"path_{r['path']}"] += 1
        return {"banner": BANNER, "resource": "test-observations", "count": len(rows), "records": rows,
                "summary": {k: dict(v) for k, v in summary.items()}}
