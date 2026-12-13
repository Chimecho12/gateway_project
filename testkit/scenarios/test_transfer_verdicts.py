"""임시 저장소에서 core의 실제 봉인 형식과 읽기 전용 판정 관측기의 호환성을 확인한다."""
import json

import pytest

from backend.common.sealed import SealedError, StoreKey
from backend.gateway.core.records import VerdictStore
from lab.tools.transfer_verdicts import Tail, project


def _record(ref="a"):
    return {
        "record_version": "3", "ts": 1, "request_ref": ref * 64, "user_ref": None, "terminal_ref": None,
        "role": None, "path_mode": "ohttp", "experimental": False, "posture": "allowed",
        "stages": [{"stage": "send", "result": "pass", "codes": [], "latency_ms": 1, "note": None}],
        "action": "PASS", "codes": [], "controls": [], "aggregate_grade": "O", "dest_id": "ext-ai",
        "policy_version": None, "scope_version": None, "defaults_used": [], "ref_kid": "TEST",
        "response_label": None, "inbound_scan": {"status": "no_result", "result_ref": None, "source": None},
        "cert_hash": "1" * 64, "evidence_hash": "2" * 64,
        "detail": {"import": {"ok": True, "model_id": "gpt2"}, "reason": "출력 금지"},
    }


def test_tail_skips_history_and_follows_multiple_rotations(tmp_path):
    key = StoreKey.generate()
    with VerdictStore(tmp_path, key, rotate_bytes=1) as writer:
        writer.append(_record("a"))
        tail = Tail(tmp_path, key)
        assert tail.poll() == []
        writer.append(_record("b"))
        writer.append(_record("c"))
        assert [e["req"] for e in tail.poll()] == ["b" * 64, "c" * 64]
        assert tail.poll() == []


def test_tail_waits_for_complete_row_and_sealed_head(tmp_path):
    key = StoreKey.generate()
    source = tmp_path / "source"
    with VerdictStore(source, key) as writer:
        writer.append(_record())
    tail = Tail(tmp_path, key)
    line = (source / "audit.jsonl").read_bytes()
    active = tmp_path / "audit.jsonl"
    active.write_bytes(line[:20])
    assert tail.poll() == []
    with active.open("ab") as f:
        f.write(line[20:])
    assert tail.poll() == []
    head = ".audit.jsonl.head"
    (tmp_path / head).write_bytes((source / head).read_bytes())
    assert tail.poll() == [{
        "kind": "verdict", "req": "a" * 64, "cert": "1" * 64, "evidence": "2" * 64, "dest": "ext-ai",
        "action": "PASS", "grade": "O", "ok": True, "model": "gpt2", "send": "pass",
    }]


@pytest.mark.parametrize("name", ["audit.jsonl", ".audit.jsonl.head"])
def test_tail_rejects_tampering(tmp_path, name):
    key = StoreKey.generate()
    tail = Tail(tmp_path, key)
    with VerdictStore(tmp_path, key) as writer:
        writer.append(_record())
    path = tmp_path / name
    row = json.loads(path.read_bytes())
    row["c"] = ("A" if row["c"][0] != "A" else "B") + row["c"][1:]
    path.write_bytes((json.dumps(row) + "\n").encode())
    with pytest.raises(SealedError):
        tail.poll()


def test_project_requires_boolean_success_and_restricts_output():
    record = _record()
    record["detail"]["import"] = {"ok": 1, "model_id": "출력 금지"}
    event = project(record)
    assert event["ok"] is False and event["model"] is None
    assert "출력 금지" not in str(event)
    with pytest.raises(ValueError):
        project({**record, "request_ref": "invalid"})
