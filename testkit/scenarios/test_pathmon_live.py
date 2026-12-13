"""실시간 관제 증분 조회(pathmon /v1/live)와 읽기 API 조건부 응답(ETag·304) 계약 시험.

PL01 처음 조회(또는 epoch 불일치·미래 순번)는 reset=true 와 최근 요청을 순번 내림차순으로 준다. 요청마다 단계별 결과가 있고 원문·식별자 원값이 없다
PL02 since·epoch 가 맞으면 그 뒤에 바뀐 요청만 준다(바뀐 것이 없으면 빈 목록). 같은 요청에 이벤트가 더 오면 그 요청이 다시 온다
PL03 최근 1분 요청·차단·보류 수와 목적지 상태(정지 사유 코드, 자동·관리자 구분, 관리자 참조값은 내지 않음)
PL04 HTTP: /v1/live 와 별칭 /v1/pathmon/live, 잘못된 since·epoch 는 reset, limit 상한
PL05 읽기 API 는 ETag 를 붙이고 If-None-Match 가 같으면 본문 없는 304, 바뀌면 200
PL06 control 중계는 live 에만 since·epoch 를 넘기고 형식이 틀린 값은 버린다
"""
from __future__ import annotations

import json
import time

import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from backend.common.conditional import conditional_json, etag_of, matches
from backend.common.policy import append_status
from backend.common.signing import KeyRing
from backend.common.telemetry import TelemetryEmitter
from backend.pathmon.monitor import PathAggregator, Pathmon
from testkit.fixtures import TEST_KEY_CONFIG_SHA256, build_world

REF_A, REF_B, REF_C = "a" * 64, "b" * 64, "c" * 64
RAW_KEYS = {"messages", "content", "prompt", "text", "raw", "body", "sub", "terminal_id", "user_id", "terminal_ref", "actor_ref", "c_salt", "matched_text"}


def event(ref: str, stage: str, verdict: str = "pass", codes=(), pv: str | None = None, **kw) -> dict:
    e = {"event_version": "2", "ts": time.time(), "source": "core", "stage": stage, "verdict": verdict, "request_ref": ref,
         "terminal_ref": "d" * 64, "actor_ref": "e" * 64, "transport": "ohttp", "relay_id": None, "dest_id": "ext-ai", "key_id": 1,
         "key_config_sha256": "f" * 64, "attestation": None, "req_bytes_bucket": 1024, "resp_kind": None, "latency_ms": 1.0,
         "codes": list(codes), "policy_version": pv}
    e.update(kw)
    return e


def keys_in(obj) -> set[str]:
    if isinstance(obj, dict):
        return set(obj) | {k for v in obj.values() for k in keys_in(v)}
    if isinstance(obj, list):
        return {k for v in obj for k in keys_in(v)}
    return set()


@pytest.fixture()
def pm(tmp_path):
    status = tmp_path / "policy_status.json"
    w = build_world(status_path=status, telemetry=TelemetryEmitter(None, "core"))
    clock = {"now": time.time()}
    mon = Pathmon(w.policy.current, KeyRing([w.resume_key.verify_key()]), status, {"key_id": 1, "key_config_sha256": TEST_KEY_CONFIG_SHA256},
                  clock=lambda: clock["now"])
    pv = w.policy.current().policy_version
    for e in (event(REF_A, "auth", pv=pv), event(REF_A, "dlp", pv=pv), event(REF_B, "auth", pv=pv),
              event(REF_B, "dlp", "block", ["I-EVD", "B-GRD"], pv=pv)):
        assert mon.ingest(e)
    return mon, pv, status, clock


def test_pl01_first_call_resets_and_lists_newest_first_without_raw_fields(pm):
    mon, pv, _, _ = pm
    v = mon.live()
    assert v["reset"] is True and v["seq"] == 4 and len(v["epoch"]) == 8 and int(v["epoch"], 16) >= 0
    assert [r["request_ref"] for r in v["requests"]] == [REF_B, REF_A]
    b = v["requests"][0]
    assert b["verdict"] == "block" and b["codes"] == ["B-GRD", "I-EVD"] and b["ohttp"] is True and b["seq"] == 4
    assert [s["stage"] for s in b["steps"]] == ["auth", "dlp"] and b["steps"][1]["codes"] == ["I-EVD", "B-GRD"]
    assert v["policy_version"] == pv and v["transport_mode"]
    assert not (keys_in(v) & RAW_KEYS), keys_in(v) & RAW_KEYS
    for wrong in ({"since": 2, "epoch": "deadbeef"}, {"since": 99, "epoch": v["epoch"]}, {"since": -1, "epoch": v["epoch"]}, {"since": None, "epoch": v["epoch"]}):
        assert mon.live(**wrong)["reset"] is True, wrong


def test_pl02_since_returns_only_changed_requests(pm):
    mon, pv, _, _ = pm
    first = mon.live()
    same = mon.live(first["seq"], first["epoch"])
    assert same["reset"] is False and same["requests"] == [] and same["seq"] == first["seq"]
    assert mon.ingest(event(REF_A, "certificate", pv=pv))
    assert mon.ingest(event(REF_C, "auth", pv=pv))
    nxt = mon.live(first["seq"], first["epoch"])
    assert nxt["reset"] is False and nxt["seq"] == first["seq"] + 2
    assert [r["request_ref"] for r in nxt["requests"]] == [REF_C, REF_A]
    assert [s["stage"] for s in nxt["requests"][1]["steps"]] == ["auth", "dlp", "certificate"]
    assert mon.live(nxt["seq"], nxt["epoch"])["requests"] == []
    assert len(mon.live(limit=1)["requests"]) == 1 and len(mon.live(limit=10_000)["requests"]) == 3


def test_pl02b_evicted_requests_leave_no_sequence_behind(pm):
    mon, pv, _, _ = pm
    mon.aggregator.max_requests = 2
    assert mon.ingest(event(REF_C, "auth", pv=pv))
    assert set(mon.aggregator.req_seq) == set(mon.aggregator.requests) == {REF_B, REF_C}
    assert [r["request_ref"] for r in mon.live()["requests"]] == [REF_C, REF_B]


def test_pl02c_default_minute_scan_is_bounded_to_1000_requests():
    agg = PathAggregator()
    for n in range(1001):
        agg.add(event(f"{n:064x}", "auth"))
    assert len(agg.requests) == len(agg.req_seq) == 1000
    assert f"{0:064x}" not in agg.requests


def test_pl03_minute_counts_and_destination_status(pm):
    mon, pv, status, clock = pm
    v = mon.live()
    assert v["minute"] == {"window_s": 60, "requests": 2, "block": 1, "hold": 0, "error": 0}
    assert {d["dest_id"]: d["status"] for d in v["destinations"]} == {d["dest_id"]: "active" for d in v["destinations"]}
    assert all(d["reason_code"] is None and d["by"] is None for d in v["destinations"])
    append_status(status, dest_id="ext-ai", status="suspended", reason_code="D-DRF", actor="pathmon:PC02", policy_version=pv)
    dests = {d["dest_id"]: d for d in mon.live()["destinations"]}
    assert dests["ext-ai"]["status"] == "suspended" and dests["ext-ai"]["reason_code"] == "D-DRF" and dests["ext-ai"]["by"] == "auto"
    assert isinstance(dests["ext-ai"]["at"], (int, float))
    if "int-ai" in dests:
        append_status(status, dest_id="int-ai", status="suspended", reason_code="MANUAL", actor="control:" + "9" * 64, policy_version=pv)
        after = mon.live()
        dests = {d["dest_id"]: d for d in after["destinations"]}
        assert dests["int-ai"]["by"] == "admin" and "9" * 64 not in json.dumps(after)  # 관리자 참조값은 내지 않는다
    clock["now"] += 120
    assert mon.live()["minute"]["requests"] == 0


def test_pl04_http_live_and_alias(pm, monkeypatch):
    from lab.services import pathmon_app

    mon, _, _, _ = pm
    monkeypatch.setattr(pathmon_app, "_parts", {"mon": mon})
    with TestClient(pathmon_app.app) as client:
        v = client.get("/v1/live").json()
        assert v["reset"] is True and len(v["requests"]) == 2
        again = client.get("/v1/pathmon/live", params={"since": v["seq"], "epoch": v["epoch"]}).json()
        assert again["reset"] is False and again["requests"] == []
        for bad in ({"since": "abc", "epoch": v["epoch"]}, {"since": "1", "epoch": "ZZ"}, {"since": "1" * 20, "epoch": v["epoch"]}):
            assert client.get("/v1/live", params=bad).json()["reset"] is True, bad
        assert len(client.get("/v1/live", params={"limit": 1}).json()["requests"]) == 1


def test_pl05_read_views_answer_304_when_unchanged(pm, monkeypatch):
    from lab.services import pathmon_app

    mon, pv, _, _ = pm
    monkeypatch.setattr(pathmon_app, "_parts", {"mon": mon})
    with TestClient(pathmon_app.app) as client:
        for path in ("/v1/flow", "/v1/pathmon/flow", "/v1/requests", "/v1/pathmon/requests", "/v1/rules", "/v1/pathmon/ohttp"):
            r = client.get(path)
            tag = r.headers["etag"]
            assert r.status_code == 200 and tag.startswith('W/"') and r.headers["cache-control"] == "no-cache", path
            nm = client.get(path, headers={"if-none-match": tag})
            assert nm.status_code == 304 and nm.content == b"" and nm.headers["etag"] == tag, path
        tag = client.get("/v1/requests").headers["etag"]
        assert mon.ingest(event(REF_C, "auth", pv=pv))
        changed = client.get("/v1/requests", headers={"if-none-match": tag})
        assert changed.status_code == 200 and changed.headers["etag"] != tag
        assert changed.json()["requests"][0]["request_ref"] == REF_C
        assert "etag" not in client.get("/v1/live").headers  # 증분 조회는 조건부 응답을 쓰지 않는다


def test_pl05b_conditional_helper():
    payload = {"b": [1, 2], "a": "가"}
    assert etag_of(payload) == etag_of({"a": "가", "b": [1, 2]})
    tag = etag_of(payload)
    assert matches(f'W/"x", {tag}', tag) and matches("*", tag) and not matches(None, tag) and not matches('W/"x"', tag)

    def req(header: str | None) -> Request:
        headers = [(b"if-none-match", header.encode())] if header else []
        return Request({"type": "http", "method": "GET", "path": "/", "headers": headers, "query_string": b""})

    assert conditional_json(req(None), payload).status_code == 200
    assert conditional_json(req(tag), payload).status_code == 304
    err = conditional_json(req(tag), {"error": "x"}, 502)
    assert err.status_code == 502 and "etag" not in err.headers


def test_pl06_control_relay_passes_live_cursor_only(monkeypatch):
    from lab.services import control_app

    q = {"since": "12", "epoch": "0a1b2c3d", "limit": "20", "evil": "x"}
    assert control_app._pathmon_params("live", q) == {"since": "12", "epoch": "0a1b2c3d", "limit": "20"}
    assert control_app._pathmon_params("flow", q) == {"limit": "20"}
    assert control_app._pathmon_params("live", {"since": "-1", "epoch": "ZZ", "limit": "x"}) == {}
    assert control_app._pathmon_params("live", {"since": "1" * 13, "epoch": "a" * 17}) == {}
    assert "live" in control_app.PATHMON_VIEWS
