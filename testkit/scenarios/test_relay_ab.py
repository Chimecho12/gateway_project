"""릴레이 A·B, 릴레이 이상 대응, 비식별 조건판, 정책 변경 제안(D6).

RA01 릴레이 규칙: 별칭(relay-lab-1 = relay-a), 판 4~7 역할(ohttp_relay = 주), 전환 대상(IF-NET-05), 판 이름, 주소 목록
RA02 묶음 판 8: 주 하나·예비 하나 이하·예전 이름 없음·임계 칸이 있어야 서명한다. 판 7 묶음은 별칭·시작값으로 읽는다
RA03 송신 검사: 주가 아닌 릴레이(예비)·주가 하나가 아닌 정책은 B-PTH, 예전 이름은 별칭으로 통과
RA04 egress 는 서명된 정책의 주 릴레이 주소로만 보낸다. 주소가 없으면 T-NET 이고 아무것도 보내지 않는다(스스로 바꾸지 않음)
RA05 PC05: 주 릴레이 오류율·p95·비캡슐 급증 → 경고 한 번(이어지는 건 묶음) + 운영 주체가 다른 예비로 전환 제안. 예비 이상은 제안 없음
RA06 PC06: 릴레이 운영 주체 = AI 쪽 운영 주체면 경고(판·릴레이·목적지마다 한 번)와 조건판 C1 미충족. 그 예비는 전환 대상 아님
RA07 PC07: 창 안 D-EVI·D-RPL 비율 임계 이상 → 경고 + 보류 정책(hold_destination) 제안. 건너뛴 대조는 세지 않는다
RA08 조건판 C1~C4: 상태와 근거만 내고 원문·식별자 원값은 없다
RA09 GOV-POL-03: 전환 제안 → control 초안 → 2인 승인 → 관리 PC 서명으로만 주 릴레이가 바뀐다. 작성자 자기 승인·승인 전 서명·
     규칙 밖 전환 대상은 거부. 반영되면 제안에 applied·applied_in. 보류 정책 제안도 같은 절차
"""
from __future__ import annotations

import copy
import dataclasses
import json
import time
from types import SimpleNamespace

import pytest

from backend.common import relays as relay_rules
from backend.common.policy import PolicyError, load_bundle, sign_bundle
from backend.common.policy_draft import DraftError, with_hold, with_relay
from backend.common.signing import KeyRing, sign_object
from backend.gateway.egress.guard import PlaintextDowngradeCheck
from backend.pathmon.monitor import Pathmon
from lab import config
from lab.store import read_json
from lab.tools import policy as policy_tool
from testkit.fixtures import TEST_KEY_CONFIG_SHA256, build_world, policy_source
from testkit.scenarios.test_path_control import _event
from testkit.scenarios.test_policy_flow import env, master  # noqa: F401  (정책 흐름 시험 준비물)
from testkit.scenarios.test_transport_hygiene import _send, _with_transport, egress  # noqa: F401

RELAYS = [{"relay_id": "relay-a", "operator": "relay-co-a", "role": "primary"},
          {"relay_id": "relay-b", "operator": "relay-co-b", "role": "backup"}]
DESTS = [{"dest_id": "ext-ai", "operator": "ai-co", "route": "ohttp"}, {"dest_id": "int-ai", "operator": "기관", "route": "internal"}]


# RA01 ---------------------------------------------------------------------------------------------------


def test_ra01_relay_rules_alias_roles_targets_and_urls():
    assert relay_rules.canonical("relay-lab-1") == "relay-a" and relay_rules.canonical("relay-b") == "relay-b"
    assert relay_rules.canonical(None) is None and relay_rules.canonical("") is None
    legacy = {"relays": [{"relay_id": "relay-lab-1", "operator": "x", "role": "ohttp_relay"}]}
    assert relay_rules.primary(legacy) == relay_rules.Relay("relay-a", "x", "primary")
    assert relay_rules.primary({"relays": RELAYS * 1 + [dict(RELAYS[1], role="primary")]}) is None  # 주가 둘이면 없음(닫힘)
    t = {"relays": RELAYS}
    assert [r.relay_id for r in relay_rules.switch_targets(t, DESTS)] == ["relay-b"]
    # IF-NET-05: 주와 운영 주체가 같은 예비, AI 쪽과 운영 주체가 같은 예비는 전환 대상이 아니다
    same_op = {"relays": [RELAYS[0], dict(RELAYS[1], operator="relay-co-a")]}
    colluding = {"relays": [RELAYS[0], dict(RELAYS[1], operator="ai-co")]}
    assert relay_rules.switch_targets(same_op, DESTS) == [] and relay_rules.switch_targets(colluding, DESTS) == []
    for bad in ([RELAYS[0], dict(RELAYS[1], role="primary")], [RELAYS[0], dict(RELAYS[0])],
                [dict(RELAYS[0], relay_id="relay-lab-1"), RELAYS[1]], [dict(RELAYS[0], role="ohttp_relay")],
                [RELAYS[0], dict(RELAYS[1], operator=" ")], [RELAYS[0], RELAYS[1], dict(RELAYS[1], relay_id="relay-c")]):
        with pytest.raises(relay_rules.RelayError):
            relay_rules.validate_relays({"relays": bad})
    relay_rules.validate_relays({"relays": RELAYS})
    doc = {"policy_version": "p-1", "transport": {"relays": copy.deepcopy(RELAYS)}, "destinations": DESTS}
    to_b = relay_rules.with_primary(doc, "relay-b")
    assert relay_rules.primary(to_b["transport"]).relay_id == "relay-b" and to_b["policy_version"] == "p-1-relay-b"
    back = relay_rules.with_primary(to_b, "relay-a")
    assert relay_rules.primary(back["transport"]).relay_id == "relay-a" and back["policy_version"] == "p-1-relay-a"
    assert doc["transport"]["relays"] == RELAYS  # 원본은 그대로
    with pytest.raises(relay_rules.RelayError):
        relay_rules.with_primary(doc, "relay-a")  # 이미 주
    urls = relay_rules.relay_urls("relay-a=http://relay:8082, relay-b=http://relay_b:8082/", "http://x")
    assert urls == {"relay-a": "http://relay:8082", "relay-b": "http://relay_b:8082"}
    assert relay_rules.url_for(urls, "relay-lab-1") == "http://relay:8082" and relay_rules.url_for(urls, "relay-c") is None
    assert relay_rules.url_for(relay_rules.relay_urls("", "http://one"), "relay-b") == "http://one"  # 예전 단일 구성
    for bad in ("relay-a", "relay-a=ftp://x", "=http://x"):
        with pytest.raises(relay_rules.RelayError):
            relay_rules.relay_urls(bad, "http://x")
    th = relay_rules.thresholds({"pc05": {"error_rate": 0.9, "extra": 1}})
    assert th["pc05"]["error_rate"] == 0.9 and "extra" not in th["pc05"] and th["pc07"] == relay_rules.DEFAULT_THRESHOLDS["pc07"]


# RA02 ---------------------------------------------------------------------------------------------------


def test_ra02_bundle_v8_needs_relay_roles_and_thresholds_and_v7_still_loads():
    w = build_world()
    ring = KeyRing([w.policy_key.verify_key()])
    good = policy_source()
    b = load_bundle(sign_bundle(w.policy_key, good), ring)
    assert b.bundle_version == "8" and b.primary_relay.relay_id == "relay-test-1" and b.thresholds["pc05"]["min_samples"] == 3
    for change in (lambda s: s.pop("risk_thresholds"),
                   lambda s: s["transport"]["relays"][1].update(role="primary"),
                   lambda s: s["transport"]["relays"][0].update(relay_id="relay-lab-1"),
                   lambda s: s["transport"]["relays"][0].update(role="ohttp_relay"),
                   lambda s: s["risk_thresholds"]["pc05"].update(error_rate=0)):
        src = copy.deepcopy(good)
        change(src)
        with pytest.raises((PolicyError, ValueError)):
            sign_bundle(w.policy_key, src)
    old = copy.deepcopy(good)
    old["bundle_version"] = "7"
    old.pop("risk_thresholds")
    old["transport"]["relays"] = [{"relay_id": "relay-lab-1", "operator": "중계 사업자(시험)", "role": "ohttp_relay"}]
    with pytest.raises(PolicyError):
        sign_bundle(w.policy_key, old)  # 새로 서명하는 묶음은 판 8
    v7 = load_bundle(sign_object(w.policy_key, old), ring)
    assert v7.bundle_version == "7" and v7.primary_relay.relay_id == "relay-a" and v7.thresholds == relay_rules.DEFAULT_THRESHOLDS


# RA03 ---------------------------------------------------------------------------------------------------


def test_ra03_guard_allows_only_the_signed_primary_relay():
    check = PlaintextDowngradeCheck()
    policy = {"mode": "ohttp_required", "relays": RELAYS}
    ctx = {"dest_id": "ext-ai", "transport": "ohttp", "key_id": 1, "headers": ["content-type"]}

    def run(relay_id, transport=policy):
        return check.check({**ctx, "relay_id": relay_id}, None, transport)

    assert run("relay-a") is None and run("relay-lab-1") is None  # 별칭
    assert run("relay-b") == "B-PTH" and run("relay-x") == "B-PTH" and run(None) == "B-PTH"
    two = {"mode": "ohttp_required", "relays": [RELAYS[0], dict(RELAYS[1], role="primary")]}
    assert run("relay-a", two) == "B-PTH"
    legacy = {"mode": "ohttp_required", "relays": [{"relay_id": "relay-lab-1", "operator": "x", "role": "ohttp_relay"}]}
    assert run("relay-a", legacy) is None


# RA04 ---------------------------------------------------------------------------------------------------


def test_ra04_egress_sends_only_to_the_policy_primary_relay(egress, monkeypatch):
    from lab.services import egress_app

    _, env, _, relay, bundle = egress
    hosts: list[str] = []

    async def record(client, method, url, **kw):
        hosts.append(url.split("/")[2])
        return await relay(client, method, url, **kw)

    monkeypatch.setattr(egress_app.safe_http, "arequest", record)
    monkeypatch.setattr(egress_app, "RELAY_URLS", {"relay-test-1": "http://ra.test", "relay-test-2": "http://rb.test"})
    r = _send(env, bundle())
    assert r["transport_code"] is None and r["relay_id"] == "relay-test-1" and hosts == ["ra.test", "ra.test"]
    switched = _with_transport(bundle(), relays=[dict(relay_id="relay-test-1", operator="중계 사업자(시험)", role="backup"),
                                                 dict(relay_id="relay-test-2", operator="중계 사업자 B(시험)", role="primary")])
    hosts.clear()
    r = _send(env, switched)
    assert r["transport_code"] is None and r["relay_id"] == "relay-test-2" and hosts == ["rb.test", "rb.test"]
    # 정책의 주 릴레이 주소가 이 egress 설정에 없으면 보내지 않는다(예비로 스스로 바꾸지 않는다)
    monkeypatch.setattr(egress_app, "RELAY_URLS", {"relay-test-2": "http://rb.test"})
    hosts.clear()
    r = _send(env, bundle())
    assert r["transport_code"] == "T-NET" and r["relay_id"] == "relay-test-1" and hosts == []
    # 주가 둘인 정책은 경로 검사가 막는다
    two = _with_transport(bundle(), relays=[dict(relay_id="relay-test-1", operator="a", role="primary"),
                                            dict(relay_id="relay-test-2", operator="b", role="primary")])
    r = _send(env, two)
    assert r["transport_code"] == "B-PTH" and r["relay_id"] is None and hosts == []


# RA05~RA08 경로 관제 ---------------------------------------------------------------------------------------


class Clock:
    def __init__(self) -> None:
        self.now = time.time()

    def __call__(self) -> float:
        return self.now


def _mon(tmp_path, change=None):
    w = build_world(status_path=tmp_path / "policy_status.json")
    base = w.policy.current()
    bundle = change(base) if change else base
    clock = Clock()
    mon = Pathmon(lambda: bundle, KeyRing([w.resume_key.verify_key()]), tmp_path / "policy_status.json",
                  {"key_id": 1, "key_config_sha256": TEST_KEY_CONFIG_SHA256}, clock=clock)
    return mon, bundle, clock


def _egress_event(clock, relay_id="relay-test-1", ok=True, latency=50.0, kind=None, **kw):
    stage, verdict, codes = ("egress_sent", "pass", []) if ok else ("egress_failed", "block", ["T-NET"])
    return _event(stage=stage, verdict=verdict, codes=codes, source="egress", relay_id=relay_id, ts=clock.now,
                  resp_kind=kind or ("ohttp" if ok else "error"), latency_ms=latency, key_config_sha256=TEST_KEY_CONFIG_SHA256, **kw)


def test_ra05_pc05_relay_anomaly_alerts_once_and_proposes_switch(tmp_path):
    mon, bundle, clock = _mon(tmp_path)
    pv = bundle.policy_version
    assert mon.ingest(_egress_event(clock, policy_version=pv))
    for _ in range(2):  # 2/3 오류: 표본 3 이상, 오류율 0.5 이상
        assert mon.ingest(_egress_event(clock, ok=False, policy_version=pv))
    alerts = [a for a in mon.rules.hit_log if a["rule_id"] == "PC05"]
    assert len(alerts) == 1 and alerts[0]["relay_id"] == "relay-test-1" and alerts[0]["detail"]["error_rate"] == 0.667
    props = [p for p in mon.rules.proposals if p.kind == "switch_relay"]
    assert len(props) == 1 and props[0].detail == {"from_relay": "relay-test-1", "to_relay": "relay-test-2", "to_operator": "중계 사업자 B(시험)"}
    assert props[0].dest_id is None and props[0].applied is False
    for _ in range(3):  # 나쁜 동안은 같은 경보에 묶는다(새 경보·새 제안 없음)
        mon.ingest(_egress_event(clock, ok=False, policy_version=pv))
    assert alerts[0]["count"] == 4 and len([a for a in mon.rules.hit_log if a["rule_id"] == "PC05"]) == 1
    assert len([p for p in mon.rules.proposals if p.kind == "switch_relay"]) == 1
    rows = {r["relay_id"]: r for r in mon.flow()["relays"]}
    assert rows["relay-test-1"]["pc05"] == "bad" and rows["relay-test-1"]["primary"] and rows["relay-test-2"]["role"] == "backup"
    # 창이 지나 건강해지면 다시 발화할 수 있다
    clock.now += 120
    for _ in range(3):
        mon.ingest(_egress_event(clock, policy_version=pv))
    assert {r["relay_id"]: r for r in mon.flow()["relays"]}["relay-test-1"]["pc05"] == "ok"
    # p95 지연 초과도 이상이다
    for _ in range(3):
        mon.ingest(_egress_event(clock, latency=30000.0, policy_version=pv))
    assert len([a for a in mon.rules.hit_log if a["rule_id"] == "PC05"]) == 2
    # 예비 릴레이 이상은 경고만(전환 제안 없음). 송신 검사가 막은 요청(resp_kind none)은 릴레이 표본이 아니다
    for _ in range(5):
        mon.ingest(_egress_event(clock, relay_id="relay-test-2", ok=False, policy_version=pv))
        mon.ingest(_egress_event(clock, relay_id="relay-test-1", ok=False, kind="none", policy_version=pv))
    pc05 = [a for a in mon.rules.hit_log if a["rule_id"] == "PC05"]
    assert pc05[-1]["relay_id"] == "relay-test-2" and pc05[-1]["detail"]["switch_to"] is None
    assert len([p for p in mon.rules.proposals if p.kind == "switch_relay"]) == 1
    assert mon.aggregator.relay_window("relay-test-1", clock.now, 60)["samples"] == 6


def test_ra05b_pc05_unencapsulated_burst_and_alias(tmp_path):
    mon, bundle, clock = _mon(tmp_path)
    for _ in range(5):  # 예전 이름으로 온 이벤트도 relay-a 로 센다(정책에 없는 릴레이: 경고만)
        mon.ingest(_egress_event(clock, relay_id="relay-lab-1", ok=False, kind="unencapsulated", policy_version=bundle.policy_version))
    pc05 = [a for a in mon.rules.hit_log if a["rule_id"] == "PC05"]
    assert len(pc05) == 1 and pc05[0]["relay_id"] == "relay-a" and pc05[0]["detail"]["unencapsulated"] == 5
    assert not [p for p in mon.rules.proposals if p.kind == "switch_relay"]


def _colluding(b):
    ai = b.destinations["ext-ai"].operator
    return dataclasses.replace(b, transport={**b.transport, "relays": [
        {"relay_id": "relay-test-1", "operator": ai, "role": "primary"},
        {"relay_id": "relay-test-2", "operator": ai, "role": "backup"}]})


def test_ra06_pc06_same_operator_warns_once_and_c1_unmet(tmp_path):
    mon, bundle, clock = _mon(tmp_path, _colluding)
    for _ in range(3):
        mon.ingest(_egress_event(clock, policy_version=bundle.policy_version))
    pc06 = [a for a in mon.rules.hit_log if a["rule_id"] == "PC06"]
    assert len(pc06) == 1 and pc06[0]["detail"]["relay_id"] == "relay-test-1"
    assert mon.rules.states["PC06"].suppressed == 2
    for _ in range(3):  # 이상이어도 운영 주체가 같은 예비로는 전환을 제안하지 않는다(IF-NET-05)
        mon.ingest(_egress_event(clock, ok=False, policy_version=bundle.policy_version))
    assert [a for a in mon.rules.hit_log if a["rule_id"] == "PC05"] and not [p for p in mon.rules.proposals if p.kind == "switch_relay"]
    c1 = mon.conditions(["path", "key", "idn"], [], None)["conditions"][0]
    assert c1["id"] == "C1" and c1["state"] == "unmet" and c1["detail"]["pc06_hits"] == 1 and len(c1["detail"]["same_operator"]) == 2


def test_ra07_pc07_evidence_violation_ratio_proposes_hold(tmp_path):
    mon, bundle, clock = _mon(tmp_path)
    pv = bundle.policy_version
    skipped = _event(stage="import", verdict="skipped", codes=["D-EVI"], ts=clock.now, policy_version=pv)
    for _ in range(5):
        mon.ingest(skipped)  # 건너뛴 대조는 표본이 아니다
    assert not [a for a in mon.rules.hit_log if a["rule_id"] == "PC07"]
    for _ in range(3):
        mon.ingest(_event(stage="import", verdict="pass", codes=[], ts=clock.now, policy_version=pv))
    mon.ingest(_event(stage="import", verdict="block", codes=["D-EVI"], ts=clock.now, policy_version=pv))
    assert not [a for a in mon.rules.hit_log if a["rule_id"] == "PC07"]  # 표본 4(최소 5 미만)
    mon.ingest(_event(stage="import", verdict="block", codes=["D-RPL"], ts=clock.now, policy_version=pv))
    pc07 = [a for a in mon.rules.hit_log if a["rule_id"] == "PC07"]
    assert len(pc07) == 1 and pc07[0]["code"] == "D-RPL" and pc07[0]["detail"] == {"window_s": 600, "samples": 5, "violations": 2, "ratio": 0.4}
    holds = [p for p in mon.rules.proposals if p.kind == "hold_destination"]
    assert len(holds) == 1 and holds[0].dest_id == "ext-ai" and holds[0].rule_id == "PC07" and holds[0].detail["violations"] == 2
    mon.ingest(_event(stage="import", verdict="block", codes=["D-EVI"], ts=clock.now, policy_version=pv))
    assert pc07[0]["count"] == 2 and len([p for p in mon.rules.proposals if p.kind == "hold_destination"]) == 1
    assert mon.rules.dest_status()["ext-ai"] == "active"  # 제안만(자동 정지 아님)


def test_ra08_condition_board_states_without_raw_values(tmp_path):
    mon, bundle, clock = _mon(tmp_path)
    cells = [{"target": "free_text", "status": "default", "apply": "advisory"}, {"target": "response", "status": "na", "apply": "off"}]
    board = mon.conditions(None, cells, True)
    by = {c["id"]: c for c in board["conditions"]}
    assert [c["id"] for c in board["conditions"]] == ["C1", "C2", "C3", "C4"] and board["board_version"] == "1"
    assert by["C1"]["state"] == "met" and by["C2"]["state"] == "unknown" and by["C3"]["state"] == "unknown" and by["C4"]["state"] == "partial"
    mon.ingest(_egress_event(clock, policy_version=bundle.policy_version))
    board = mon.conditions(["path", "key", "idn"], [dict(cells[0], apply="decisive")], True)
    by = {c["id"]: c for c in board["conditions"]}
    assert by["C2"]["state"] == "met" and by["C3"]["state"] == "enforced" and by["C4"]["state"] == "met"
    assert mon.conditions(["path", "idn"], cells, False)["conditions"][2]["state"] == "unmet"
    assert mon.conditions(["path", "idn"], cells, False)["conditions"][3]["state"] == "unknown"
    text = json.dumps(board, ensure_ascii=False)
    assert "a" * 64 not in text and "b" * 64 not in text and "user-001" not in text


# RA09 GOV-POL-03 -------------------------------------------------------------------------------------------


def _pathmon_actions(e, monkeypatch, proposals):
    actions = {"proposals": proposals}
    monkeypatch.setattr(config, "PATHMON_URL", "http://pathmon.test")

    async def fake_arequest(client, method, url, **kw):
        assert url.startswith("http://pathmon.test/v1/actions")
        return SimpleNamespace(status_code=200, json=lambda: actions, content=json.dumps(actions).encode(), headers={})

    monkeypatch.setattr(e.control.safe_http, "arequest", fake_arequest)
    monkeypatch.setattr(e.tool, "proposals", lambda: actions["proposals"])
    return actions


def test_ra09_relay_switch_only_through_approval_and_tool_signing(env, monkeypatch):
    e = env
    base = read_json(e.state / "control" / "policy" / "policy_bundle.json")
    assert relay_rules.primary(base["transport"]).relay_id == "relay-a" and base["bundle_version"] == "8"
    _pathmon_actions(e, monkeypatch, [
        {"proposal_id": 3, "rule_id": "PC05", "kind": "switch_relay", "dest_id": None, "applied": False,
         "detail": {"from_relay": "relay-a", "to_relay": "relay-b", "to_operator": "relay-co-b"}},
        {"proposal_id": 4, "rule_id": "PC05", "kind": "switch_relay", "dest_id": None, "applied": False,
         "detail": {"from_relay": "relay-b", "to_relay": "relay-a", "to_operator": "relay-co-a"}},
        {"proposal_id": 5, "rule_id": "PC07", "kind": "hold_destination", "dest_id": "ext-ai", "applied": False, "detail": None},
        {"proposal_id": 6, "rule_id": "PC02", "kind": "resume_destination", "dest_id": "ext-ai", "applied": False, "detail": None}])
    # 초안만 만든 상태: 운영 중 판은 그대로, 작성자는 스스로 승인할 수 없다
    r = e.client.post("/admin/policy/drafts", headers=e.a, json={"from_proposal": 3})
    assert r.status_code == 201, r.text
    d = r.json()["draft"]
    assert d["origin"] == "proposal" and d["policy_version"].endswith("-relay-b")
    assert any(c["path"].startswith("transport.relays") for c in d["changes"])
    assert not (e.live / "policy_bundle.json").exists()
    assert e.client.post(f"/admin/policy/drafts/{d['draft_id']}/approve", headers=e.a).status_code == 403
    with pytest.raises(SystemExit):
        policy_tool.sign_approved(e.state, e.live, e.client.get(f"/admin/policy/drafts/{d['draft_id']}", headers=e.b).json())
    assert not (e.live / "policy_bundle.json").exists()
    # 지금 주(relay-a)로의 전환·재개 제안은 초안으로 불러오지 않는다
    assert e.client.post("/admin/policy/drafts", headers=e.a, json={"from_proposal": 4}).status_code == 409
    assert e.client.post("/admin/policy/drafts", headers=e.a, json={"from_proposal": 6}).status_code == 409
    e.client.post(f"/admin/policy/drafts/{d['draft_id']}/reject", headers=e.b, json={"reason": "도구로 다시"})
    bundle = policy_tool.relay_from_proposal(e.state, e.live, "relay-b", client=e.tool)
    assert relay_rules.primary(bundle["transport"]).relay_id == "relay-b" and bundle["approval"]["author_ref"] != bundle["approval"]["approver_ref"]
    signed = read_json(e.live / "policy_bundle.json")
    assert signed["issue"] == bundle["issue"] and signed["policy_version"].endswith("-relay-b")
    # 보류 정책 제안(PC07)도 같은 절차의 초안이다
    r = e.client.post("/admin/policy/drafts", headers=e.a, json={"from_proposal": 5})
    assert r.status_code == 201, r.text
    detail = e.client.get(f"/admin/policy/drafts/{r.json()['draft']['draft_id']}", headers=e.b).json()
    assert [x["status"] for x in detail["proposed"]["destinations"] if x["dest_id"] == "ext-ai"] == ["suspended"]


def test_ra09b_transforms_and_applied_marks(tmp_path):
    w = build_world()
    src = policy_source()
    with pytest.raises(DraftError):
        with_relay(src, "relay-test-1")  # 이미 주
    held = with_hold(src, "ext-ai")
    assert held["policy_version"].endswith("-hold") and with_hold(dict(held, destinations=src["destinations"]), "ext-ai")["policy_version"].count("-hold") == 1
    with pytest.raises(DraftError):
        with_hold(held, "ext-ai")
    switched = with_relay(src, "relay-test-2")
    ring = KeyRing([w.policy_key.verify_key()])
    current = {"b": load_bundle(sign_bundle(w.policy_key, src), ring)}
    mon = Pathmon(lambda: current["b"], KeyRing([w.resume_key.verify_key()]), tmp_path / "s.json",
                  {"key_id": 1, "key_config_sha256": TEST_KEY_CONFIG_SHA256})
    clock = Clock()
    for _ in range(3):
        mon.ingest(_egress_event(clock, ok=False, policy_version=current["b"].policy_version))
    assert [p["applied"] for p in mon.proposals_view() if p["kind"] == "switch_relay"] == [False]
    current["b"] = load_bundle(sign_bundle(w.policy_key, dict(switched, issue=2)), ring)
    view = [p for p in mon.proposals_view() if p["kind"] == "switch_relay"]
    assert view[0]["applied"] is True and view[0]["applied_in"] == switched["policy_version"]


def test_ra10_observation_alias_counts_legacy_relay_records_as_relay_a():
    """예전 관측 기록(relay-lab-1)은 control 이 relay-a 로 받아 릴레이 A·B 를 따로 센다(관측 결과·화면 자료와 맞춤)."""
    from backend.common.observation import record
    from backend.control.observations import clean

    def rec(observer_id: str, observer: str = "relay") -> dict:
        return record(observer=observer, observer_id=observer_id, endpoint="/relay", path="ohttp", src_addr="10.20.1.10",
                      content_type="message/ohttp-req", data=b"capsule", plaintext_visible=False, fields=[], fields_prev=[])

    assert clean(rec("relay-lab-1"))["observer_id"] == "relay-a"
    assert clean(rec("relay-b"))["observer_id"] == "relay-b"
    assert clean(rec("node-ext", "node"))["observer_id"] == "node-ext"  # 노드 이름은 그대로
