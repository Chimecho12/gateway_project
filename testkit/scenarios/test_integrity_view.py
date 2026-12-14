"""관제에 보이는 응답 무결성(실시간 층)과 DeepProve 사후 표본 감사 진행(집계·이벤트).

실시간 층: 확인서 → 전송(OHTTP 캡슐·키 고정) → 노드 사전 확인 → 처리 증거 6단계(import_judge). 요청마다 결정 행·완료 이벤트에 싣는다.
사후 감사: 표본 선정·내보냄·결과 첨부를 SDPN 셈·이벤트로 남기되, 인증 없는 관제에는 요청 참조값·표본 ID 를 넘기지 않는다(NFR-DPS-02).
"""
from __future__ import annotations

import json
import time

import pytest

from backend.gateway.sdpn import SdpnState, integrity_view
from backend.gateway.sdpn.integrity import EVIDENCE_STEPS, failed_layer
from testkit.audit.harness import AuditLab


@pytest.fixture()
def lab(tmp_path):
    env = AuditLab(tmp_path)
    env.sdpn = SdpnState()
    env.world.pipeline.core.sdpn = env.sdpn
    env.service.subscribe(env.sdpn.audit_event)
    return env


def _events(sd: SdpnState, prefix: str) -> list[dict]:
    return [e for e in sd.snapshot(0)["events"] if e["type"].startswith(prefix)]


def test_pass_carries_all_layers_and_six_evidence_steps(lab):
    out = lab.run("sess-iv-0001")
    assert out.action == "PASS"
    row = lab.sdpn.snapshot(0)["decisions"][-1]
    iv = row["integrity"]
    assert iv["channel"] == "ohttp" and iv["simulated"] is False
    assert iv["certificate"]["result"] == "pass" and iv["certificate"]["ref"] == out.record["cert_hash"][:12]
    assert iv["transport"]["result"] == iv["precheck"]["result"] == "pass"
    ev = iv["evidence"]
    assert ev["result"] == "pass" and ev["steps_passed"] == ev["steps_total"] == EVIDENCE_STEPS and ev["model_id"] == lab.gpt2.model_id
    done = [e for e in lab.sdpn.snapshot(0)["events"] if e["type"] == "request.completed"][-1]
    assert done["integrity"] == iv
    assert failed_layer(iv) is None and not _events(lab.sdpn, "integrity.failed")
    assert lab.sdpn.snapshot(0)["integrity"]["counts"] == {"checked": 1, "evidence_ok": 1, "evidence_fail": 0, "transport_fail": 0,
                                                            "precheck_fail": 0, "skipped": 0}


def test_model_swap_fails_evidence_at_step_three(lab):
    out = lab.run("sess-iv-0002", mode="model_swap")
    assert out.action == "BLOCK" and out.codes == ["D-DRF"]
    ev = lab.sdpn.snapshot(0)["decisions"][-1]["integrity"]["evidence"]
    assert ev["result"] == "block" and ev["failed_step"] == 3 and ev["steps_passed"] == 2 and ev["code"] == "D-DRF"
    failed = _events(lab.sdpn, "integrity.failed")
    assert len(failed) == 1 and failed[0]["layer"] == "evidence" and failed[0]["codes"] == ["D-DRF"] and failed[0]["failed_step"] == 3
    threat = _events(lab.sdpn, "threat.detected")[-1]
    assert "무결성" in threat["detail"] and "위협" not in threat["detail"].split("→")[0]
    assert lab.sdpn.snapshot(0)["integrity"]["counts"]["evidence_fail"] == 1


def test_transport_and_precheck_layers_from_send_codes():
    base = {"dest_id": "ext-ai", "path_mode": "ohttp", "cert_hash": "ab" * 32,
            "stages": [{"stage": "certificate", "result": "pass", "codes": []}]}
    tres = integrity_view({**base, "stages": base["stages"] + [{"stage": "send", "result": "block", "codes": ["B-TRN", "T-RES"]},
                                                              {"stage": "import", "result": "not_reached", "codes": []}]}, via_ohttp=True)
    assert tres["transport"] == {"result": "block", "codes": ["B-TRN", "T-RES"]} and tres["precheck"]["result"] == "not_reached"
    assert tres["evidence"]["result"] == "not_reached" and failed_layer(tres)[0] == "transport"
    nsig = integrity_view({**base, "stages": base["stages"] + [{"stage": "send", "result": "block", "codes": ["B-TRN", "N-SIG"]}]}, via_ohttp=True)
    assert nsig["transport"]["result"] == "pass" and nsig["precheck"] == {"result": "block", "codes": ["B-TRN", "N-SIG"]}
    # 보내지 않은 요청(목적지 정지·송신 전 차단)에는 확인할 응답이 없다
    assert integrity_view({**base, "stages": [{"stage": "send", "result": "block", "codes": ["B-APV"]}]}, via_ohttp=True) is None
    assert integrity_view({**base, "dest_id": None}, via_ohttp=True) is None
    assert integrity_view({**base, "stages": [{"stage": "send", "result": "not_reached", "codes": []}]}, via_ohttp=True) is None


def test_deepprove_progress_is_counted_without_request_refs_or_sample_ids(lab):
    out = lab.run("sess-iv-0003")
    sid = lab.sample(out)
    assert sid
    lab.teampc.process(lab.outbox, lab.inbox)
    assert lab.service.tick()["attached"] == 1
    kinds = [e["type"] for e in _events(lab.sdpn, "audit.")]
    assert kinds == ["audit.sample", "audit.exported", "audit.result"]
    sample, result = _events(lab.sdpn, "audit.sample")[0], _events(lab.sdpn, "audit.result")[0]
    assert sample["outcome"] == "sampled" and sample["dp_reg_id"] == "dp-mock-gpt2"
    assert result["code"] == "A-OK" and result["trust_mode"] == "L"
    dp = lab.sdpn.snapshot(0)["integrity"]["dp"]
    assert dp["sampled"] == 1 and dp["exported"] == 1 and dp["results"] == {"A-OK": 1}
    # 인증 없는 관제(SDPN 스냅숏)에는 요청 참조값·표본 ID 가 audit 이벤트로 새지 않는다
    blob = json.dumps(_events(lab.sdpn, "audit."), ensure_ascii=False)
    assert sid not in blob and out.record["request_ref"] not in blob and out.record["request_ref"][:12] not in blob


def test_excluded_reason_is_visible_when_node_sends_no_generation_metadata(lab):
    out = lab.run("sess-iv-0004", gen_meta=False)
    assert out.action == "PASS" and lab.sample(out) is None
    ev = _events(lab.sdpn, "audit.sample")[-1]
    assert ev["outcome"] == "excluded" and ev["reason"] == "no_gen_meta"
    assert lab.sdpn.snapshot(0)["integrity"]["dp"]["excluded_by"] == {"no_gen_meta": 1}
    summary = lab.service.summary()
    assert summary["available"] and summary["excluded_by"] == {"no_gen_meta": 1} and summary["trust_mode"] == "L"
    assert {r["dp_reg_id"] for r in summary["registry"]} == {"dp-mock-gpt2", "dp-mock-gemma3"}


def test_listener_failure_does_not_touch_the_audit(lab):
    def broken(kind, data):
        raise RuntimeError("관제 장애")

    lab.service.subscribe(broken)
    out = lab.run("sess-iv-0005")
    assert lab.sample(out)
    assert lab.service.stats()["why"].get("error:notify:RuntimeError", 0) >= 1
    assert _events(lab.sdpn, "audit.sample")[-1]["outcome"] == "sampled"  # 다른 구독자는 그대로 받는다


def test_counters_survive_restart_and_reset_clears_them(tmp_path):
    path = tmp_path / "sdpn.json"
    sd = SdpnState(path)
    sd.audit_event("sample", {"outcome": "excluded", "reason": "not_registered", "request_ref": "r" * 64})
    sd.audit_event("result", {"code": "A-MDL", "dp_reg_id": "dp-gpt2", "sample_id": "smp-20261214-0001"})
    sd.audit_event("unknown", {"x": 1})
    again = SdpnState(path)
    dp = again.snapshot(0)["integrity"]["dp"]
    assert dp["excluded_by"] == {"not_registered": 1} and dp["results"] == {"A-MDL": 1} and dp["seen"] == 1
    assert "r" * 12 not in path.read_text(encoding="utf-8") and "smp-" not in path.read_text(encoding="utf-8")
    again.gov("reset", "admin-a")
    dp = again.snapshot(0)["integrity"]["dp"]
    assert dp["seen"] == 0 and dp["results"] == {} and again.snapshot(0)["integrity"]["counts"]["checked"] == 0


def test_python_test_mode_simulates_layers_and_audit_with_core_stage_names():
    from lab.tools import test_mode

    rt = test_mode.TestModeRuntime(seed=False)
    try:
        ok = rt.run_step("ext")["decision"]
        assert [s["stage"] for s in ok["stages"]] == list(test_mode.STAGES)
        iv = ok["integrity"]
        assert iv["simulated"] is True and iv["evidence"]["steps_passed"] == 6 and iv["channel"] == "ohttp"
        rt.gov("admin-a", "reset", None)
        tres = rt.run_step("tres")["decision"]
        assert tres["codes"] == ["B-TRN", "T-RES"] and tres["integrity"]["transport"]["result"] == "block"
        assert {s["stage"]: s["result"] for s in tres["stages"]}["import"] == "not_reached"
        rt.gov("admin-a", "reset", None)
        evi = rt.run_step("evi")["decision"]
        assert evi["integrity"]["evidence"]["failed_step"] == 6 and evi["integrity"]["evidence"]["code"] == "D-EVI"
        rt.gov("admin-a", "reset", None)
        rt.run_step("ext")
        assert rt.tick_audit(now=time.time() + test_mode.DP_SIM_PROVE_SEC + 1) == 1
        snap = rt.snapshot()
        assert snap["integrity"]["dp"]["results"] == {"A-OK": 1} and snap["dp_audit"]["simulated"] is True
        assert all(e.get("simulated") for e in snap["events"] if e["type"].startswith("audit."))
    finally:
        rt.close()


def test_python_test_mode_scenario_runs_every_listed_step():
    from lab.tools import test_mode

    rt = test_mode.TestModeRuntime(seed=False)
    try:
        rt.run_scenario(pause=0)
        snap = rt.snapshot()
        rows = [(d["terminal"], d["codes"]) for d in snap["decisions"]]
        one, two = test_mode.DEFAULT_TERMINAL, test_mode.SECOND_TERMINAL
        assert rows == [(one, []), (one, ["S-INT"]), (one, ["R-THR"]), (one, ["S-RST"]), (one, ["B-RSK"]), (one, ["B-RSK"]),
                        (one, ["S-QRN"]), (one, ["B-TRN", "T-RES"]), (two, ["D-EVI"])]
        assert snap["governance"]["quarantined"] == []
        assert snap["governance"]["n2sf_guard"]["wanted_profile"] == "base"
    finally:
        rt.close()
