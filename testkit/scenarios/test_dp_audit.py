"""사후 표본 감사(DeepProve) 게이트웨이·노드 쪽 전 흐름(D7, FR-DPA·DPS·DPD·DPL·DPC·DPV, IF-DP, NFR-DPS·DPL).

모의 증명기(testkit/audit/mock_teampc.py)로: 표본 선정 → 봉인 보관 → 묶음 내보내기(Ed25519 + age) → 모의 팀 PC(증명·검증·대조·보조 판정)
→ 결과 반입(서명·묶음 해시·vk 대조) → 판정 기록 첨부 → 평문 삭제. GPT-2 형(공용 평문 규칙)과 Gemma 3 형(대화 형식, 좁은 trailing 규칙)
두 가지를 돈다. 은밀 바꿔치기(model_swap_signed)는 실시간 판정이 PASS 인데 감사로만 A-MDL 이 잡히고 정지 제안이 생긴다.
실시간 판정 코드(backend/common/codes.py)와 감사 코드(codes_audit.py)는 따로이며, 감사 결과는 실시간 판정을 바꾸지 않는다.
"""
from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest

from backend.audit import agefile
from backend.audit import baseline as stats
from backend.audit.classify import compare, sample_code
from backend.audit.sampler import AuditMaterial
from backend.common import codes as verdict_codes
from backend.common.binding import EVIDENCE_FIELD, response_digest
from backend.common.codes_audit import AUDIT_CODES, MISMATCH_CODES, TEAMPC_CODES, audit_dictionary
from backend.common.schema import errors as schema_errors
from backend.common.signing import SigningKey, sign_object
from backend.node.runtime import MODES
from backend.node.serving.engine import MockEngine
from testkit.audit.harness import DAY, MARK, ROOT
from testkit.audit.harness import AuditLab as Env


@pytest.fixture()
def env(tmp_path):
    return Env(tmp_path)


def test_dp01_gpt2_full_flow_sample_seal_export_prove_import_attach_purge(env):
    out = env.run("sess-dp01-0001")
    assert out.action == "PASS"
    gen = out.audit_material["node_payload"]["n2sf_gen"]
    assert schema_errors("node_gen", gen) == [] and gen["finish_reason"] == "stop" and gen["output_token_ids"][-1] == 50256
    sid = env.sample(out)
    assert sid and sid.startswith("smp-") and env.service.samples.exists(sid)
    assert (env.outbox / f"{sid}.bundle.age").is_file() and (env.outbox / f"{sid}.bundle.age.sha256").is_file()
    assert env.audit_of(out) is None  # 결과 전에는 첨부가 없다
    results = env.teampc.process(env.outbox, env.inbox)
    assert [r["code"] for r in results] == ["A-OK"]
    b = env.teampc.seen[0]
    assert b["window"] == len(b["input_ids"]) + b["gen"]["max_new_tokens"] and b["window"] <= b["capacity"] == 512
    assert len(b["input_ids"]) == 256 and b["gen"]["max_new_tokens"] == 128  # 긴 입력은 노드·core 가 같은 규칙으로 앞을 자른다
    assert b["gen"]["temperature"] == 0 and b["gen"]["ignore_eos"] is False
    assert schema_errors("audit_bundle", b) == []
    tick = env.service.tick()
    assert tick["attached"] == 1 and tick["rejected"] == 0
    a = env.audit_of(out)
    assert a is not None and a["code"] == "A-OK" and a["trust_mode"] == "L" and a["sample_id"] == sid
    assert schema_errors("audit_attachment", a) == []
    assert a["aggregate"] == {"n": 1, "mismatches": 0, "m_star": 6, "verdict": "G-OK"}
    assert not env.service.samples.exists(sid) and not (env.outbox / f"{sid}.bundle.age").exists()  # 평문 삭제·묶음 삭제
    assert env.events(sid) == ["sampled", "exported", "resulted", "purged"]
    assert (env.inbox / "processed" / f"{sid}.result.json").is_file()
    # 저장한 판정 기록 행은 그대로다(audit 칸은 비어 있고, 읽기 API 가 첨부를 붙인다)
    stored = env.world.store.get(out.record["request_ref"])
    assert stored["action"] == "PASS" and stored.get("audit") is None


def test_dp02_gemma3_full_flow_with_narrow_trailing_rule(env):
    out = env.run("sess-dp02-0001", engine=env.gemma, free=f"회의록 세 줄 요약 {MARK}")
    assert out.action == "PASS"
    gen = out.audit_material["node_payload"]["n2sf_gen"]
    assert gen["output_token_ids"][-1] == 106 and gen["finish_reason"] == "stop"  # <end_of_turn> 에서 멈춘다
    sid = env.sample(out)
    env.teampc.process(env.outbox, env.inbox)
    b = env.teampc.seen[0]
    assert b["trailing"] == "gemma" and b["capacity"] == 256 and b["model_input"].startswith("<bos><start_of_turn>user\n")
    assert b["model_input"].endswith("<end_of_turn>\n<start_of_turn>model\n")
    env.service.tick()
    assert env.audit_of(out)["code"] == "A-OK"
    assert env.events(sid)[-1] == "purged"
    # 같은 출력을 trailing 없이 대조하면 불일치(규칙이 Gemma 에만, 106 으로 끝날 때만 적용됨을 보인다)
    served = b["output_ids"]
    proven = served + [300010, 1]
    assert compare(served, proven, "gemma") == (True, None, len(served))
    assert compare(served, proven, "none")[0] is False
    assert compare(served[:-1] + [1], served[:-1] + [1, 5], "gemma")[0] is False  # eos 로 끝난 서빙 출력에는 적용하지 않는다
    # 창(256 - n)을 넘어 앞을 자른 Gemma 입력은 core 가 공용 규칙으로 다시 만들 수 없어 표본에서 뺀다(묶음 결속 실패를 막는다)
    long = env.run("sess-dp02-0002", engine=env.gemma)
    g = long.audit_material["node_payload"]["n2sf_gen"]
    assert len(g["input_ids"]) + g["max_new_tokens"] <= 256
    assert env.sample(long) is None
    assert env.world.store.dp_rows(events=("excluded",))[-1]["reason"] == "input_not_reproducible"


def test_dp03_covert_swap_passes_realtime_but_audit_catches_a_mdl_and_proposes_suspension(env):
    assert "model_swap_signed" in MODES
    out = env.run("sess-dp03-0001", mode="model_swap_signed")
    assert out.action == "PASS" and "D-DRF" not in out.codes  # 실시간 판정은 못 잡는다(승인 해시로 서명)
    sid = env.sample(out)
    env.teampc.process(env.outbox, env.inbox)
    env.service.tick()
    a = env.audit_of(out)
    assert a["code"] == "A-MDL" and a["first_divergence"] is not None
    props = env.service.proposals_view()
    assert len(props) == 1 and props[0]["proposal"] == "suspend_destination" and props[0]["sample_id"] == sid
    assert props[0]["dest_id"] == out.audit_material["dest_id"]
    assert env.world.store.get(out.record["request_ref"])["action"] == "PASS"  # 감사 결과가 실시간 판정을 바꾸지 않는다
    # 같은 바꿔치기를 평범한 model_swap(바꾼 모델 해시로 서명)으로 하면 실시간에 D-DRF
    assert env.run("sess-dp03-0002", mode="model_swap").codes == ["D-DRF"]


def test_dp04_honest_quantization_divergence_is_a_qnt_without_proposal(env):
    out = env.run("sess-dp04-0001")
    sid = env.sample(out)
    env.teampc.flip_at[sid] = 5
    env.teampc.process(env.outbox, env.inbox)
    env.service.tick()
    a = env.audit_of(out)
    assert a["code"] == "A-QNT" and a["first_divergence"] == 5
    assert env.service.proposals_view() == []
    assert a["aggregate"]["mismatches"] == 1 and a["aggregate"]["verdict"] == "G-OK"  # m* = 6 미만


def test_dp05_two_verify_failures_in_window_propose_prover_check_once(env):
    sids = [env.sample(env.run(f"sess-dp05-{i:04d}")) for i in range(3)]
    env.teampc.verify_fail.update(sids)
    env.teampc.process(env.outbox, env.inbox)
    env.service.tick()
    assert [p["proposal"] for p in env.service.proposals_view()] == ["check_prover"]
    assert {r["code"] for r in env.world.store.audit_rows()} == {"A-VRF"}


def test_dp06_tampered_generation_meta_fails_binding_a_bnd(env):
    out = env.run("sess-dp06-0001")
    material = dict(out.audit_material)
    payload = json.loads(json.dumps(material["node_payload"]))
    payload["n2sf_gen"]["output_token_ids"][0] += 1  # 서명된 응답과 다른 토큰 열
    material["node_payload"] = payload
    sid = env.service.after_response(AuditMaterial(**material))
    assert sid is not None
    assert env.audit_of(out)["code"] == "A-BND" and env.events(sid)[-2:] == ["bind_failed", "purged"]
    assert not list(env.outbox.glob("*.age"))  # 결속이 깨진 표본은 내보내지 않는다
    assert not env.service.samples.exists(sid)


def test_dp06b_output_roundtrip_allows_only_an_incomplete_last_character_at_the_length_limit():
    # 실제 GPT-2(바이트 BPE)는 출력 상한(length)에서 한국어 글자 바이트 가운데서 끊길 수 있다. 그 꼬리는 글로 되돌릴 수 없으므로
    # 꼬리만 예외로 두고(CR-D8-20), 가운데가 깨졌거나·정규형이 아니거나·멈춤(stop)으로 끝난 출력은 그대로 결속 실패다(FR-DPA-02)
    pytest.importorskip("tokenizers")
    from backend.audit.bundle import output_roundtrips
    from backend.common import tokenizer as toks
    path = ROOT / "lab" / "models" / "hf" / "gpt2"
    if not (path / "tokenizer.json").is_file():
        pytest.skip("GPT-2 tokenizer.json 없음")
    tok = toks.load(path, None)
    ids = tok.encode(" 공공기관 내부 검토 문서를 요약합니다", add_special_tokens=False)
    assert output_roundtrips(tok, ids, "length", len(ids)) and output_roundtrips(tok, ids, "stop", 64)
    cut = next(ids[:k] for k in range(len(ids) - 1, 1, -1) if tok.decode(ids[:k]).endswith("\ufffd"))
    assert tok.encode(tok.decode(cut), add_special_tokens=False) != cut  # 끊긴 꼬리는 왕복하지 않는다
    assert output_roundtrips(tok, cut, "length", len(cut))
    assert not output_roundtrips(tok, cut, "stop", len(cut)) and not output_roundtrips(tok, cut, "length", len(cut) + 1)
    middle = next(ids[:k] + ids[k + 1:] for k in range(1, len(ids) - 1) if "\ufffd" in tok.decode(ids[:k] + ids[k + 1:])[:-1])
    assert not output_roundtrips(tok, middle, "length", len(middle))  # 가운데가 깨진 출력
    split = tok.encode(" t", add_special_tokens=False) + tok.encode("he", add_special_tokens=False)
    assert tok.decode(split) == " the" and not output_roundtrips(tok, split, "length", len(split))  # 정규형이 아닌 토큰 나눔


def test_dp07_unreturned_sample_expires_a_exp_and_is_erased(env):
    out = env.run("sess-dp07-0001")
    sid = env.sample(out)
    env.world.clock[0] += 8 * DAY
    assert env.service.tick()["expired"] == 1
    assert env.audit_of(out)["code"] == "A-EXP"
    assert not env.service.samples.exists(sid) and not (env.outbox / f"{sid}.bundle.age").exists()


def test_dp07b_weekly_ledger_and_selection_to_attach_turnaround(env):
    first = env.run("sess-dp07b-0001")
    env.sample(first)
    pending = env.run("sess-dp07b-0002")
    env.world.clock[0] += 3 * 3600  # 결과가 3시간 뒤에 온다
    env.teampc.process(env.outbox, env.inbox)
    env.service.tick()
    env.sample(pending)  # 결과 전(대기)
    env.run("sess-dp07b-0003", gen_meta=False)
    env.service.after_response(AuditMaterial(**env.run("sess-dp07b-0004", gen_meta=False).audit_material))
    w = env.service.weekly_view()
    assert w["sampled"] == 2 and w["attached"] == 1 and w["by_code"] == {"A-OK": 1} and w["excluded"] == {"no_gen_meta": 1}
    assert w["turnaround_hours"]["median"] == pytest.approx(3.0, abs=0.01) and w["turnaround_hours"]["over_24h"] == 0
    assert w["pending"] == 1 and w["pending_over_24h"] == 0 and w["prove_sec_median"] == 1.5
    assert w["cap_check"] == {"daily_cap": 5, "allowed": 6400, "ok": True}  # floor(480 ÷ 0.025분 ÷ 3)
    env.world.clock[0] += 2 * DAY
    assert env.service.weekly_view()["pending_over_24h"] == 1  # 24시간 넘게 결과가 없는 표본(점검 대상)
    assert MARK not in json.dumps(w, ensure_ascii=False)


def test_dp08_bad_results_are_rejected_and_not_attached(env):
    out = env.run("sess-dp08-0001")
    env.sample(out)
    [good] = env.teampc.process(env.outbox, env.inbox)
    body = {k: v for k, v in good.items() if k != "sig"}
    imp = env.service.importer
    assert imp.import_result(sign_object(SigningKey.generate("AUDIT-RESULT-01"), body)) == (False, "signature")
    assert imp.import_result(sign_object(env.teampc.result_key, {**body, "bundle_sha256": "0" * 64})) == (False, "bundle_sha256")
    assert imp.import_result(sign_object(env.teampc.result_key, {**body, "vk_sha256": "1" * 64})) == (False, "vk")
    assert imp.import_result(sign_object(env.teampc.result_key, {**body, "trust_mode": "P"})) == (False, "schema")
    assert env.audit_of(out) is None
    assert imp.import_result(good) == (True, "attached")
    assert imp.import_result(good) == (False, "not_pending")  # 이미 결과가 붙은 표본
    # 목록 해시가 다른 결과 파일은 rejected/ 로
    for p in env.inbox.glob("smp-*.result.json"):
        p.unlink()
    out2 = env.run("sess-dp08-0002")
    sid2 = env.sample(out2)
    env.teampc.process(env.outbox, env.inbox)
    path = env.inbox / f"{sid2}.result.json"
    path.write_bytes(path.read_bytes() + b" ")
    assert env.service.tick()["rejected"] == 1 and (env.inbox / "rejected" / f"{sid2}.result.json").is_file()
    assert env.audit_of(out2) is None


def test_dp09_daily_cap_and_rate_zero(tmp_path):
    e = Env(tmp_path, config={"enabled": True, "rate": 0.0, "daily_cap": 2, "retention_days": 7, "window_n": 20}, force=True)
    sids = [e.sample(e.run(f"sess-dp09-{i:04d}")) for i in range(3)]
    assert sids[0] and sids[1] and sids[2] is None and e.service.sampler.counts["capped"] == 1
    e.world.clock[0] += DAY  # 다음 날(KST)은 다시 센다
    assert e.sample(e.run("sess-dp09-0100"))
    off = Env(tmp_path / "off", config={"enabled": True, "rate": 0.0, "daily_cap": 5}, force=False)
    assert off.sample(off.run("sess-dp09-0200")) is None  # 비율 0, 강제 아님 → 고르지 않는다


def test_dp10_legacy_node_without_gen_meta_is_excluded_and_realtime_unchanged(env):
    out = env.run("sess-dp10-0001", gen_meta=False)
    assert out.action == "PASS" and "n2sf_gen" not in out.audit_material["node_payload"]
    assert env.sample(out) is None
    assert [r["reason"] for r in env.world.store.dp_rows(events=("excluded",))] == ["no_gen_meta"]
    assert env.service.stats()["why"] == {"excluded:no_gen_meta": 1}  # 운영 점검(audit status)에 사유 코드만 보인다
    legacy = env.run("sess-dp10-0002", engine=MockEngine(ROOT / "lab" / "models" / "mock-llm-1.weights.json"))
    assert legacy.action == "PASS" and env.sample(legacy) is None  # 메타 없는 모의 모델(기존 22건 경로)


class _Drifting(MockEngine):
    """같은 입력에도 부를 때마다 출력이 달라지는 엔진(노드 결정성 깨짐 모사)."""

    calls = 0

    def generate_meta(self, messages, max_new_tokens=None):
        text, meta = super().generate_meta(messages, max_new_tokens)
        self.calls += 1
        return f"{text}{self.calls}", dataclasses.replace(meta, output_token_ids=[*meta.output_token_ids[:-1], 300000 + self.calls])


def test_dp10b_broken_node_determinism_stops_the_audit_and_records_why(env):
    out = env.run("sess-dp10b-0001", startup_check=True)
    assert env.last_determinism == {"checked": True, "runs": 3, "ok": True} and env.sample(out)
    drift = _Drifting(env.gpt2.weights_path)
    out = env.run("sess-dp10b-0002", engine=drift, startup_check=True)
    assert env.last_determinism == {"checked": True, "runs": 3, "ok": False, "reason": "outputs_differ", "audit": "stopped"}
    assert out.action == "PASS" and "n2sf_gen" not in out.audit_material["node_payload"]  # 실시간 판정은 그대로, 감사 재료만 없다
    assert env.sample(out) is None and env.world.store.dp_rows(events=("excluded",))[-1]["reason"] == "no_gen_meta"
    off = env.run("sess-dp10b-0003", gen_meta=False, startup_check=True)
    assert env.last_determinism == {"checked": False} and off.action == "PASS"  # 메타를 끈 노드는 점검하지 않는다


def test_dp11_no_recipient_keeps_sample_sealed_until_teampc_registers(tmp_path):
    e = Env(tmp_path, register_teampc=False)
    out = e.run("sess-dp11-0001")
    sid = e.sample(out)
    assert sid and e.service.samples.exists(sid) and not list(e.outbox.glob("*.age"))
    assert e.events(sid) == ["sampled"]
    e.teampc.register(e.state)
    e.service = e.build_service()
    assert e.service.tick()["exported"] == 1 and (e.outbox / f"{sid}.bundle.age").is_file()
    e.teampc.process(e.outbox, e.inbox)
    e.service.tick()
    assert e.audit_of(out)["code"] == "A-OK"


def test_dp11b_bundle_signs_its_recipients_so_a_forwarded_bundle_is_refused(env):
    from testkit.audit.mock_teampc import MockTeamPC

    sid = env.sample(env.run("sess-dp11b-0001"))
    envelope = json.loads(agefile.decrypt((env.outbox / f"{sid}.bundle.age").read_bytes(), [env.teampc.identity]))
    fps = envelope["bundle"]["recipient_fps"]
    assert fps == [env.teampc.recipient_fp] and env.teampc.recipient not in json.dumps(envelope)  # 공개키 자체는 없다
    other = MockTeamPC(env.teampc.engines, env.teampc.export_ring)  # 받은 팀 PC 가 다른 팀 PC 로 다시 암호화해 넘긴 경우
    with pytest.raises(AssertionError, match="이 팀 PC 앞으로"):
        other.result_for(envelope)


def test_dp12_sealed_store_holds_no_plaintext_and_views_leak_nothing(env):
    out = env.run("sess-dp12-0001")
    sid = env.sample(out)
    sample_dir = env.dp_dir / "samples"
    raw = b"".join(p.read_bytes() for p in sample_dir.iterdir())
    assert MARK.encode() not in raw and b"messages" not in raw
    assert MARK.encode() not in (env.outbox / f"{sid}.bundle.age").read_bytes()  # 묶음도 암호문
    env.teampc.process(env.outbox, env.inbox)
    env.service.tick()
    gen_ids = out.audit_material["node_payload"]["n2sf_gen"]["output_token_ids"]
    views = {
        "record": env.world.store.get(out.record["request_ref"]), "audit": env.world.store.audit_rows(),
        "ledger": env.world.store.dp_rows(), "samples": env.service.samples_view(), "baseline": env.service.baseline_view(),
        "proposals": env.service.proposals_view(), "stats": env.service.stats(),
    }
    text = json.dumps(views, ensure_ascii=False)
    assert MARK not in text and "짧게 요약" not in text
    assert ", ".join(str(i) for i in gen_ids[:6]) not in text  # 토큰 열 없음
    assert "model_input" not in text and "input_ids" not in text and "output_token_ids" not in text
    assert out.decision.ctx.request_id and out.decision.ctx.request_id not in text  # request_id 원값 없음(참조값만)
    assert not list(sample_dir.iterdir())  # 결과 반입 뒤 표본 파일이 남지 않는다
    assert "audit_material" not in repr(out) or "node_payload" not in repr(out)  # Outcome repr 에 재료가 나오지 않는다


def test_dp13_codes_are_a_separate_dictionary_and_teampc_codes_subset():
    verdict = {c["code"] for c in verdict_codes.dictionary()["codes"]}
    assert not verdict & set(AUDIT_CODES)
    assert set(TEAMPC_CODES) < set(AUDIT_CODES) and "A-EXP" not in TEAMPC_CODES
    assert set(MISMATCH_CODES) == {"A-QNT", "A-MDL", "A-UNK"}
    assert {c["code"] for c in audit_dictionary()["codes"]} == set(AUDIT_CODES)
    assert AUDIT_CODES["A-MDL"].proposal == "suspend_destination" and AUDIT_CODES["G-ALM"].proposal == "suspend_destination"
    assert sample_code(verify_exit=0, prompt_match=True, equal=False, aux_equal=True) == "A-QNT"
    assert sample_code(verify_exit=0, prompt_match=True, equal=False, aux_equal=False) == "A-MDL"
    assert sample_code(verify_exit=0, prompt_match=False, equal=True, aux_equal=None) == "A-VRF"
    assert sample_code(verify_exit=2, prompt_match=True, equal=True, aux_equal=None) == "A-VRF"
    assert sample_code(verify_exit=0, prompt_match=True, equal=False, aux_equal=None) == "A-UNK"


def test_dp14_statistics_table():
    assert stats.upper_bound(0, 20) == pytest.approx(0.1391, abs=1e-4)
    lo, hi = stats.ci95(20, 20)
    assert lo == pytest.approx(0.8316, abs=1e-4) and hi == 1.0
    u = stats.upper_bound(0, 20)
    assert [stats.m_star(u, n) for n in (10, 20, 30, 50)] == [4, 6, 8, 12]
    u2 = stats.upper_bound(2, 20)
    assert u2 == pytest.approx(0.2826, abs=1e-4) and stats.m_star(u2, 50) == 20
    base = stats.baseline_record(baseline_id="b", dp_reg_id="dp-x", dataset_version="v", measured_at="t", method="m", n=20, k=20,
                                 window_n=20, sample_refs=[])
    assert stats.aggregate(["A-OK"] * 14 + ["A-QNT"] * 5, base, 20)["verdict"] == "G-OK"
    assert stats.aggregate(["A-OK"] * 14 + ["A-QNT"] * 6, base, 20)["verdict"] == "G-ALM"
    assert stats.aggregate(["A-VRF", "A-EXP", "A-OK"], base, 20)["n"] == 1  # 검증 실패·만료는 집계에서 뺀다
    assert stats.aggregate(["A-OK"], None, 20)["verdict"] is None
    from backend.audit.registry import daily_cap_for

    assert [daily_cap_for(m) for m in (30, 60, 200)] == [5, 2, 1]  # floor(480 ÷ 중앙 분 ÷ 3), 최소 1(FR-DPS-05)


def test_dp15_gen_meta_is_covered_by_response_digest(env):
    out = env.run("sess-dp15-0001")
    payload = out.audit_material["node_payload"]
    ev = payload[EVIDENCE_FIELD]
    assert ev["response_digest"] == response_digest(payload)
    tampered = json.loads(json.dumps(payload))
    tampered["n2sf_gen"]["max_new_tokens"] += 1
    assert response_digest(tampered) != ev["response_digest"]


def test_dp16_g_alm_after_m_star_mismatches_proposes_once_per_destination(tmp_path):
    e = Env(tmp_path, config={"enabled": True, "rate": 0.0, "daily_cap": 20, "retention_days": 7, "window_n": 20})
    outs = []
    for i in range(7):
        out = e.run(f"sess-dp16-{i:04d}")
        e.teampc.flip_at[e.sample(out)] = 1
        outs.append(out)
    e.teampc.process(e.outbox, e.inbox)
    e.service.tick()
    aggs = [e.audit_of(o)["aggregate"]["verdict"] for o in outs]
    assert aggs[:5] == ["G-OK"] * 5 and aggs[5:] == ["G-ALM", "G-ALM"]
    assert [(p["proposal"], p["code"]) for p in e.service.proposals_view()] == [("suspend_destination", "G-ALM")]


# control: 감사자 역할 열람, 관리자 제안 결정(NFR-DPS-02, FR-DPC-05) -----------------------------------------------------


@pytest.fixture(scope="module")
def dp_state(tmp_path_factory):
    from lab.tools.provision import provision

    out = tmp_path_factory.mktemp("dpc") / "state"
    provision(ROOT / "lab" / "datasets", out)
    return out


@pytest.fixture()
def dpctl(dp_state, monkeypatch, tmp_path):
    from types import SimpleNamespace

    from fastapi.testclient import TestClient

    from lab import config
    from lab.services import control_app
    from lab.tools import issuer
    from lab.tools.token import mint_kind

    monkeypatch.setattr(config, "STATE_DIR", dp_state / "control")
    monkeypatch.setattr(config, "CORE_STATE", str(dp_state / "core"))
    monkeypatch.setattr(config, "POLICY_LIVE_DIR", "")
    monkeypatch.setattr(config, "CONTROL_DATA", str(tmp_path / "control"))
    monkeypatch.setattr(control_app, "_parts", {})
    monkeypatch.setattr(control_app, "_recent_queries", {})
    calls: list[str] = []
    proposal = {"ts": 1.0, "event": "proposal", "proposal_id": "dpp-0001", "proposal": "suspend_destination", "dest_id": "ext-ai",
                "dp_reg_id": "dp-gpt2", "sample_id": "smp-20261212-0001", "request_ref": "a" * 64, "code": "A-MDL"}

    async def fake_arequest(client, method, url, **kw):
        calls.append(url)
        view = url.rsplit("/", 1)[-1].split("?")[0]
        body = {"enabled": True, "view": view, "rows": [proposal] if view == "proposals" else []}
        return SimpleNamespace(status_code=200, json=lambda: body, content=json.dumps(body).encode(), headers={"content-type": "application/json"})

    monkeypatch.setattr(control_app.safe_http, "arequest", fake_arequest)
    priv = issuer.load_private(dp_state / "issuer")
    tok = {k: {"authorization": "Bearer " + mint_kind(priv, k)} for k in ("admin", "auditor", "user")}
    return SimpleNamespace(client=TestClient(control_app.app), tok=tok, calls=calls, trail=lambda: control_app.parts()["trail"],
                           book=lambda: control_app.parts()["book"])


def test_dp17_control_views_need_the_auditor_role_and_are_logged(dpctl):
    c = dpctl.client
    r = c.get("/admin/dp-audit/samples", headers=dpctl.tok["auditor"])
    assert r.status_code == 200 and r.json()["view"] == "samples"
    assert c.get("/v1/dp-audit/registry", headers=dpctl.tok["auditor"]).status_code == 200  # 옛 별칭
    assert c.get("/admin/dp-audit/samples", headers=dpctl.tok["admin"]).status_code == 403  # 관리자도 감사자 역할이 없으면 못 본다
    assert c.get("/admin/dp-audit/samples", headers=dpctl.tok["user"]).status_code == 403
    assert c.get("/admin/dp-audit/nope", headers=dpctl.tok["auditor"]).status_code == 404
    assert c.get("/admin/dp-audit/samples").status_code == 401
    assert all("/v1/dp-audit/" in u for u in dpctl.calls) and len(dpctl.calls) == 2  # 거부한 요청은 core 에 묻지 않았다
    kinds = [r["kind"] for r in dpctl.trail().rows()]
    assert kinds.count("dp_audit_view") == 2 and kinds.count("access_denied") >= 2


def test_dp18_admin_decides_a_proposal_once_and_accepting_suspends_the_destination(dpctl):
    c = dpctl.client
    url = "/admin/dp-audit/proposals/dpp-0001/decide"
    assert c.post(url, json={"decision": "accept"}, headers=dpctl.tok["auditor"]).status_code == 403  # 감사자는 결정하지 않는다
    assert c.post(url, json={"decision": "maybe"}, headers=dpctl.tok["admin"]).status_code == 400
    assert c.post("/admin/dp-audit/proposals/dpp-9999/decide", json={"decision": "accept"}, headers=dpctl.tok["admin"]).status_code == 404
    r = c.post(url, json={"decision": "accept", "reason": "감사 A-MDL"}, headers=dpctl.tok["admin"])
    assert r.status_code == 200 and r.json()["decision"] == "accept" and r.json()["suspended"]
    assert c.post(url, json={"decision": "reject"}, headers=dpctl.tok["admin"]).status_code == 409  # 한 번만
    rows = c.get("/admin/dp-audit/proposals", headers=dpctl.tok["auditor"]).json()["rows"]
    assert rows[0]["decision"] == "accept" and rows[0]["decided_by"] and rows[0]["decided_at"]
    dec = [r for r in dpctl.trail().rows() if r["kind"] == "dp_proposal_decision"]
    assert len(dec) == 1 and dec[0]["dest_id"] == "ext-ai" and "admin-001" not in json.dumps(dec, ensure_ascii=False)


# 12/7 뒤 검토 반영(w3-review-C H-1·H-2·H-3, M-2, L-1) ---------------------------------------------------------------------


def _set_entry(env: Env, reg: str, **changes) -> None:
    """시험 등록부 항목을 바꾸고 감사 서비스를 다시 만든다(core 재기동과 같다)."""
    path = Path(env.env["N2SF_DP_REGISTRY_DIR"]) / f"{reg}.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    path.write_text(json.dumps({**doc, **changes}), encoding="utf-8")
    env.service = env.build_service()


def test_w4_h1_entry_without_tokenizer_is_not_sampled_and_no_bundle_skips_output_binding(tmp_path):
    # 토크나이저가 없으면 노드가 서명 범위 안에 낸 출력 토큰 열과 단말이 받은 글을 맞댈 수 없다(다른 모델 글 + 승인 모델 토큰 열로
    # A-OK 를 받는 우회). 그런 요청은 표본으로 고르지 않고, 고른 뒤 토크나이저가 빠지면 결속 실패로 적지 않고 기다린다
    from backend.audit.bundle import BindingFailure, check_binding

    e = Env(tmp_path, register_teampc=False)
    first = e.run("sess-w4h1-0001")
    held = e.sample(first)  # 수신자가 없어 봉인만 된 표본
    assert held and e.events(held) == ["sampled"]
    _set_entry(e, "dp-mock-gpt2", tokenizer="hf", tokenizer_sha256="e" * 64)  # 토크나이저 파일이 놓이지 않은 hf 항목
    out = e.run("sess-w4h1-0002")
    assert out.action == "PASS" and e.sample(out) is None  # 실시간 판정은 그대로, 표본만 빠진다
    last = e.world.store.dp_rows(events=("excluded",))[-1]
    assert (last["reason"], last["dp_reg_id"]) == ("no_tokenizer", "dp-mock-gpt2")
    st = e.service.stats()
    assert st["why"] == {"excluded:no_tokenizer": 1} and st["registry_active"] == 2 and st["tokenizer_ready"] == 1  # Gemma 형만 준비
    # 묶음 만들기도 토크나이저 없이는 거부한다(표본 선정을 거치지 않은 호출도 결속을 건너뛰지 않는다)
    m = first.audit_material
    sample = {k: m[k] for k in ("sent_certificate", "outbound_body", "node_payload", "evidence_hash")}
    entry = e.service.registry.get("dp-mock-gpt2")
    with pytest.raises(BindingFailure) as caught:
        check_binding(sample, entry, e.world.pipeline.core.importer.node_keys, None)
    assert caught.value.reason == "no_tokenizer"
    # 팀 PC 를 등록해도 이미 고른 표본은 내보내지 않고 기다린다(A-BND 가 아니다). 기한이 지나면 A-EXP 로 닫고 지운다
    e.teampc.register(e.state)
    e.service = e.build_service()
    assert e.service.tick()["exported"] == 0 and e.events(held) == ["sampled"] and e.audit_of(first) is None
    assert e.service.stats()["why"] == {"export:no_tokenizer": 1} and not list(e.outbox.glob("*.age"))
    e.world.clock[0] += 8 * DAY
    assert e.service.tick()["expired"] == 1 and e.audit_of(first)["code"] == "A-EXP" and not e.service.samples.exists(held)


def test_w4_h2_one_unreadable_sample_does_not_stop_import_or_expiry_and_leftovers_are_swept(tmp_path, monkeypatch):
    e = Env(tmp_path, register_teampc=False)
    broken = e.sample(e.run("sess-w4h2-0001"))
    (e.dp_dir / "samples" / f"{broken}.key").unlink()  # 열쇠만 지워진 표본: 열 때마다 SampleStoreError
    good_out = e.run("sess-w4h2-0002")
    good = e.sample(good_out)
    e.teampc.register(e.state)
    e.service = e.build_service()
    assert e.service.tick()["exported"] == 1  # 열리지 않는 표본이 앞에 있어도 다른 표본은 나간다
    assert e.service.stats()["why"] == {"error:export:SampleStoreError": 1} and e.events(good)[-1] == "exported"
    assert e.service.sampler.export(good) is False and e.events(good).count("exported") == 1  # 같은 표본을 두 번 내보내지 않는다(L-1)
    e.teampc.process(e.outbox, e.inbox)
    assert e.service.tick()["attached"] == 1 and e.audit_of(good_out)["code"] == "A-OK"
    e.world.clock[0] += 8 * DAY
    assert e.service.tick()["expired"] == 1  # 열리지 않는 표본도 기한이 지나면 닫고 남은 암호문을 지운다(보관 기한)
    assert not e.service.samples.exists(broken) and e.events(broken)[-2:] == ["expired", "purged"]
    # 결과를 붙인 뒤 평문 삭제가 실패하면 대장은 닫힌 채 평문이 남는다 → 다음 주기의 쓸어내기가 지운다
    third_out = e.run("sess-w4h2-0003")
    third = e.sample(third_out)
    e.teampc.process(e.outbox, e.inbox)

    def fail(sample_id):
        raise OSError("disk")

    monkeypatch.setattr(e.service.samples, "purge", fail)
    tick = e.service.tick()
    assert tick["attached"] == 1 and tick["swept"] == 0 and e.audit_of(third_out)["code"] == "A-OK"
    assert e.service.samples.exists(third) and (e.outbox / f"{third}.bundle.age").exists() and "purged" not in e.events(third)
    assert e.service.importer.counts["purge_failed"] >= 1
    monkeypatch.undo()
    assert e.service.tick()["swept"] == 1
    assert not e.service.samples.exists(third) and not (e.outbox / f"{third}.bundle.age").exists() and e.events(third)[-1] == "purged"
    assert e.service.tick()["swept"] == 0


def test_w4_h3_registered_model_without_gen_meta_or_repeated_a_bnd_raises_one_node_check(env):
    # 승인 모델로 응답한다는 노드가 n2sf_gen 을 빼거나 틀리게 내면 감사를 피한다. 같은 목적지에서 되풀이되면 노드 점검 제안(닫는
    # 방향 제안만, 사람이 결정)을 한 번 만들고, 주간 대장에 목적지별 건수를 보인다
    dest = None
    for i in range(4):
        out = env.run(f"sess-w4h3-{i:04d}", gen_meta=False)
        dest = out.audit_material["dest_id"]
        assert out.action == "PASS" and env.sample(out) is None
    rows = env.world.store.dp_rows(events=("excluded",))
    assert [(r["reason"], r.get("dp_reg_id")) for r in rows] == [("no_gen_meta", "dp-mock-gpt2")] * 4
    props = env.service.proposals_view()
    assert [(p["proposal"], p.get("code"), p.get("reason"), p["dest_id"]) for p in props] == [("check_node", None, "no_gen_meta", dest)]
    legacy = env.run("sess-w4h3-0100", engine=MockEngine(ROOT / "lab" / "models" / "mock-llm-1.weights.json"))
    assert env.sample(legacy) is None and env.world.store.dp_rows(events=("excluded",))[-1].get("dp_reg_id") is None  # 미등록 모델은 세지 않는다
    for i in range(2):  # 출력 토큰 열을 서명된 응답과 다르게 낸 노드: A-BND 두 번
        material = dict(env.run(f"sess-w4h3-b{i:03d}").audit_material)
        payload = json.loads(json.dumps(material["node_payload"]))
        payload["n2sf_gen"]["output_token_ids"][0] += 1
        material["node_payload"] = payload
        assert env.service.after_response(AuditMaterial(**material)) is not None
    props = env.service.proposals_view()
    assert [(p["proposal"], p.get("code"), p.get("reason")) for p in props] == [("check_node", None, "no_gen_meta"), ("check_node", "A-BND", None)]
    assert env.service.weekly_view()["node_checks"] == {dest: {"no_gen_meta": 4, "A-BND": 2}}
    assert all(p["proposal"] != "suspend_destination" for p in props)  # 정지는 사람이 control 에서만 한다


def test_w4_m2_entry_without_vk_is_not_a_sampling_target_and_results_need_a_known_vk(env):
    out = env.run("sess-w4m2-0001")
    sid = env.sample(out)
    [good] = env.teampc.process(env.outbox, env.inbox)
    _set_entry(env, "dp-mock-gpt2", vk_sha256=None)  # status 는 active 인데 검증 키 해시가 없는 항목
    assert env.service.registry.get("dp-mock-gpt2").active is False
    assert env.service.importer.import_result(good) == (False, "vk") and env.audit_of(out) is None
    assert env.sample(env.run("sess-w4m2-0002")) is None
    assert env.world.store.dp_rows(events=("excluded",))[-1]["reason"] == "not_registered"
    assert sid and env.events(sid) == ["sampled", "exported", "rejected"]  # 붙이지 않고 거부 사유만 남는다(표본은 대기 그대로)
