"""노드 공격 훅·경로 비교(FR-TST-02·03·08, FR-ENC-03).

R01 model_swap -> D-DRF, R02 stale_replay -> D-RPL, R02b replay_verbatim -> D-SWP(고정 순서상 4단계),
R03 foreign_key -> D-FNO, R04 skip_precheck -> D-SWP, C06 tamper_body -> B-TRN·N-DIG, C07 swap_response -> D-EVI.
경로 ②(OHTTP 단독, 실험 정책)에서는 같은 훅이 모두 통과한다(탐지 못함).
"""
from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from backend.common.binding import EVIDENCE_FIELD
from backend.gateway.core.pipeline import SendResult
from backend.gateway.sdpn import SdpnState
from backend.node.runtime import MODES, ROGUE_KID, NodeRuntime
from backend.node.serving.engine import MockEngine
from testkit.clients.manifest_client import ManifestClient
from testkit.fixtures import MOCK_MODEL_HASH, build_world

ROOT = Path(__file__).resolve().parents[2]
PRIMARY = ROOT / "lab" / "models" / "mock-llm-1.weights.json"
SWAP = ROOT / "lab" / "models" / "mock-llm-2.weights.json"


class RuntimeSender:
    """core 6단계 송신 자리. 실제 노드 처리 흐름(NodeRuntime)으로 보낸다."""

    def __init__(self, world, mode: str = "normal", accept_uncertified: bool = False) -> None:
        self.rt = NodeRuntime(key=world.node_keys["NODE-EXT-01"], precheck=world.node_ext, engine=MockEngine(PRIMARY),
                              swap_engine=lambda: MockEngine(SWAP), accept_uncertified=accept_uncertified, clock=lambda: world.clock[0])
        self.rt.set_mode(mode)

    async def __call__(self, dest, envelope: dict, path_mode: str) -> SendResult:
        status, payload = self.rt.handle(envelope["certificate"], envelope["salt"], envelope["body"])
        return SendResult(status, payload, None, "relay-test-1", "ohttp")


def body(client, session: str) -> dict:
    return client.request("TPL-SUMMARY-01", session, model="ext-gpt2").slot("length", "3문장").slot("lang", "한국어로").document("D-1001").free_text("짧게 요약해 주세요.").build()


def send(world, client, sender, session: str, transport: str | None = None):
    meta = world.pipeline.experimental_meta(transport) if transport in ("plain", "ohttp-only") else world.pipeline.meta(transport)
    return asyncio.run(world.pipeline.handle(body(client, session), sender, meta))


@pytest.fixture()
def world():
    return build_world()


@pytest.fixture()
def client(world):
    return ManifestClient(world.catalog, world.documents, world.user_keys["user-001"])


def test_external_model_cannot_override_an_internal_route(world, client, monkeypatch):
    # The fixture policy names its internal route int-llm. The VM policy uses int-ai.
    monkeypatch.setattr("backend.gateway.core.pipeline.INTERNAL_MODEL", "int-llm")
    world.pipeline.core.sdpn = SdpnState(None)
    q = (client.request("TPL-SUMMARY-01", "sess-choice-0002", model="ext-gpt2")
         .slot("length", "3문장").slot("lang", "한국어로").document("D-2001", claimed="S")
         .free_text("요약해 주세요.").build(claimed_grade="S"))
    result = world.pipeline.evaluate(q | {"external_model": "gemma-3-270m-it"})
    assert result.action == "PASS" and "S-INT" in result.codes
    assert result.destination.dest_id == "int-ai" and result.outbound_body["model"] == "int-llm"
    assert "external_model" not in result.outbound_body


def test_hk00_engine_hash_matches_approved_mock_and_modes_listed(world):
    assert MockEngine(PRIMARY).model_hash == MOCK_MODEL_HASH and MockEngine(SWAP).model_hash != MOCK_MODEL_HASH
    assert {"model_swap", "stale_replay", "foreign_key", "skip_precheck", "tamper_body", "swap_response"} <= set(MODES)
    with pytest.raises(ValueError):
        RuntimeSender(world).rt.set_mode("unknown")


def test_hk01_normal_passes(world, client):
    out = send(world, client, RuntimeSender(world), "sess-hk01-0001")
    assert out.action == "PASS" and out.record["evidence_hash"]


def test_model_choice_is_per_request_and_bound_to_evidence():
    choices = ("gemma-3-270m-it", "gpt2")
    w = build_world(extra_models=tuple((m, MOCK_MODEL_HASH) for m in choices))
    c = ManifestClient(w.catalog, w.documents, w.user_keys["user-001"])
    sender = RuntimeSender(w)
    sender.rt.engines.update({m: MockEngine(PRIMARY, model_id=m) for m in choices})
    for i, model in enumerate((*choices, None, choices[0])):
        question = body(c, f"sess-model-{i:04d}")
        if model:
            question["external_model"] = model
        out = asyncio.run(w.pipeline.handle(question, sender, w.pipeline.meta()))
        assert out.action == "PASS"
        assert out.audit_material["model_id"] == (model or sender.rt.engine.model_id)
        assert out.audit_material["outbound_body"].get("external_model") == model
    # A different approved engine must not satisfy a pinned request.
    sender.rt.engines[choices[0]] = sender.rt.engines[choices[1]]
    out = asyncio.run(w.pipeline.handle(body(c, "sess-selected-0001") | {"external_model": choices[0]}, sender, w.pipeline.meta()))
    assert out.action == "BLOCK" and out.codes == ["D-DRF"]


@pytest.mark.parametrize(("model", "code"), [("gpt2", "B-APV"), ("other", "B-SCH"), (None, "B-SCH")])
def test_model_choice_rejected_before_egress(world, client, model, code):
    sender = RuntimeSender(world)
    out = asyncio.run(world.pipeline.handle(body(client, "sess-choice-0001") | {"external_model": model}, sender, world.pipeline.meta()))
    assert out.action == "BLOCK" and code in out.codes
    assert sender.rt.last is None


def test_hk02_r01_model_swap_is_d_drf(world, client):
    out = send(world, client, RuntimeSender(world, "model_swap"), "sess-hk02-0001")
    assert out.action == "BLOCK" and out.codes == ["D-DRF"]


def test_hk03_r02_stale_replay_is_d_rpl_and_verbatim_is_d_swp(world, client):
    sender = RuntimeSender(world, "stale_replay")
    first = send(world, client, sender, "sess-hk03-0001")  # 기억이 없으면 정상 처리하고 기억한다
    assert first.action == "PASS"
    second = send(world, client, sender, "sess-hk03-0002")
    assert second.action == "BLOCK" and second.codes == ["D-RPL"]
    sender.rt.set_mode("replay_verbatim")
    third = send(world, client, sender, "sess-hk03-0003")
    assert third.action == "BLOCK" and third.codes == ["D-SWP"]


def test_hk04_r03_foreign_key_is_d_fno(world, client):
    sender = RuntimeSender(world, "foreign_key")
    out = send(world, client, sender, "sess-hk04-0001")
    assert out.action == "BLOCK" and out.codes == ["D-FNO"]
    assert sender.rt.rogue_key.key_id == ROGUE_KID


def test_hk05_r04_skip_precheck_with_tampered_body_is_d_swp(world, client):
    out = send(world, client, RuntimeSender(world, "skip_precheck"), "sess-hk05-0001")
    assert out.action == "BLOCK" and out.codes == ["D-SWP"]


def test_hk06_c06_tamper_body_is_caught_by_precheck_and_c07_by_evidence(world, client):
    out = send(world, client, RuntimeSender(world, "tamper_body"), "sess-hk06-0001")
    assert out.action == "BLOCK" and out.codes == ["B-TRN", "N-DIG"]
    out = send(world, client, RuntimeSender(world, "swap_response"), "sess-hk06-0002")
    assert out.action == "BLOCK" and out.codes == ["D-EVI"]


def test_hk06b_only_honest_exchanges_feed_replay_hooks(world, client):
    sender = RuntimeSender(world, "model_swap")
    send(world, client, sender, "sess-hk06b-001")
    assert sender.rt.last is None  # 공격 모드의 교환은 재사용 재료로 기억하지 않는다


@pytest.mark.parametrize("mode", ["model_swap", "stale_replay", "foreign_key", "tamper_body", "swap_response"])
def test_hk07_path2_does_not_detect_node_side_attacks(mode):
    w = build_world(ohttp_only=True)
    c = ManifestClient(w.catalog, w.documents, w.user_keys["user-001"])
    sender = RuntimeSender(w, "normal", accept_uncertified=True)
    assert send(w, c, sender, "sess-hk07-0000", "ohttp-only").action == "PASS"
    sender.rt.set_mode(mode)
    out2 = send(w, c, sender, "sess-hk07-0001", "ohttp-only")
    assert out2.action == "PASS" and out2.record["experimental"] is True and out2.record["evidence_hash"] is None
    if mode == "stale_replay":
        send(w, c, sender, "sess-hk07-0002")  # 경로 ③ 은 nonce 있는 기억을 새로 만든 뒤 재사용한다
    out3 = send(w, c, sender, "sess-hk07-0003")
    assert out3.action == "BLOCK"


def test_hk08_uncertified_requests_rejected_unless_switched_on(world):
    sender = RuntimeSender(world)
    status, payload = sender.rt.handle(None, None, {"messages": [{"role": "user", "content": "x"}]})
    assert status == 403 and payload == {"error": {"code": "N-SIG"}}
    sender.rt.accept_uncertified = True
    status, payload = sender.rt.handle(None, None, {"messages": [{"role": "user", "content": "x"}]})
    assert status == 200 and EVIDENCE_FIELD not in payload


def test_hk09_plain_pass_is_noted_as_experimental_policy(world, client):
    out = send(world, client, RuntimeSender(world), "sess-hk09-0001", "plain")
    assert out.action == "PASS"
    cert_stage = next(s for s in out.record["stages"] if s["stage"] == "certificate")
    assert "plain_allowed" in cert_stage["note"] and out.record["policy_version"]
