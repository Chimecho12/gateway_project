"""반입 판정 순서 시험(FR-VER-02·05·06·07, FR-NOD-03·04, NFR-PER-04).

순서: 1 D-EVI(증거 형식) -> 2 D-FNO(승인 노드·서명) -> 3 D-DRF(승인 모델 해시) -> 4 D-SWP(확인서·본문 결합)
      -> 5 D-RPL(번호·시간 창) -> 6 D-EVI(응답 해시). 첫 실패 하나만 기록하고 응답을 들이지 않는다.
"""
from __future__ import annotations

import asyncio
import copy
import statistics

import pytest

from backend.common.binding import EVIDENCE_FIELD
from backend.common.signing import SigningKey, sign_detached
from backend.gateway.core.import_judge import SentContext
from backend.node.evidence import attach, build_evidence
from testkit.clients.fake_node import RESPONSE_TEXT, FakeNode
from testkit.clients.manifest_client import ManifestClient
from testkit.fixtures import MOCK_MODEL_HASH, MOCK_MODEL_ID, build_world


@pytest.fixture()
def world():
    return build_world()


@pytest.fixture()
def client(world):
    return ManifestClient(world.catalog, world.documents, world.user_keys["user-001"])


def passed(world, client, session="sess-imp0-0001", text="짧게."):
    d = world.pipeline.evaluate(client.request("TPL-FREE-01", session).free_text(text).build())
    assert d.action == "PASS"
    return d


def response() -> dict:
    return {"choices": [{"index": 0, "message": {"role": "assistant", "content": RESPONSE_TEXT}}], "model": MOCK_MODEL_ID}


def payload_for(world, d, *, key=None, model_id=MOCK_MODEL_ID, model_hash=MOCK_MODEL_HASH, cert=None, body=None) -> dict:
    resp = response()
    ev = build_evidence(
        key or world.node_keys["NODE-EXT-01"],
        cert=cert or d.certificate.cert,
        salt_hex=d.certificate.salt_hex,
        body=body or d.outbound_body,
        response=resp,
        model_id=model_id,
        model_hash=model_hash,
        clock=lambda: world.clock[0],
    )
    return attach(resp, ev)


def resign(world, payload: dict, **changes) -> dict:
    ev = {k: v for k, v in payload[EVIDENCE_FIELD].items() if k != "sig"}
    ev.update(changes)
    return {**payload, EVIDENCE_FIELD: sign_detached(world.node_keys["NODE-EXT-01"], ev)}


def judge(world, d, payload):
    dest = world.policy.current().destinations["ext-ai"]
    return world.pipeline.core.importer.judge(SentContext.from_certificate(d.certificate.cert), dest, payload)


def test_imp00_matching_evidence_is_accepted(world, client):
    d = passed(world, client)
    r = judge(world, d, payload_for(world, d))
    assert r.ok and r.code is None and r.step == 0 and r.model_id == MOCK_MODEL_ID and r.node_kid == "NODE-EXT-01"
    assert r.latency_ms >= 0 and len(r.evidence_hash) == 64


@pytest.mark.parametrize("case", ["missing", "not_object", "missing_field", "wrong_version", "payload_not_object"])
def test_imp01_missing_or_malformed_evidence_is_d_evi(world, client, case):
    d = passed(world, client)
    p = payload_for(world, d)
    if case == "missing":
        p.pop(EVIDENCE_FIELD)
    elif case == "not_object":
        p[EVIDENCE_FIELD] = "signed"
    elif case == "missing_field":
        p[EVIDENCE_FIELD].pop("model_hash")
    elif case == "wrong_version":
        p[EVIDENCE_FIELD]["evidence_version"] = "0"
    elif case == "payload_not_object":
        p = ["not", "a", "dict"]  # type: ignore[assignment]
    r = judge(world, d, p)
    assert (r.ok, r.code, r.step) == (False, "D-EVI", 1)


@pytest.mark.parametrize("case", ["rogue_kid", "forged_signature", "other_destination_kid"])
def test_imp02_unapproved_node_or_bad_signature_is_d_fno(world, client, case):
    d = passed(world, client)
    if case == "rogue_kid":
        p = payload_for(world, d, key=SigningKey.generate("NODE-ROGUE-01"))
    elif case == "forged_signature":
        p = payload_for(world, d, key=SigningKey.generate("NODE-EXT-01"))  # 승인된 kid 를 쓰는 다른 열쇠
    else:
        p = payload_for(world, d, key=world.node_keys["NODE-INT-01"])  # 내부 노드 열쇠로 외부 목적지 응답
    r = judge(world, d, p)
    assert (r.code, r.step) == ("D-FNO", 2)


@pytest.mark.parametrize("case", ["wrong_hash", "unapproved_model"])
def test_imp03_unapproved_model_is_d_drf(world, client, case):
    d = passed(world, client)
    p = payload_for(world, d, model_hash="0" * 64) if case == "wrong_hash" else payload_for(world, d, model_id="mock-llm-2")
    r = judge(world, d, p)
    assert (r.code, r.step) == ("D-DRF", 3)


def test_imp04_evidence_for_another_certificate_or_body_is_d_swp(world, client):
    d1 = passed(world, client, "sess-imp0-0004")
    d2 = passed(world, client, "sess-imp0-0005", text="다른 요청")
    assert judge(world, d1, payload_for(world, d2)).code == "D-SWP"  # 다른 확인서의 증거
    other_body = copy.deepcopy(d1.outbound_body)
    other_body["messages"][-1]["content"] += " 덧붙임"
    assert judge(world, d1, payload_for(world, d1, body=other_body)).code == "D-SWP"  # 다른 본문을 처리한 증거


def test_imp05_nonce_window_and_replay_is_d_rpl(world, client):
    d = passed(world, client)
    assert judge(world, d, resign(world, payload_for(world, d), nonce="0" * 32)).code == "D-RPL"
    late = d.certificate.cert["expires_at"] + 60
    assert judge(world, d, resign(world, payload_for(world, d), processed_at=late)).code == "D-RPL"
    p = payload_for(world, d)
    assert judge(world, d, p).ok
    r = judge(world, d, p)  # 같은 증거를 다시 들이밀면 번호가 이미 쓰였다
    assert (r.code, r.step) == ("D-RPL", 5)


def test_imp06_response_changed_after_signing_is_d_evi(world, client):
    d = passed(world, client)
    p = payload_for(world, d)
    p["choices"][0]["message"]["content"] += " (바꾼 내용)"
    r = judge(world, d, p)
    assert (r.code, r.step) == ("D-EVI", 6)


def test_imp07_only_first_failure_is_reported(world, client):
    d = passed(world, client)
    p = payload_for(world, d, model_hash="0" * 64)  # 3단계 실패
    p["choices"][0]["message"]["content"] += " (바꾼 내용)"  # 6단계 실패도 있음
    r = judge(world, d, p)
    assert (r.code, r.step) == ("D-DRF", 3)
    assert r.record()["code"] == "D-DRF"


@pytest.mark.parametrize("mode,code", [("no_evidence", "D-EVI"), ("rogue_kid", "D-FNO"), ("bad_sig", "D-FNO"), ("wrong_model", "D-DRF"), ("swap_response", "D-EVI")])
def test_imp08_pipeline_blocks_response_with_single_import_code(world, client, mode, code):
    body = client.request("TPL-FREE-01", "sess-imp0-0008").free_text("짧게.").build()
    out = asyncio.run(world.pipeline.handle(body, FakeNode(world, mode)))
    assert out.action == "BLOCK" and out.codes == [code] and out.content is None
    stages = {s["stage"]: s for s in out.record["stages"]}
    assert stages["import"]["result"] == "block" and stages["import"]["codes"] == [code] and stages["deliver"]["result"] == "not_reached"
    assert out.record["detail"]["import"]["code"] == code
    # 들이지 않은 응답은 응답 원장에 남지 않는다(세션 하한 그대로)
    assert world.sessions.floor(body["n2sf_manifest"]["session"]["session_id"]).name == "O"


def test_imp09_replayed_response_for_new_request_is_rejected(world, client):
    node = FakeNode(world, "replay")
    first = asyncio.run(world.pipeline.handle(client.request("TPL-FREE-01", "sess-imp0-0009").free_text("첫 요청").build(), node))
    second = asyncio.run(world.pipeline.handle(client.request("TPL-FREE-01", "sess-imp0-0010").free_text("둘째 요청").build(), node))
    assert first.action == "PASS"
    assert second.action == "BLOCK" and second.codes == ["D-SWP"]


def test_nfr_per_04_import_judgement_latency(world, client):
    """NFR-PER-04: 반입 판정 p95 30ms 이하(60건)."""
    samples = []
    for i in range(60):
        d = passed(world, client, f"sess-perf-{i:04d}")
        r = judge(world, d, payload_for(world, d))
        assert r.ok
        samples.append(r.latency_ms)
    p95 = statistics.quantiles(samples, n=20)[18]
    assert p95 <= 30.0, p95
