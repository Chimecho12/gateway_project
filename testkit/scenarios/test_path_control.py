"""송신 검사·경로 관제·제어(FR-ENC-10, IF-API-11, FR-PTH-01·03·04·05·06·07·10, GOV-POL-01·03, PC01·PC02).

GD  TransportGuard: B-PTH(PC01)·B-KEY·B-IDN, 실패·무응답·이상 반환은 B-ERR(보내지 않음)
PM  pathmon: 이벤트 검사·집계·요청 추적·OHTTP 상태·규칙 상태, 자동 동작은 닫는 방향만
PC  PC02 끝까지: R01 -> D-DRF -> 정지 -> B-APV -> 승인 재개 -> PASS
CT  control 승인: 같은 계정 작성·승인 거부, 서명 없는 재개 무시, 이력 보존
OB  시험 관측: 기관 식별 필드 '이름'만, v1 밖 필드 거부, 배너
PL  운영 중 정책: 서명된 판만 다시 읽고 틀린 서명은 이전 판 유지
"""
from __future__ import annotations

import asyncio
import gzip
import json
import secrets
import time
from pathlib import Path

import httpx
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from backend.common import http as safe_http
from backend.common.canonical import canonical_json, hmac_hex
from backend.common.observation import BANNER, ObservationLog, inst_fields, inst_fields_prev, read_records, record
from backend.common.policy import append_status, effective_status, finalize_source, load_bundle, read_status, sign_bundle
from backend.common.policy_live import BundleWatcher
from backend.common.signing import KeyRing, SigningKey
from backend.common.telemetry import SENT_AT_HEADER, SIGNATURE_HEADER, SOURCE_HEADER, EventAuthenticator, TelemetryEmitter, sign
from backend.control.approvals import Actor, ApprovalBook, ApprovalError, actor_ref
from backend.control.observations import ObservationStore, clean
from backend.gateway.egress.guard import CompositeGuard, IdentityHygieneCheck, KeyPinCheck, PlaintextDowngradeCheck, from_env, guarded_check
from backend.pathmon.monitor import RULES, AutoAction, ControlProposal, Pathmon
from lab.services.admin import loopback_only
from lab.tools import policy as policy_tool
from lab.tools.policy import build as build_variant
from testkit.clients.manifest_client import ManifestClient
from testkit.fixtures import TEST_KEY_CONFIG_SHA256, build_world, policy_source
from testkit.scenarios.test_node_hooks import RuntimeSender, send

ROOT = Path(__file__).resolve().parents[2]
TRANSPORT = {"mode": "ohttp_required", "relays": [{"relay_id": "relay-lab-1", "operator": "x", "role": "ohttp_relay"}],
             "key_pins": [{"dest_id": "ext-ai", "key_id": 1, "config_sha256": "a" * 64}], "padding": {"enabled": False, "bucket_bytes": 0},
             "unencapsulated_response": "discard"}


def ctx(transport="ohttp", **kw):
    return {"dest_id": "ext-ai", "transport": transport, "relay_id": "relay-lab-1", "key_id": 1, "headers": ["content-type"], **kw}


# GD TransportGuard -----------------------------------------------------------


def test_gd01_plain_under_ohttp_required_is_b_pth_and_allowed_only_by_policy():
    g = from_env("path")
    assert g.check(ctx("plain"), None, TRANSPORT) == "B-PTH"
    assert g.check(ctx("plain"), None, {**TRANSPORT, "mode": "plain_allowed"}) is None
    assert g.check(ctx("ohttp"), "a" * 64, TRANSPORT) is None
    assert g.check(ctx("ohttp-only", experiments={"ohttp_only": False}), "a" * 64, TRANSPORT) == "B-PTH"
    assert g.check(ctx("ohttp-only", experiments={"ohttp_only": True}), "a" * 64, TRANSPORT) is None
    assert g.check(ctx("ohttp", relay_id="relay-x"), "a" * 64, TRANSPORT) == "B-PTH"
    assert g.check(ctx("carrier-pigeon"), None, TRANSPORT) == "B-PTH"


def test_gd02_key_pin_check_is_on_by_default_and_fails_closed():
    assert from_env("path").names == ["path", "key", "idn"]  # path → key → idn 은 설정과 무관(R2-M3, D1 FR-ENC-05)
    assert KeyPinCheck().check(ctx(), "b" * 64, TRANSPORT) == "B-KEY"
    assert KeyPinCheck().check(ctx(), "a" * 64, TRANSPORT) is None
    assert KeyPinCheck().check(ctx(), None, TRANSPORT) == "B-KEY"  # 키 설정을 받지 못함
    assert KeyPinCheck().check(ctx(key_id=2), "a" * 64, TRANSPORT) == "B-KEY"  # key_id 가 핀과 다름
    assert KeyPinCheck().check(ctx(dest_id="other"), "a" * 64, TRANSPORT) == "B-KEY"  # 핀이 없는 목적지
    assert KeyPinCheck().check(ctx("plain"), None, TRANSPORT) is None  # 평문은 path 검사 몫
    assert IdentityHygieneCheck().check(ctx(headers=["content-type", "Authorization"]), None, TRANSPORT) == "B-IDN"
    full = from_env("path,key,idn")
    assert full.check(ctx(headers=["cookie"]), "a" * 64, TRANSPORT) == "B-IDN"
    with pytest.raises(ValueError):
        from_env("path,unknown")


def test_gd03_guard_failure_timeout_or_bad_return_is_b_err():
    class Boom:
        def check(self, *a):
            raise RuntimeError("x")

    class Slow:
        def check(self, *a):
            time.sleep(0.5)

    class Weird:
        def check(self, *a):
            return "PASS"

    run = lambda g, t=1.0: asyncio.run(guarded_check(g, ctx(), "a" * 64, TRANSPORT, timeout=t))  # noqa: E731
    assert run(Boom()) == "B-ERR" and run(Slow(), 0.05) == "B-ERR" and run(Weird()) == "B-ERR"
    assert run(CompositeGuard([PlaintextDowngradeCheck()])) is None


def test_gd04_egress_does_not_send_when_guard_blocks(monkeypatch):
    from lab.services import egress_app

    w = build_world()
    bundle = load_bundle(sign_bundle(w.policy_key, policy_source(mode="ohttp_required")), KeyRing([w.policy_key.verify_key()]))
    monkeypatch.setattr(egress_app, "_parts", {"key_config": b"k", "key_config_sha256": TEST_KEY_CONFIG_SHA256,
                                               "watch": BundleWatcher(None, KeyRing(), bundle)})
    called = []
    monkeypatch.setattr(egress_app.safe_http, "arequest", lambda *a, **k: called.append(a))
    env = egress_app.Envelope(certificate={"x": 1}, salt="00", body={"messages": []}, transport="plain", dest_id="ext-ai")
    result = asyncio.run(egress_app._send(env, bundle))
    assert result["transport_code"] == "B-PTH" and result["resp_kind"] == "none" and called == []


def test_egress_rejects_internal_certificate_and_unsigned_experiment(monkeypatch):
    from lab.services import egress_app

    w = build_world(ohttp_only=True)
    manifest = ManifestClient(w.catalog, w.documents, w.user_keys["user-001"])
    body = manifest.request("TPL-FREE-01", "sess-reject-0001").free_text("안녕하세요").build()
    issued = w.pipeline.evaluate(body)
    assert issued.certificate is not None
    bundle = w.policy.current()
    monkeypatch.setattr(egress_app, "_parts", {"key_config_sha256": TEST_KEY_CONFIG_SHA256, "core_key": secrets.token_bytes(32),
                                               "boundary_ring": w.boundary_ring, "watch": BundleWatcher(None, KeyRing(), bundle)})
    called = []
    monkeypatch.setattr(egress_app.safe_http, "arequest", lambda *a, **k: called.append(a))
    env = {"certificate": issued.certificate.cert, "salt": issued.certificate.salt_hex,
           "body": issued.outbound_body, "transport": "plain", "dest_id": "ext-ai"}
    with TestClient(egress_app.app) as client:
        denied = client.post("/send", json={"body": issued.outbound_body, "transport": "ohttp-only", "dest_id": "ext-ai"})
        assert denied.json()["transport_code"] == "B-PTH"
    denied = asyncio.run(egress_app._send(egress_app.Envelope(**env), bundle))
    assert denied["transport_code"] == "B-IDN"
    assert called == []


# PM pathmon --------------------------------------------------------------------


def _event(stage="import", verdict="block", codes=("D-DRF",), source="core", **kw):
    e = {"event_version": "3", "ts": time.time(), "source": source, "stage": stage, "verdict": verdict, "request_ref": "a" * 64,
         "terminal_ref": "b" * 64, "actor_ref": None, "transport": "ohttp", "relay_id": None, "dest_id": "ext-ai", "key_id": 1, "key_config_sha256": "c" * 64,
         "attestation": None, "req_bytes_bucket": 1024, "resp_kind": "ohttp", "latency_ms": 1.0, "codes": list(codes), "policy_version": None}
    e.update(kw)
    return e


@pytest.fixture()
def mon_world(tmp_path):
    w = build_world(status_path=tmp_path / "policy_status.json", telemetry=TelemetryEmitter(None, "core"))
    ring = KeyRing([w.resume_key.verify_key()])  # 재개 검증은 재개 전용 링(R2-M4)
    mon = Pathmon(w.policy.current, ring, tmp_path / "policy_status.json", {"key_id": 1, "key_config_sha256": TEST_KEY_CONFIG_SHA256})
    return w, mon, ring


def test_pm01_invalid_events_are_rejected_and_rules_listed(mon_world):
    _, mon, _ = mon_world
    assert mon.ingest({"event_version": "1"}) is False and mon.ingest("x") is False
    rules = {r["rule_id"]: r for r in mon.rules.rules_view()}
    assert list(rules) == [f"PC0{i}" for i in range(1, 10)] and len(RULES) == 9
    assert rules["PC01"]["state"] == "idle" and rules["PC03"]["state"] == "idle"
    # 화면의 구현 표시는 실제 검사와 같다(FR-PTH-05): PC03 키 핀, PC04 식별 위생, PC05 릴레이 창, PC06 운영 주체, PC07 반입 창,
    # PC08 게시값 비교, PC09 패딩(D6 에서 PC05~PC07 을 채웠다)
    assert all(v["implemented"] for v in rules.values())
    assert all(rules[r]["state"] == "idle" for r in ("PC05", "PC06", "PC07"))


def test_pathmon_requires_fresh_source_bound_event_for_suspension(mon_world, monkeypatch):
    from lab.services import pathmon_app

    w, mon, _ = mon_world
    keys = {source: secrets.token_bytes(32) for source in ("core", "egress")}
    authenticator = EventAuthenticator(keys)
    monkeypatch.setattr(pathmon_app, "_parts", {"mon": mon})
    monkeypatch.setattr(pathmon_app, "event_authenticator", lambda state: authenticator)
    event = _event(policy_version=w.policy.current().policy_version)
    raw = canonical_json(event)

    def headers(source: str, raw: bytes, signer: str | None = None, sent_at: int | None = None):
        sent = str(int(time.time()) if sent_at is None else sent_at)
        return {SOURCE_HEADER: source, SIGNATURE_HEADER: sign(keys[signer or source], raw, sent), SENT_AT_HEADER: sent}

    with TestClient(pathmon_app.app) as client:
        assert client.post("/v1/events", content=raw).status_code == 401
        assert client.post("/v1/events", content=raw, headers=headers("core", raw, signer="egress")).status_code == 401
        assert client.post("/v1/events", content=raw, headers=headers("egress", raw)).status_code == 401
        v1 = {SOURCE_HEADER: "core", SIGNATURE_HEADER: hmac_hex(keys["core"], raw)}  # 전송 시각 없는 판 1 서명
        assert client.post("/v1/events", content=raw, headers=v1).status_code == 401
        # 신선도는 서명에 든 전송 시각으로 본다(R2-M2): 전송 시각이 창 밖이면 거부
        assert client.post("/v1/events", content=raw, headers=headers("core", raw, sent_at=int(time.time()) - 120)).status_code == 401
        old = canonical_json({**event, "ts": time.time() - 4000})  # 큐에서 한 시간 넘게 기다린 이벤트
        assert client.post("/v1/events", content=old, headers=headers("core", old)).status_code == 401
        wrong_stage_source = canonical_json({**event, "source": "egress"})
        assert client.post("/v1/events", content=wrong_stage_source, headers=headers("egress", wrong_stage_source)).status_code == 202
        assert mon.rules.dest_status()["ext-ai"] == "active"
        assert not mon.rules.actions
        h = headers("core", raw)
        assert client.post("/v1/events", content=raw, headers=h).status_code == 202
        assert mon.rules.dest_status()["ext-ai"] == "suspended"
        assert client.post("/v1/events", content=raw, headers=h).status_code == 401  # 같은 서명 재전송
        assert len(mon.rules.actions) == 1
        assert authenticator.stats()["rejected_by_reason"]["replay"] == 1


def test_pm02_pc01_b_pth_event_records_rule_hit_with_policy_version(mon_world):
    w, mon, _ = mon_world
    pv = w.policy.current().policy_version
    assert mon.ingest(_event(stage="certificate", codes=["B-PTH"], transport="plain", policy_version=pv))
    rules = {r["rule_id"]: r for r in mon.rules.rules_view()}
    assert rules["PC01"]["state"] == "triggered" and rules["PC01"]["last_policy_version"] == pv
    assert mon.rules.actions[-1].kind == "block" and mon.rules.hit_log[-1]["request_ref"] == "a" * 64


def test_pc02_actions_api_attributes_existing_suspension_to_core(mon_world, monkeypatch):
    from lab.services import pathmon_app

    w, mon, _ = mon_world
    version = w.policy.current().policy_version
    w.policy.suspend_on_import("ext-ai", "D-DRF")
    assert mon.ingest(_event(policy_version=version))
    monkeypatch.setattr(pathmon_app, "_parts", {"mon": mon})
    response = TestClient(pathmon_app.app).get("/v1/actions")
    action, = response.json()["auto_actions"]
    assert action["rule_id"] == "PC02" and action["applied"] is False
    assert action["applied_by"] == "core" and "core" in action["result"]
    assert len(read_status(mon.rules.status_path)) == 1


def test_pm03_auto_actions_only_close_and_proposals_only_open():
    with pytest.raises(ValueError):
        AutoAction(1, "PC02", "resume_destination", "ext-ai", "D-DRF", None, 0.0, True, "")
    with pytest.raises(ValueError):
        ControlProposal(1, "PC02", "suspend_destination", "ext-ai", "D-DRF", 0.0)


def test_pm04_flow_trace_and_ohttp_status_have_no_raw_text(mon_world):
    w, mon, _ = mon_world
    pv = w.policy.current().policy_version
    for e in [_event(stage="auth", verdict="pass", codes=[], policy_version=pv),
              _event(stage="send", verdict="pass", codes=[], policy_version=pv),
              _event(stage="egress_sent", verdict="pass", codes=[], source="egress", relay_id="relay-lab-1", policy_version=pv,
                     key_config_sha256=TEST_KEY_CONFIG_SHA256),
              _event(stage="egress_failed", verdict="block", codes=["T-RES"], source="egress", relay_id="relay-lab-1", resp_kind="unencapsulated",
                     policy_version=pv, key_config_sha256=TEST_KEY_CONFIG_SHA256),
              _event(stage="import", verdict="pass", codes=[], policy_version=pv)]:
        assert mon.ingest(e)
    flow = mon.flow()
    seg = {s["segment_id"]: s for s in flow["segments"]}
    assert seg["terminal-core"]["count"] == 1 and seg["egress-relay"]["count"] == 2 and seg["relay-node"]["count"] == 2
    relays = {r["relay_id"]: r for r in flow["relays"]}
    # 정책의 릴레이(주·예비)가 먼저, 관측만 된 릴레이는 unlisted. 예전 이름 relay-lab-1 은 relay-a 로 센다(별칭)
    assert [r["relay_id"] for r in flow["relays"]] == ["relay-test-1", "relay-test-2", "relay-a"] and relays["relay-test-1"]["primary"]
    assert relays["relay-a"]["role"] == "unlisted" and relays["relay-a"]["count"] == 2 and relays["relay-test-2"]["pc05"] == "idle"
    assert flow["primary_relay"] == "relay-test-1" and flow["destinations"][0]["status"] == "active"
    steps = mon.aggregator.trace("a" * 64)
    assert [s["stage"] for s in steps] == ["auth", "send", "egress_sent", "egress_failed", "import"]
    assert steps[3]["controls"][0]["code"] == "T-RES"
    st = mon.ohttp_status()
    assert st["kem_id"] == "0x0020" and st["kdf_id"] == "0x0001" and st["aead_id"] == "0x0001"
    assert st["counts"] == {"message/ohttp-req": 2, "message/ohttp-res": 1} and st["unencapsulated_responses"] == 1
    assert st["pins"][0]["state"] == "match" and st["unencapsulated_window"] == {"window_s": 60, "count": 1}
    assert st["posting"]["state"] == "match" and st["posting"]["on_mismatch"] == "warn"
    assert st["padding"] == {"enabled": False, "bucket_bytes": 1024}
    text = json.dumps([flow, steps, st], ensure_ascii=False)
    assert "user-001" not in text and "TERM" not in text


# PC PC02 끝까지 ------------------------------------------------------------------


def test_pc02_r01_suspends_then_b_apv_then_signed_two_person_resume_passes(mon_world, tmp_path):
    w, mon, ring = mon_world
    c = ManifestClient(w.catalog, w.documents, w.user_keys["user-001"])
    tel = w.pipeline.core.telemetry
    out = send(w, c, RuntimeSender(w, "model_swap"), "sess-pc02-0001")
    assert out.codes == ["D-DRF"]
    for e in list(tel.recent):
        mon.ingest(e)
    assert mon.rules.dest_status()["ext-ai"] == "suspended"
    assert {r["rule_id"]: r for r in mon.rules.rules_view()}["PC02"]["state"] == "triggered"
    assert [p.kind for p in mon.rules.proposals] == ["resume_destination"] and mon.rules.proposals[0].applied is False
    blocked = send(w, c, RuntimeSender(w), "sess-pc02-0002")
    assert blocked.action == "BLOCK" and blocked.codes == ["B-APV"]

    book = ApprovalBook(policy=w.policy.current, ring=ring, status_path=tmp_path / "policy_status.json", signer=lambda: w.resume_key,
                        history_path=tmp_path / "approvals.jsonl")
    author, approver = Actor("1" * 16, ("n2sf-user",)), Actor("2" * 16, ("n2sf-admin",))
    p = book.request_resume(author, "ext-ai", "확인")
    with pytest.raises(ApprovalError) as e:
        book.approve(p["proposal_id"], Actor("1" * 16, ("n2sf-admin",)))
    assert e.value.code == "GOV-POL-01"
    done = book.approve(p["proposal_id"], approver)
    assert done["status"] == "approved" and done["signature_key_id"] == w.resume_key.key_id == "POL-RESUME-01"
    ok = send(w, c, RuntimeSender(w), "sess-pc02-0003")
    assert ok.action == "PASS"


# CT control ----------------------------------------------------------------------


def test_ct01_unsigned_resume_is_ignored_and_roles_are_enforced(mon_world, tmp_path):
    w, _, ring = mon_world
    path = tmp_path / "policy_status.json"
    pv = w.policy.current().policy_version
    append_status(path, dest_id="ext-ai", status="suspended", reason_code="D-DRF", actor="pathmon:PC02", policy_version=pv)
    entries = read_status(path)
    entries.append({**entries[0], "seq": 2, "status": "active"})  # 서명 없는 재개
    path.write_text(json.dumps({"status_version": "1", "entries": entries}), encoding="utf-8")
    assert effective_status(w.policy.current(), read_status(path), ring)["ext-ai"] == "suspended"
    book = ApprovalBook(policy=w.policy.current, ring=ring, status_path=path, signer=lambda: w.resume_key, history_path=tmp_path / "h.jsonl")
    with pytest.raises(ApprovalError):
        book.suspend(Actor("3" * 16, ("n2sf-user",)), "ext-ai")
    with pytest.raises(ApprovalError):
        book.request_resume(Actor("3" * 16, ("guest",)), "ext-ai")
    p = book.request_resume(Actor("3" * 16, ("n2sf-user",)), "ext-ai")
    reloaded = ApprovalBook(policy=w.policy.current, ring=ring, status_path=path, signer=lambda: w.resume_key, history_path=tmp_path / "h.jsonl")
    assert reloaded.proposals[p["proposal_id"]]["status"] == "pending"
    assert actor_ref(b"k" * 32, "user-001") != "user-001" and len(actor_ref(b"k" * 32, "user-001")) == 16
    assert "user-001" not in (tmp_path / "h.jsonl").read_text(encoding="utf-8")


def test_ct02_loopback_guard_rejects_remote_callers():
    class Req:
        def __init__(self, host):
            self.client = type("C", (), {"host": host})()

    loopback_only(Req("127.0.0.1"))
    with pytest.raises(HTTPException):
        loopback_only(Req("10.30.1.20"))


# OB 시험 관측 ----------------------------------------------------------------------


def test_ob01_observation_records_names_not_values(tmp_path):
    cert = {"sig": {"key_id": "INST-CERT-01", "value": "x"}, "user_ref": "u" * 64, "nonce": "n"}
    fields = inst_fields(cert, ["content-type", "n2sf-certificate"])
    assert fields == ["certificate.sig.key_id", "certificate.user_ref"]  # 관측 기준 2판: 운반 헤더 자체는 세지 않는다
    prev = inst_fields_prev(cert, ["content-type", "n2sf-certificate"])
    assert prev == ["certificate.sig.key_id", "certificate.user_ref", "header.n2sf-certificate"]  # 1판
    log = ObservationLog(tmp_path / "relay.jsonl")
    rec = record(observer="relay", observer_id="relay-lab-1", endpoint="/plain", path="plain", src_addr="127.0.0.1",
                 content_type="application/json", data=b'{"secret":"body"}', plaintext_visible=True, fields=fields, fields_prev=prev)
    assert rec["obs_version"] == "2" and rec["inst_fields_prev"] == prev
    log.append(rec)
    recs, offset = read_records(tmp_path / "relay.jsonl")
    assert recs == [rec] and offset > 0 and "secret" not in (tmp_path / "relay.jsonl").read_text(encoding="utf-8")
    store = ObservationStore(tmp_path / "obs.jsonl")
    assert store.add([rec, rec, {**rec, "body": "raw"}, {**rec, "obs_version": "9"}]) == (1, 1)
    view = store.view()
    assert view["banner"] == BANNER == "실제 운영에서는 볼 수 없음" and view["count"] == 1
    assert "body" not in view["records"][0] and clean({**rec, "bytes": "1"}) is None


# PL 운영 중 정책 -------------------------------------------------------------------


def test_pl01_bundle_watcher_reloads_signed_variants_and_keeps_previous_on_bad_signature(tmp_path):
    key = SigningKey.generate("POL-ADMIN-01")
    ring = KeyRing([key.verify_key()])
    base = load_bundle(sign_bundle(key, policy_source()), ring)
    path = tmp_path / "policy_bundle.json"
    watch = BundleWatcher(path, ring, base)
    assert watch.current() is base
    variant = {**build_variant(policy_source(), ["ohttp_required"]), "issue": 2}  # 새 판은 더 큰 발행 번호(R2-M4)
    path.write_text(json.dumps(sign_bundle(key, variant)), encoding="utf-8")
    cur = watch.current()
    assert cur.transport["mode"] == "ohttp_required" and cur.policy_version.endswith("-ohttp-req")
    forged = sign_bundle(SigningKey.generate("POL-ADMIN-01"), build_variant(policy_source(), ["ohttp_only"]))
    path.write_text(json.dumps(forged), encoding="utf-8")
    assert watch.current() is cur and watch.rejected == 1
    path.unlink()
    assert watch.current() is cur and watch.rollbacks == 1  # 파일 삭제로 기동 때 판(낮은 번호)으로 되돌리기는 롤백이다


def test_pl02_policy_variants_are_schema_valid():
    src = json.loads((ROOT / "config" / "policy" / "policy.json").read_text(encoding="utf-8"))
    key = SigningKey.generate("POL-ADMIN-01")
    for variants in (["ohttp_required"], ["ohttp_only"], ["gpt2"], ["ohttp_only", "gpt2"]):
        # 원본 판 6 은 근거 칸을 사람이 채운다: 기준 판(provision)으로 채워 서명할 수 있는지 본다
        signed = sign_bundle(key, finalize_source(policy_tool.baseline_source(src, variants), {"ext-ai": "d" * 64}))
        assert signed["policy_version"] != src["policy_version"]
    gpt2 = build_variant(src, ["gpt2"])
    model = next(m for m in gpt2["destinations"][0]["approved_models"] if m["model_id"] == "gpt2")
    assert model["provenance"]["source"] and model["provenance"]["registered_by"] is None  # 새 항목: 등록자·승인자는 control 이 채운다


# 공용 HTTP 안전장치 -----------------------------------------------------------------


def test_ht01_bounded_client_rejects_compressed_and_oversized_responses():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["accept-encoding"] == "identity"
        if request.url.path == "/gz":
            return httpx.Response(200, stream=httpx.ByteStream(gzip.compress(b"x" * 1000)), headers={"content-encoding": "gzip"})
        if request.url.path == "/big":
            return httpx.Response(200, stream=httpx.ByteStream(b"x" * 2048))
        return httpx.Response(200, stream=httpx.ByteStream(b'{"ok": true}'))

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert safe_http.request(client, "GET", "http://t/ok").json() == {"ok": True}
        with pytest.raises(safe_http.UnsafeResponse):
            safe_http.request(client, "GET", "http://t/gz")
        with pytest.raises(safe_http.UnsafeResponse):
            safe_http.request(client, "GET", "http://t/big", max_bytes=1024)


def test_ct03_control_api_requires_admin_role_and_hides_raw_identifiers(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from backend.common.oidc import OidcConfig, TokenVerifier
    from lab.services import control_app
    from lab.tools import issuer as test_issuer

    w = build_world(status_path=tmp_path / "policy_status.json")
    ring = KeyRing([w.resume_key.verify_key()])
    jwk, jwks = test_issuer.generate()
    verifier = TokenVerifier(OidcConfig(issuer=test_issuer.ISSUER, audience=test_issuer.AUDIENCE, algorithms=(test_issuer.ALGORITHM,),
                                        jwks=jwks, allowed_roles=("n2sf-user", "n2sf-admin")))
    book = ApprovalBook(policy=w.policy.current, ring=ring, status_path=tmp_path / "policy_status.json", signer=lambda: w.resume_key,
                        history_path=tmp_path / "approvals.jsonl")
    monkeypatch.setattr(control_app, "_parts", {"watch": BundleWatcher(None, ring, w.policy.current()), "verifier": verifier,
                                                "actor_key": b"k" * 32, "book": book, "observations": ObservationStore(tmp_path / "o.jsonl")})
    client = TestClient(control_app.app)
    user = {"authorization": "Bearer " + test_issuer.mint(jwk, "user-001", ["n2sf-user"])}
    admin = {"authorization": "Bearer " + test_issuer.mint(jwk, "admin-001", ["n2sf-admin"])}
    assert client.get("/healthz").status_code == 200
    assert client.get("/v1/policy").status_code == 401
    assert client.get("/v1/policy", headers=user).status_code == 403
    assert client.get("/v1/observations", headers=user).status_code == 403
    assert client.post("/v1/observations", json={"records": []}).status_code == 401
    pol = client.get("/v1/policy", headers=admin)
    assert pol.status_code == 200 and pol.json()["destinations"][0]["status"] == "active"
    assert client.post("/v1/destinations/ext-ai/suspend", headers=user).status_code == 403
    assert client.post("/v1/destinations/ext-ai/suspend", headers=admin).status_code == 200
    r = client.post("/v1/destinations/ext-ai/resume", headers=user, json={"reason": "확인"})
    assert r.status_code == 202
    pid = r.json()["proposal_id"]
    assert client.post(f"/v1/approvals/{pid}/approve", headers=admin).status_code == 200
    text = client.get("/v1/approvals", headers=admin).text
    assert "user-001" not in text and "admin-001" not in text
