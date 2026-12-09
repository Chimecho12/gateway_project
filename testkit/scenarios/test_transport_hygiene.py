"""송신 위생·전송 정책(D1): 키 설정 게시·핀(FR-ENC-05·06, PC03·PC08), 식별 위생(FR-ENC-04, PC04),
비캡슐 응답(FR-ENC-07), 크기 패딩(FR-ENC-08, PC09), 정책 묶음 판 5.

TH01 egress 는 릴레이를 거쳐 받은 노드 게시값으로 봉인하고 그 키 설정을 정책 핀과 대조한다(교체되면 B-KEY, 핀 갱신 뒤 통과)
TH02 게시값을 받지 못하면 보내지 않는다(T-NET)
TH03 캡슐 안 기관 API 키 헤더(실험 판)는 B-IDN 이고 밖으로 아무것도 나가지 않는다. 바깥 User-Agent 는 고정값
TH04 패딩을 켜면 BHTTP 요청이 구간 배수이고 노드가 그대로 푼다. 0 이 아닌 패딩은 받지 않는다
TH05 비캡슐 응답은 상태 번호와 상관없이 unencapsulated 로 세고 판정 코드는 예전 그대로다
TH06 키 설정 목록(application/ohttp-keys) 부호화, 노드 키 교체·되돌리기, 노드·릴레이 게시 경로
TH07 pathmon PC03·PC04·PC08·PC09 가 송신 검사와 같은 상태를 낸다(FR-PTH-05)
TH08 정책 묶음 판 5 서명, 판 4 읽기(없는 칸은 기본값), 정책 도구 판·핀
"""
from __future__ import annotations

import asyncio
import dataclasses
import secrets

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.common.canonical import sha256_hex
from backend.common.http import BoundedResponse
from backend.common.policy import PolicyError, load_bundle, sign_bundle
from backend.common.policy_live import BundleWatcher
from backend.common.signing import KeyRing, sign_object
from backend.ohttp import bhttp
from backend.ohttp.capsule import (MEDIA_RESPONSE, OhttpError, decode_key_configs, encode_key_configs, generate_keypair, key_config,
                                   open_request, public_from_private, request_key_id, seal_request)
from backend.ohttp.keystore import GatewayKeys
from backend.pathmon.monitor import Pathmon
from lab import config
from lab.tools import policy as policy_tool
from testkit.clients.manifest_client import ManifestClient
from testkit.fixtures import TEST_KEY_CONFIG_SHA256, XCERT_DEST_ID, build_world, policy_source
from testkit.scenarios.test_path_control import _event


def _headers(media: str | None) -> httpx.Headers:
    return httpx.Headers({"content-type": media} if media else {})


class FakeRelay:
    """릴레이 + 외부 노드 OHTTP 게이트웨이 모사(safe_http.arequest 자리). 게시값은 GatewayKeys 에서 낸다."""

    def __init__(self, keys: GatewayKeys) -> None:
        self.keys = keys
        self.calls: list[tuple[str, str, dict]] = []
        self.seen: list[tuple[int, bhttp.Request]] = []
        self.posting_status = 200
        self.reply: BoundedResponse | None = None

    async def __call__(self, client, method, url, *, max_bytes=None, headers=None, content=None, **kw):
        self.calls.append((method, url.rsplit("/", 1)[-1], dict(headers or {})))
        if method == "GET" and url.endswith(config.OHTTP_KEYS_PATH):
            if self.posting_status != 200:
                return BoundedResponse(self.posting_status, _headers(None), b"")
            return BoundedResponse(200, _headers(config.MEDIA_OHTTP_KEYS), self.keys.posting())
        if self.reply is not None:
            return self.reply
        key_id = request_key_id(content)
        inner, ctx = open_request(key_id, self.keys.private_for(key_id), content)
        self.seen.append((len(inner), bhttp.decode_request(inner)))
        out = bhttp.Response(200, [("content-type", "application/json")], b'{"ok": true}')
        return BoundedResponse(200, _headers(MEDIA_RESPONSE), ctx.seal_response(bhttp.encode_response(out)))


@pytest.fixture()
def egress(monkeypatch):
    """(world, 보낼 봉투, 게이트웨이 키, 가짜 릴레이, 정책 판 만들기)."""
    from lab.services import egress_app

    w = build_world()
    c = ManifestClient(w.catalog, w.documents, w.user_keys["user-001"])
    d = w.pipeline.evaluate(c.request("TPL-FREE-01", "sess-th00-0001").free_text("짧게 요약해 주세요.").build())
    assert d.action == "PASS", d.codes
    x = w.pipeline.core.issuer.for_external_node(d.certificate)
    sk, _ = generate_keypair()
    keys = GatewayKeys(1, sk)
    relay = FakeRelay(keys)
    ring = KeyRing([w.policy_key.verify_key()])

    def bundle(pin: tuple[int, str] | None = None, **src_kw):
        src = policy_source(mode="ohttp_required", **src_kw)
        key_id, sha = pin or (1, sha256_hex(keys.current_config()))
        src["transport"]["key_pins"] = [{"dest_id": "ext-ai", "key_id": key_id, "config_sha256": sha}]
        return load_bundle(sign_bundle(w.policy_key, src), ring)

    first = bundle()
    monkeypatch.setattr(egress_app, "RELAY_ID", "relay-test-1")
    monkeypatch.setattr(egress_app, "_parts", {"key_config": keys.current_config(), "key_config_sha256": sha256_hex(keys.current_config()),
                                               "core_key": secrets.token_bytes(32), "boundary_ring": w.boundary_ring, "posting": {},
                                               "watch": BundleWatcher(None, KeyRing(), first)})
    monkeypatch.setattr(egress_app.safe_http, "arequest", relay)
    env = egress_app.Envelope(certificate=x, salt=None, body=d.outbound_body, transport="ohttp", dest_id="ext-ai", certificate_profile="external")
    return w, env, keys, relay, bundle


def _send(env, bundle):
    from lab.services import egress_app

    return asyncio.run(egress_app._send(env, bundle))


def _with_transport(bundle, **transport):
    return dataclasses.replace(bundle, transport={**bundle.transport, **transport})


# TH01 ------------------------------------------------------------------------


def test_th01_egress_uses_posted_key_config_and_pins_it(egress):
    _, env, keys, relay, bundle = egress
    first_sha = sha256_hex(keys.current_config())
    r = _send(env, bundle())
    assert r["transport_code"] is None and r["resp_kind"] == "ohttp" and (r["key_id"], r["key_config_sha256"]) == (1, first_sha)
    assert [(m, p) for m, p, _ in relay.calls] == [("GET", "ohttp-keys"), ("POST", "relay")]
    assert [name for name, _ in relay.seen[-1][1].headers] == ["content-type", "n2sf-certificate"]

    # 노드가 키 설정을 바꿈: 옛 핀 정책으로는 B-KEY 이고 캡슐을 보내지 않는다(PC03)
    rotated = keys.rotate()
    assert rotated["key_id"] == 2 and rotated["config_sha256"] != first_sha and rotated["open_key_ids"] == [1, 2]
    relay.calls.clear()
    r = _send(env, bundle(pin=(1, first_sha)))
    assert r["transport_code"] == "B-KEY" and r["resp_kind"] == "none" and (r["key_id"], r["key_config_sha256"]) == (2, rotated["config_sha256"])
    assert [m for m, _, _ in relay.calls] == ["GET"]
    # 핀 갱신 판(관리자 서명)이면 새 키로 보내고 노드가 연다
    r = _send(env, bundle(pin=(2, rotated["config_sha256"])))
    assert r["transport_code"] is None and r["key_id"] == 2
    # 교체 전 키로 봉인한 캡슐도 노드는 연다(앞선 키를 열기에 계속 쓴다)
    capsule, _ = seal_request(key_config(1, public_from_private(keys.private_for(1))), bhttp.encode_request(relay.seen[0][1]))
    inner, _ = open_request(request_key_id(capsule), keys.private_for(request_key_id(capsule)), capsule)
    assert bhttp.decode_request(inner) == relay.seen[0][1]
    assert keys.reset() == {"key_id": 1, "config_sha256": first_sha, "open_key_ids": [1], "provisioned": True}


def test_th01b_missing_pin_or_key_mismatch_never_sends(egress):
    _, env, _, relay, bundle = egress
    r = _send(env, bundle(pin=(1, "f" * 64)))
    assert r["transport_code"] == "B-KEY" and [m for m, _, _ in relay.calls] == ["GET"]
    relay.calls.clear()
    assert _send(env, _with_transport(bundle(), key_pins=[]))["transport_code"] == "B-KEY"
    assert [m for m, _, _ in relay.calls] == ["GET"]


# TH02 ------------------------------------------------------------------------


def test_th02_posting_unavailable_is_t_net_and_nothing_is_sealed(egress):
    _, env, _, relay, bundle = egress
    relay.posting_status = 504
    r = _send(env, bundle())
    assert (r["transport_code"], r["resp_kind"]) == ("T-NET", "error") and [m for m, _, _ in relay.calls] == ["GET"]


# TH03 ------------------------------------------------------------------------


def test_th03_api_key_in_capsule_is_b_idn_and_outer_user_agent_is_fixed(egress):
    _, env, _, relay, bundle = egress
    r = _send(env, bundle(api_key_in_capsule=True))
    assert (r["transport_code"], r["resp_kind"]) == ("B-IDN", "none") and relay.calls == []  # 게시값도 받으러 나가지 않는다
    r = _send(env, bundle())
    assert r["transport_code"] is None and len(relay.calls) == 2
    assert all(h.get("user-agent") == config.FIXED_USER_AGENT for _, _, h in relay.calls)
    assert "httpx" not in config.FIXED_USER_AGENT


# TH04 ------------------------------------------------------------------------


def test_th04_padding_rounds_bhttp_to_bucket_and_node_decodes(egress):
    _, env, _, relay, bundle = egress
    plain = _send(env, bundle())
    assert "bhttp_bytes" not in plain  # 기본(패딩 끔)은 크기 구간이 예전과 같다
    size_off = relay.seen[-1][0]
    r = _send(env, _with_transport(bundle(), padding={"enabled": True, "bucket_bytes": 1024}))
    size_on, req = relay.seen[-1]
    assert r["transport_code"] is None and size_on % 1024 == 0 and size_on >= size_off and r["bhttp_bytes"] == size_on
    assert req == relay.seen[0][1]


def test_th04b_bhttp_padding_must_be_zero():
    req = bhttp.Request("POST", "https", "n", "/p", [("content-type", "application/json")], b"{}")
    raw = bhttp.encode_request(req)
    assert bhttp.decode_request(bhttp.pad(raw, 256)) == req and len(bhttp.pad(raw, 256)) == 256 and bhttp.pad(raw, 0) == raw
    with pytest.raises(bhttp.BhttpError):
        bhttp.decode_request(bhttp.pad(raw, 256)[:-1] + b"\x01")
    resp = bhttp.Response(200, [("content-type", "application/json")], b"{}")
    assert bhttp.decode_response(bhttp.pad(bhttp.encode_response(resp), 64)) == resp


# TH05 ------------------------------------------------------------------------


@pytest.mark.parametrize("status, media, code, kind", [
    (200, "application/json", "T-RES", "unencapsulated"),
    (400, "text/plain", "T-REQ", "unencapsulated"),
    (502, "text/html", "T-NET", "unencapsulated"),
    (504, None, "T-NET", "unencapsulated"),
    (500, MEDIA_RESPONSE, "T-NET", "error"),
    (200, MEDIA_RESPONSE, "T-RES", "error"),  # 캡슐 형식이지만 열리지 않음
])
def test_th05_unencapsulated_responses_are_discarded_and_counted_with_same_codes(egress, status, media, code, kind):
    _, env, _, relay, bundle = egress
    relay.reply = BoundedResponse(status, _headers(media), b'{"choices": []}')
    r = _send(env, bundle())
    assert (r["transport_code"], r["resp_kind"], r["payload"]) == (code, kind, None)


# TH06 ------------------------------------------------------------------------


def test_th06_key_config_list_codec_and_gateway_keys():
    sk, _ = generate_keypair()
    keys = GatewayKeys(1, sk)
    posting = keys.posting()
    assert decode_key_configs(posting) == [keys.current_config()] and encode_key_configs([keys.current_config()]) == posting
    for bad in (b"", posting[:-1], b"\x00\x00", b"\x00\x05abc"):
        with pytest.raises(OhttpError):
            decode_key_configs(bad)
    for _ in range(3):
        keys.rotate()
    assert keys.describe()["key_id"] == 4 and keys.describe()["provisioned"] is False
    assert set(keys.describe()) == {"key_id", "config_sha256", "open_key_ids", "provisioned"}  # 공개 값만


def test_th06b_node_posts_key_config_and_rotates_only_over_loopback_admin(monkeypatch):
    from lab.services import node_app, relay_app

    sk, _ = generate_keypair()
    keys = GatewayKeys(1, sk)
    monkeypatch.setattr(node_app, "_parts", {"ohttp": keys, "dest_id": XCERT_DEST_ID})
    with TestClient(node_app.app) as tc:
        r = tc.get(config.OHTTP_KEYS_PATH)
        assert r.status_code == 200 and r.headers["content-type"] == config.MEDIA_OHTTP_KEYS
        assert decode_key_configs(r.content) == [keys.current_config()]
        assert tc.post("/admin/keys/rotate").json()["key_id"] == 2
        assert decode_key_configs(tc.get(config.OHTTP_KEYS_PATH).content)[0][0] == 2
        assert tc.post("/admin/keys/bogus").status_code == 400
        assert tc.post("/admin/keys/reset").json()["key_id"] == 1

    async def node(client, method, url, **kw):
        assert method == "GET" and url.endswith(config.OHTTP_KEYS_PATH)
        return BoundedResponse(200, _headers(config.MEDIA_OHTTP_KEYS), keys.posting())

    monkeypatch.setattr(relay_app.safe_http, "arequest", node)
    with TestClient(relay_app.app) as tc:
        r = tc.get(config.OHTTP_KEYS_PATH)
        assert r.status_code == 200 and r.content == keys.posting() and r.headers["content-type"] == config.MEDIA_OHTTP_KEYS
        monkeypatch.setitem(relay_app.state, "mode", "drop")
        assert tc.get(config.OHTTP_KEYS_PATH).status_code == 504


# TH07 ------------------------------------------------------------------------


@pytest.fixture()
def mon(tmp_path):
    w = build_world(status_path=tmp_path / "policy_status.json")
    ring = KeyRing([w.policy_key.verify_key()])

    def make(**transport):
        src = policy_source(mode="ohttp_required")
        src["transport"].update(transport)
        bundle = load_bundle(sign_bundle(w.policy_key, src), ring)
        m = Pathmon(lambda: bundle, KeyRing([w.resume_key.verify_key()]), tmp_path / "policy_status.json",
                    {"key_id": 1, "key_config_sha256": TEST_KEY_CONFIG_SHA256})
        return m, bundle.policy_version

    return make


def _rules(m) -> dict:
    return {r["rule_id"]: r for r in m.rules.rules_view()}


def test_th07_pc03_pc04_follow_the_egress_checks(mon):
    m, pv = mon()
    new_sha = "d" * 64
    key_event = _event(stage="egress_failed", source="egress", codes=["B-KEY"], resp_kind="none", relay_id="relay-test-1",
                       key_id=2, key_config_sha256=new_sha, policy_version=pv)
    assert m.ingest(_event(stage="send", codes=["B-KEY"], policy_version=pv))  # core 의 같은 요청 이벤트는 세지 않는다
    assert _rules(m)["PC03"]["state"] == "idle"
    assert m.ingest(key_event) and m.ingest(dict(key_event))
    r = _rules(m)["PC03"]
    assert r["state"] == "triggered" and r["hits"] == 2 and r["last_code"] == "B-KEY" and r["last_policy_version"] == pv
    assert [a.kind for a in m.rules.actions if a.rule_id == "PC03"] == ["block", "block"]
    pins = [p for p in m.rules.proposals if p.kind == "update_pin"]
    assert len(pins) == 1 and pins[0].detail == {"key_id": 2, "config_sha256": new_sha} and not pins[0].applied
    assert m.ingest(_event(stage="egress_failed", source="egress", codes=["B-IDN"], resp_kind="none", key_id=None, key_config_sha256=None,
                           policy_version=pv))
    assert _rules(m)["PC04"]["state"] == "triggered" and m.rules.actions[-1].kind == "block"
    assert m.rules.dest_status()["ext-ai"] == "active"


def test_th07b_pc08_split_warns_by_default_and_suspends_when_policy_says(mon):
    m, pv = mon()
    split = _event(stage="egress_sent", verdict="pass", codes=[], source="egress", key_id=2, key_config_sha256="e" * 64, policy_version=pv)
    assert m.ingest(split) and m.ingest(dict(split))
    r = _rules(m)["PC08"]
    assert (r["state"], r["hits"], r["suppressed"]) == ("triggered", 1, 1)
    assert m.rules.dest_status()["ext-ai"] == "active" and m.ohttp_status()["posting"]["state"] == "split"
    m.ingest(_event(stage="egress_sent", verdict="pass", codes=[], source="egress", key_config_sha256=TEST_KEY_CONFIG_SHA256, policy_version=pv))
    assert m.ohttp_status()["posting"]["state"] == "match" and _rules(m)["PC08"]["hits"] == 1

    strict, spv = mon(key_posting={"on_mismatch": "suspend"})
    assert strict.ingest({**split, "policy_version": spv})
    assert strict.rules.dest_status()["ext-ai"] == "suspended"
    assert [(a.rule_id, a.kind, a.applied) for a in strict.rules.actions] == [("PC08", "suspend_destination", True)]


def test_th07c_pc09_advises_padding_once_per_policy_version(mon):
    m, pv = mon()
    sent = _event(stage="egress_sent", verdict="pass", codes=[], source="egress", key_config_sha256=TEST_KEY_CONFIG_SHA256, policy_version=pv)
    for _ in range(3):
        assert m.ingest(dict(sent))
    r = _rules(m)["PC09"]
    assert (r["state"], r["hits"], r["suppressed"], r["last_code"]) == ("triggered", 1, 2, None)
    assert m.ohttp_status()["padding"] == {"enabled": False, "bucket_bytes": 1024}
    padded, ppv = mon(padding={"enabled": True, "bucket_bytes": 1024})
    assert padded.ingest({**sent, "policy_version": ppv}) and _rules(padded)["PC09"]["state"] == "idle"
    unenc = _event(stage="egress_failed", codes=["T-RES"], source="egress", resp_kind="unencapsulated", policy_version=pv)
    assert m.ingest(unenc) and m.ohttp_status()["unencapsulated_window"]["count"] == 1


# TH08 ------------------------------------------------------------------------


def test_th08_bundle_v5_is_signed_and_v4_still_reads_with_defaults():
    w = build_world()
    ring = KeyRing([w.policy_key.verify_key()])
    v5 = load_bundle(sign_bundle(w.policy_key, policy_source()), ring)
    assert v5.destinations["ext-ai"].public_dest_id == XCERT_DEST_ID and v5.destinations["int-ai"].public_dest_id == "int-ai"
    assert v5.key_posting_action == "warn" and v5.api_key_in_capsule is False and v5.padding == (False, 1024)
    old = policy_source()
    old["bundle_version"] = "4"
    with pytest.raises(PolicyError):
        sign_bundle(w.policy_key, old)  # 새로 서명하는 묶음은 판 5
    del old["transport"]["key_posting"], old["experiments"]["api_key_in_capsule"], old["destinations"][0]["xcert_dest_id"]
    v4 = load_bundle(sign_object(w.policy_key, old), ring)
    assert v4.key_posting_action == "warn" and v4.api_key_in_capsule is False and v4.destinations["ext-ai"].public_dest_id == "ext-ai"


def test_th08b_policy_tool_variants_and_pins():
    src = policy_source()
    built = policy_tool.build(src, ["api_key_in_capsule", "padding"])
    assert built["experiments"]["api_key_in_capsule"] is True and built["transport"]["padding"]["enabled"] is True
    assert built["policy_version"].endswith("-api-key-pad")
    assert policy_tool.parse_pin("ext-ai:2:" + "a" * 64) == ("ext-ai", 2, "a" * 64)
    for bad in ("ext-ai:0:" + "a" * 64, "ext-ai:2:" + "A" * 64, "ext-ai:2", "ext-ai:x:" + "a" * 64, "ext-ai:256:" + "a" * 64):
        with pytest.raises(SystemExit):
            policy_tool.parse_pin(bad)
    pinned = policy_tool.set_pins(src, [("ext-ai", 2, "b" * 64)])
    assert pinned["transport"]["key_pins"] == [{"dest_id": "ext-ai", "key_id": 2, "config_sha256": "b" * 64}]
    assert pinned["policy_version"].endswith("-pin2")
    with pytest.raises(SystemExit):
        policy_tool.set_pins(policy_source(), [("int-ai", 2, "b" * 64)])
