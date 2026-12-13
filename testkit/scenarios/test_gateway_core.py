"""게이트웨이 core 고정 단계 시험.

AU01: 토큰 없음·만료·변조(발급자·대상·역할·알고리즘 불일치 포함) -> B-AUT
SC01: stream·tools 같은 허용되지 않은 최상위 필드 -> B-SCH
DL01: dlp-svc 정지·형식 오류·사전 불일치 -> B-ERR(실패 시 차단)
PT01~PT05: 경로 ① 평문, ② 실험 정책 꺼짐(B-PTH)·켜짐, 경로 헤더 오류, 내부 목적지
FL01~FL04: 고정 단계 순서, 첫 실패 단계에서 멈춤, 정지 목적지 B-APV, 승인 목록 밖 모델
RW01: 확인서·판정 기록·텔레메트리에 원문·탐지 값·식별자 원값이 없다
"""
from __future__ import annotations

import asyncio
import base64
import json

import jwt
import pytest

from backend.common.policy import PolicyError, append_status
from backend.common.schema import errors as schema_errors
from backend.common.signing import KeyRing, SigningKey
from backend.common.telemetry import TelemetryEmitter
from backend.gateway.core.dlp_client import DlpHttpClient, InProcessDlpClient
from backend.gateway.core.pipeline import STAGES, RequestMeta
from lab.tools import issuer
from testkit.clients.fake_node import RESPONSE_TEXT, FakeNode
from testkit.clients.manifest_client import ManifestClient
from testkit.fixtures import SCOPE_VERSION, TEST_TERMINAL_ID, build_world


@pytest.fixture()
def world():
    return build_world()


def client_for(w):
    return ManifestClient(w.catalog, w.documents, w.user_keys["user-001"])


@pytest.fixture()
def client(world):
    return client_for(world)


def ok_body(client, session="sess-g000-0001", model="ext-gpt2", text="교육 일정만 강조해 주세요."):
    return client.request("TPL-SUMMARY-01", session, model=model).slot("length", "3문장").slot("lang", "한국어로").document("D-1001").free_text(text).build()


def stage_map(stages) -> dict[str, str]:
    return {(s.stage if hasattr(s, "stage") else s["stage"]): (s.result if hasattr(s, "result") else s["result"]) for s in stages}


def run(w, body, node, transport=None, meta=None):
    default_meta = w.pipeline.experimental_meta(transport) if transport in ("plain", "ohttp-only") else w.pipeline.meta(transport)
    return asyncio.run(w.pipeline.handle(body, node, meta or default_meta))


def _b64url(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


# AU01 인증 -------------------------------------------------------------------


def test_au01_missing_token_blocked_before_any_other_stage(world, client):
    d = world.pipeline.evaluate(ok_body(client), RequestMeta(None, TEST_TERMINAL_ID))
    assert d.action == "BLOCK" and d.codes == ["B-AUT"]
    stages = stage_map(d.stages)
    assert stages["auth"] == "block" and all(stages[s] == "not_reached" for s in STAGES[1:])


@pytest.mark.parametrize("case", ["expired", "tampered", "foreign_key", "wrong_issuer", "wrong_audience", "no_role", "alg_none", "hs256", "not_bearer", "garbage"])
def test_au01_invalid_tokens_blocked(world, client, case):
    good = world.token()
    authorization = f"Bearer {good}"
    if case == "expired":
        authorization = f"Bearer {world.token(ttl=-60)}"
    elif case == "tampered":
        h, p, s = good.split(".")
        claims = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
        claims["sub"], claims["realm_access"]["roles"] = "user-999", ["n2sf-user", "n2sf-admin"]
        authorization = f"Bearer {h}.{_b64url(claims)}.{s}"
    elif case == "foreign_key":
        other, _ = issuer.generate()  # 같은 kid, 다른 열쇠
        authorization = f"Bearer {issuer.mint(other, 'user-001')}"
    elif case == "wrong_issuer":
        authorization = f"Bearer {world.token(issuer='https://evil.example/realms/n2sf')}"
    elif case == "wrong_audience":
        authorization = f"Bearer {world.token(audience='other-client')}"
    elif case == "no_role":
        authorization = f"Bearer {world.token(roles=('viewer',))}"
    elif case == "alg_none":
        claims = jwt.decode(good, options={"verify_signature": False})
        authorization = f"Bearer {_b64url({'alg': 'none', 'typ': 'JWT', 'kid': 'TEST-ISSUER-01'})}.{_b64url(claims)}."
    elif case == "hs256":
        claims = jwt.decode(good, options={"verify_signature": False})
        secret = world.issuer_jwk["x"].encode()  # 공개 키 값을 HMAC 비밀로 쓰는 알고리즘 혼동 공격
        authorization = "Bearer " + jwt.encode(claims, secret, algorithm="HS256", headers={"kid": "TEST-ISSUER-01"})
    elif case == "not_bearer":
        authorization = f"Basic {good}"
    elif case == "garbage":
        authorization = "Bearer not-a-jwt"
    d = world.pipeline.evaluate(ok_body(client), RequestMeta(authorization, TEST_TERMINAL_ID))
    assert d.action == "BLOCK" and d.codes == ["B-AUT"], case


def test_au01_valid_token_passes_and_record_keeps_only_hmac_refs(world, client):
    d = world.pipeline.evaluate(ok_body(client))
    assert d.action == "PASS" and stage_map(d.stages)["auth"] == "pass"
    assert d.ctx.role == "n2sf-user"
    assert d.ctx.user_ref == world.refs.user_ref("user-001") != "user-001"
    assert d.ctx.terminal_ref == world.refs.terminal_ref(TEST_TERMINAL_ID)


# SC01 형식 -------------------------------------------------------------------


@pytest.mark.parametrize("field,value", [("stream", True), ("tools", [{"type": "function", "function": {"name": "fetch_url"}}]), ("functions", []), ("response_format", {"type": "json_object"})])
def test_sc01_disallowed_top_level_fields_blocked(world, client, field, value):
    body = ok_body(client)
    body[field] = value
    d = world.pipeline.evaluate(body)
    assert d.action == "BLOCK" and d.codes == ["B-SCH"]
    stages = stage_map(d.stages)
    assert stages["format"] == "block" and stages["dlp"] == "not_reached"


# DL01 dlp-svc 실패 시 차단 --------------------------------------------------


def test_dl01_dlp_service_down_is_b_err():
    w = build_world(dlp=DlpHttpClient("http://127.0.0.1:9", timeout_ms=300))
    d = w.pipeline.evaluate(ok_body(client_for(w)))
    assert d.action == "BLOCK" and d.codes == ["B-ERR"] and d.certificate is None
    stages = stage_map(d.stages)
    assert stages["dlp"] == "error" and stages["certificate"] == "not_reached"
    assert d.audit["dlp"]["error"] in ("unreachable", "timeout")


@pytest.mark.parametrize("reply", ["missing_fields", "not_object", "raises", "wrong_ref", "wrong_scope", "missing_component"])
def test_dl01_malformed_dlp_reply_is_b_err(world, client, reply):
    real = world.dlp.judge

    def lying(req):
        if reply == "raises":
            raise RuntimeError("engine crash")
        if reply == "not_object":
            return "PASS"
        if reply == "missing_fields":
            return {"verdict": "PASS"}
        r = real(req)
        if reply == "wrong_ref":
            r["request_ref"] = "f" * 64
        elif reply == "wrong_scope":
            r["scope_version"] = "s-other"
        elif reply == "missing_component":
            r["components"] = r["components"][:-1]
        return r

    world.pipeline.core.dlp = InProcessDlpClient(lying)
    d = world.pipeline.evaluate(ok_body(client))
    assert d.action == "BLOCK" and d.codes == ["B-ERR"], reply


def test_dl01_dlp_reply_outside_fixed_code_table_is_b_err(world, client):
    real = world.dlp.judge

    def lying(req):
        r = real(req)
        r.update(reasons=["ADVISORY"], reason="ADVISORY")  # PASS 와 맞지 않는 사유
        return r

    world.pipeline.core.dlp = InProcessDlpClient(lying)
    assert world.pipeline.evaluate(ok_body(client)).codes == ["B-ERR"]


def test_dl01_dlp_passing_unreadable_component_is_b_err(world, client):
    real = world.dlp.judge

    def lying(req):
        r = real(req)
        r.update(verdict="PASS", reason="NONE", reasons=[])
        return r

    world.pipeline.core.dlp = InProcessDlpClient(lying)
    body = ok_body(client)
    body["n2sf_manifest"]["components"][2]["content_sha256"] = "0" * 64  # 등록부와 맞지 않는 자료(라벨 확보 실패)
    d = world.pipeline.evaluate(body)
    assert d.codes == ["B-ERR"] and d.certificate is None


# 경로 ①②③ ------------------------------------------------------------------


def test_pt01_plain_path_keeps_certificate_and_import_judgement(world, client):
    node = FakeNode(world)
    out = run(world, ok_body(client), node, "plain")
    assert out.action == "PASS" and out.content == RESPONSE_TEXT
    assert out.record["path_mode"] == "plain" and out.record["cert_hash"] and out.record["evidence_hash"]
    assert out.record["experimental"] is True and out.import_result.ok
    assert node.calls == [{"dest_id": "ext-ai", "path_mode": "plain", "certified": True}]


def test_pt02_ohttp_only_without_experiment_policy_is_b_pth(world, client):
    node = FakeNode(world)
    out = run(world, ok_body(client), node, "ohttp-only")
    assert out.action == "BLOCK" and "B-PTH" in out.codes and node.calls == []
    assert out.record["experimental"] is False and out.record["cert_hash"] is None
    assert stage_map(out.record["stages"])["certificate"] == "block"


def test_pt03_ohttp_only_with_experiment_policy_skips_certificate_and_is_recorded():
    w = build_world(ohttp_only=True)
    c = client_for(w)
    node = FakeNode(w)
    out = run(w, ok_body(c), node, "ohttp-only")
    assert out.action == "PASS" and out.content == RESPONSE_TEXT
    assert out.record["experimental"] is True and out.record["path_mode"] == "ohttp-only" and out.record["cert_hash"] is None
    stages = stage_map(out.record["stages"])
    assert stages["certificate"] == "skipped" and stages["import"] == "skipped" and stages["deliver"] == "pass"
    assert node.calls == [{"dest_id": "ext-ai", "path_mode": "ohttp-only", "certified": False}]
    # 같은 정책에서도 기본 경로 ③ 은 확인서와 반입 판정을 거친다
    out3 = run(w, ok_body(c, session="sess-g000-0002"), FakeNode(w))
    assert out3.record["experimental"] is False and out3.record["cert_hash"] and out3.record["evidence_hash"]


def test_pt02b_plain_path_under_ohttp_required_policy_is_b_pth(world, client):
    from dataclasses import replace

    from backend.gateway.core.policy_store import PolicyStore

    store = world.pipeline.core.policy
    bundle = store.current()
    world.pipeline.core.policy = PolicyStore(replace(bundle, transport={**bundle.transport, "mode": "ohttp_required"}), KeyRing([]))
    node = FakeNode(world)
    out = run(world, ok_body(client), node, "plain")
    assert out.action == "BLOCK" and "B-PTH" in out.codes and node.calls == []
    assert run(world, ok_body(client, session="sess-g000-0007"), node).action == "PASS"  # 기본 경로 ③ 은 통과


def test_pt04_unknown_transport_header_is_b_sch(world, client):
    d = world.pipeline.evaluate(ok_body(client), world.pipeline.meta("quic"))
    assert d.codes == ["B-SCH"]


@pytest.mark.parametrize("path", ["plain", "ohttp-only"])
def test_experiment_policy_does_not_authorize_an_ordinary_user(path):
    w = build_world(ohttp_only=True)
    node = FakeNode(w)
    out = run(w, ok_body(client_for(w)), node, meta=w.pipeline.meta(path))
    assert out.action == "BLOCK" and "B-PTH" in out.codes
    assert node.calls == [] and out.decision.certificate is None


def test_pt05_internal_destination_records_internal_path(world, client):
    out = run(world, ok_body(client, model="int-llm"), FakeNode(world))
    assert out.action == "PASS" and out.record["path_mode"] == "internal" and out.record["dest_id"] == "int-ai"


# 고정 단계 -------------------------------------------------------------------


def test_fl01_full_flow_runs_every_stage_in_fixed_order(world, client):
    out = run(world, ok_body(client), FakeNode(world))
    assert out.action == "PASS" and out.codes == ["PASS"] and out.content == RESPONSE_TEXT
    assert [s["stage"] for s in out.record["stages"]] == list(STAGES)
    assert stage_map(out.record["stages"]) == {s: ("unknown" if s == "posture" else "pass") for s in STAGES}
    assert schema_errors("verdict_record", out.record) == []
    assert out.record["policy_version"] == "p-2026-12-04-test-1" and out.record["scope_version"] == SCOPE_VERSION
    assert out.record["posture"] == "unknown"
    assert world.store.get(out.record["request_ref"]) == out.record
    assert world.store.query(action="PASS")[0]["request_ref"] == out.record["request_ref"]


def test_fl02_blocked_request_stops_at_first_failing_stage(world, client):
    node = FakeNode(world)
    body = client.request("TPL-SUMMARY-01", "sess-g000-0003").slot("length", "3문장").slot("lang", "한국어로").document("D-3001", claimed="C").build(claimed_grade="C")
    out = run(world, body, node)
    assert out.action == "BLOCK" and out.codes == ["B-GRD"] and node.calls == []
    assert out.record["path_mode"] == "ohttp"
    stages = stage_map(out.record["stages"])
    assert stages["dlp"] == "block" and all(stages[s] == "not_reached" for s in ("certificate", "send", "import", "deliver"))
    assert stages["record"] == "pass"
    assert out.record["controls"] == [{"code": "B-GRD", "control_id": "IF-14"}]


def test_fl03_suspended_destination_is_b_apv_and_reactivation_needs_policy_signature(tmp_path):
    status = tmp_path / "policy_status.json"
    w = build_world(status_path=status)
    c = client_for(w)
    version = w.policy.current().policy_version
    assert w.pipeline.evaluate(ok_body(c)).action == "PASS"
    append_status(status, dest_id="ext-ai", status="suspended", reason_code="D-DRF", actor="pathmon", policy_version=version)
    d = w.pipeline.evaluate(ok_body(c, session="sess-g000-0004"))
    assert d.action == "BLOCK" and d.codes == ["B-APV"]
    with pytest.raises(PolicyError):
        append_status(status, dest_id="ext-ai", status="active", reason_code="MANUAL", actor="control:admin", policy_version=version)
    append_status(status, dest_id="ext-ai", status="active", reason_code="MANUAL", actor="control:admin", policy_version=version, signer=SigningKey.generate("POL-ADMIN-01"))
    assert w.pipeline.evaluate(ok_body(c, session="sess-g000-0005")).codes == ["B-APV"]  # 정책 키가 아닌 서명은 무시
    append_status(status, dest_id="ext-ai", status="active", reason_code="MANUAL", actor="control:admin", policy_version=version, signer=w.policy_key)
    assert w.pipeline.evaluate(ok_body(c, session="sess-g000-0006")).codes == ["B-APV"]  # 정책 묶음 서명 열쇠의 재개도 무시(R2-M4)
    append_status(status, dest_id="ext-ai", status="active", reason_code="MANUAL", actor="control:admin", policy_version=version, signer=w.resume_key)
    assert w.pipeline.evaluate(ok_body(c, session="sess-g000-0007")).action == "PASS"


def test_fl04_model_outside_approved_list_is_b_apv(world, client):
    d = world.pipeline.evaluate(ok_body(client, model="gpt-unknown"))
    assert d.action == "BLOCK" and d.codes == ["B-APV"]


# RW01 원문·식별자 원값 없음 -------------------------------------------------


def test_rw01_certificate_records_and_telemetry_hold_no_raw_text_or_identifiers(tmp_path):
    tel = TelemetryEmitter(None, "core")
    w = build_world(audit_dir=tmp_path, telemetry=tel)
    c = client_for(w)
    secret_phrase = "교육 일정 비밀문구-QX7 강조"
    phone, rrn = "010-1234-5678", "850615-2345678"
    bodies = [
        ok_body(c, session="sess-rw00-0001", text=secret_phrase),
        c.request("TPL-FREE-01", "sess-rw00-0002").free_text(f"민원인 연락처 {phone}로 회신 문안").build(),
        c.request("TPL-FREE-01", "sess-rw00-0003").free_text(f"민원인 {rrn} 건 회신 문안 작성").build(),
    ]
    outs = [run(w, b, FakeNode(w)) for b in bodies]
    assert [o.action for o in outs] == ["PASS", "HOLD", "BLOCK"]
    dumped = (tmp_path / "audit.jsonl").read_text(encoding="utf-8") + (tmp_path / "certificates.jsonl").read_text(encoding="utf-8")
    dumped += json.dumps(w.store.rows("audit.jsonl") + w.store.rows("certificates.jsonl"), ensure_ascii=False)  # 복호한 내용에도 없다
    dumped += json.dumps(list(tel.recent), ensure_ascii=False)
    assert len(tel.recent) >= 9 and tel.invalid == 0
    needles = [secret_phrase, "비밀문구-QX7", phone, rrn, "user-001", TEST_TERMINAL_ID, w.documents["D-1001"][:20], RESPONSE_TEXT]
    needles += [b["n2sf_manifest"]["request_id"] for b in bodies] + [b["n2sf_manifest"]["session"]["session_id"] for b in bodies]
    for needle in needles:
        assert needle not in dumped, needle
    for cert in w.store.rows("certificates.jsonl"):
        assert schema_errors("internal_certificate", cert) == []
    for event in tel.recent:
        assert schema_errors("telemetry_event", event) == []
