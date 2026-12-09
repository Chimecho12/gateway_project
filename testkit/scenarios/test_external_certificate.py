"""외부용 확인서 v2 시험(FR-CRT-03~09, DR-SCH-04, 부록 9 조건 C3).

XC01 스키마: 11개 필드만, FR-CRT-04 금지 필드·모르는 필드·빠진 필드는 거부
XC02 시각 양자화: issued_at 10초 단위 내림, 유효기간 길이 공용, 어긋나면 거부
XC03 두 기관(A·B)이 같은 공용 경계 키·같은 boundary_kid(provision 으로 기관 공용 자료를 나눠 받음), 비밀키는 core 에만
XC04 커밋먼트 열기: 정상은 일치, c_salt·내부 확인서·커밋먼트가 어긋나면 D-SWP(반입 판정 순서 그대로)
XC05 노드 N-SIG: 기관별 키·기관 확인서 키로 서명한 확인서, 내부 확인서, 금지 필드. N-DIG: 검사 뒤 본문 바꿔치기
XC06 egress B-IDN: 허용 목록 밖 헤더, 금지 필드, 기관 키 서명, 확인서 밖 salt, 현행 확인서는 실험 정책이 있을 때만
XC07 현행 확인서 구성(O1)은 서명된 실험 정책과 실험자 역할이 모두 있을 때만 열리고 판정 기록에 실험 사실이 남는다
XC08 c_salt 는 기관 보관소(commitment_salts.jsonl)에만 있고 판정 기록·응답에는 없다, 확인서 구성 헤더 값 오류는 B-SCH
XC09 관측 기준 2판: 공용 경계 키 ID 와 운반 헤더는 세지 않고 확인서 안 기관 식별 필드는 센다
"""
from __future__ import annotations

import asyncio
import dataclasses
import json
from pathlib import Path

import pytest

from backend.common import xcert
from backend.common.binding import EVIDENCE_FIELD, certificate_hash
from backend.common.grade import Grade
from backend.common.observation import inst_fields, inst_fields_prev
from backend.common.schema import errors as schema_errors
from backend.common.sealed import seal
from backend.common.signing import KeyRing, SigningKey, sign_detached
from backend.gateway.core.import_judge import SentContext
from backend.gateway.core.pipeline import EXPERIMENTER_ROLE, RequestMeta
from backend.gateway.core.records import COMMITMENT_SALTS_FILE
from backend.gateway.egress.guard import IdentityHygieneCheck, from_env
from backend.node.precheck import NodePrecheck
from lab import config
from lab.store import load_signing_key, read_json
from testkit.clients.fake_node import FakeNode
from testkit.clients.manifest_client import ManifestClient
from testkit.fixtures import TEST_TERMINAL_ID, build_world

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture()
def world():
    return build_world()


def _client(world):
    return ManifestClient(world.catalog, world.documents, world.user_keys["user-001"])


def _passed(world, session="sess-xc00-0001", meta=None):
    d = world.pipeline.evaluate(_client(world).request("TPL-FREE-01", session).free_text("짧게 요약해 주세요.").build(), meta)
    assert d.action == "PASS", d.codes
    return d


def _issuer(world):
    return world.pipeline.core.issuer


def _resign(cert: dict, key: SigningKey, **changes) -> dict:
    body = {k: v for k, v in cert.items() if k != xcert.SIG_FIELD}
    body.update(changes)
    return sign_detached(key, body, sig_field=xcert.SIG_FIELD)


def _shared_key(world) -> SigningKey:
    return _issuer(world)._boundary_key  # 시험에서만 공용 경계 키를 꺼내 변조 확인서를 만든다


# XC01 ----------------------------------------------------------------------


def test_xc01_schema_has_only_the_eleven_fields_and_rejects_forbidden(world):
    d = _passed(world)
    x = _issuer(world).for_external_node(d.certificate)
    assert sorted(x) == sorted(xcert.FIELDS) and len(x) == 11 and x["xcert_version"] == "1"
    # 분석서 4.6.2 계약: dest_id 는 노드 공용 식별자, nonce·salt 는 내부 확인서와 같은 바이트의 base64url, 유효기간 60초
    assert x["dest_id"] == "node-01" and d.certificate.cert["dest_id"] == "ext-ai"
    assert xcert.decode_bytes(x["nonce"], xcert.NONCE_BYTES).hex() == d.certificate.cert["nonce"] and len(x["nonce"]) == 22
    assert xcert.salt_hex(x) == d.certificate.salt_hex and len(x["salt"]) == 43
    assert xcert.nonce_matches(d.certificate.cert["nonce"], x["nonce"]) and not xcert.nonce_matches(d.certificate.cert["nonce"], "A" * 22)
    assert x["expires_at"] - x["issued_at"] == 60
    assert not schema_errors("external_certificate", x) and xcert.problem(x, world.boundary_ring) is None
    for name in ("key_id", "session_key", "prev_cert_hash", "policy_version", "registry_snapshot", "catalog_hash", "terminal_id",
                 "user_ref", "terminal_ref", "request_ref", "sig", "session"):
        bad = _resign(x, _shared_key(world), **{name: "x"})
        assert schema_errors("external_certificate", bad), name
        assert xcert.problem(bad, world.boundary_ring) == "forbidden", name
    extra = _resign(x, _shared_key(world), note="x")
    assert schema_errors("external_certificate", extra) and xcert.problem(extra, world.boundary_ring) == "schema"
    missing = {k: v for k, v in x.items() if k != "cert_commitment"}
    assert xcert.problem(missing, world.boundary_ring) == "schema"
    old = _resign(x, _shared_key(world), xcert_version="2")  # 판 2(16진수 nonce·salt) 확인서는 받지 않는다
    assert xcert.problem(old, world.boundary_ring) == "schema"
    hex_nonce = _resign(x, _shared_key(world), nonce=d.certificate.cert["nonce"])
    assert xcert.problem(hex_nonce, world.boundary_ring) == "schema"
    schema = json.loads((ROOT / "backend" / "common" / "schemas" / "external_certificate.schema.json").read_text(encoding="utf-8"))
    assert schema["additionalProperties"] is False and sorted(schema["required"]) == sorted(xcert.FIELDS)
    assert schema["$id"].endswith(":3")


# XC02 ----------------------------------------------------------------------


def test_xc02_times_are_quantized_and_ttl_is_common(world):
    assert xcert.quantize(1_800_000_007.9) == 1_800_000_000 and xcert.quantize(1_800_000_010) == 1_800_000_010
    world.clock[0] = 1_800_000_007.0
    d = _passed(world)
    x = _issuer(world).for_external_node(d.certificate)
    assert d.certificate.cert["issued_at"] == 1_800_000_007
    assert x["issued_at"] == 1_800_000_000 and x["expires_at"] - x["issued_at"] == xcert.TTL_SECONDS
    assert x["issued_at"] % xcert.TIME_QUANTUM == 0
    unquantized = _resign(x, _shared_key(world), issued_at=1_800_000_007, expires_at=1_800_000_007 + xcert.TTL_SECONDS)
    assert xcert.problem(unquantized, world.boundary_ring) == "schema"  # multipleOf 10
    other_ttl = _resign(x, _shared_key(world), expires_at=x["issued_at"] + 120)
    assert xcert.problem(other_ttl, world.boundary_ring) == "time"
    assert world.node_ext.check(other_ttl, None, d.outbound_body).code == "N-SIG"


# XC03 ----------------------------------------------------------------------


@pytest.fixture(scope="module")
def two_institutions(tmp_path_factory):
    from lab.tools.provision import provision

    base = tmp_path_factory.mktemp("xc03")
    a, b = base / "inst_a", base / "inst_b"
    provision(ROOT / "lab" / "datasets", a)
    provision(ROOT / "lab" / "datasets", b, shared_boundary=a / "core" / "keys" / config.SHARED_BOUNDARY_KEY_FILE)
    return a, b


def test_xc03_two_institutions_share_one_boundary_key_and_kid(two_institutions):
    a, b = two_institutions
    ka = load_signing_key(a / "core" / "keys" / config.SHARED_BOUNDARY_KEY_FILE)
    kb = load_signing_key(b / "core" / "keys" / config.SHARED_BOUNDARY_KEY_FILE)
    assert ka.key_id == kb.key_id == config.SHARED_BOUNDARY_KID
    assert ka.verify_key().to_record() == kb.verify_key().to_record()
    inst_a = load_signing_key(a / "core" / "keys" / "inst_cert_signing.json")
    inst_b = load_signing_key(b / "core" / "keys" / "inst_cert_signing.json")
    assert inst_a.verify_key().to_record() != inst_b.verify_key().to_record()  # 기관 확인서 키는 기관마다 다르다
    for state in (a, b):
        ring = read_json(state / "node" / config.SHARED_BOUNDARY_RING_FILE)
        assert [r["key_id"] for r in ring] == [config.SHARED_BOUNDARY_KID] and "private" not in json.dumps(ring)
        for area in ("node", "node_int", "relay", "terminal", "egress"):
            for path in (state / area).rglob("*.json"):
                assert config.SHARED_BOUNDARY_KEY_FILE != path.name, path  # 공용 경계 비밀키 파일은 core 에만


def test_xc03b_certificates_from_two_institutions_look_alike():
    from backend.common.refs import InstitutionRefs
    from backend.gateway.core.certificate import IssuedCertificate

    shared = SigningKey.generate(config.SHARED_BOUNDARY_KID)
    ring = KeyRing([shared.verify_key()])
    from backend.gateway.core.certificate import CertificateIssuer

    certs = []
    for i in (1, 2):
        issuer = CertificateIssuer(SigningKey.generate(f"INST-CERT-0{i}"), InstitutionRefs(bytes([i]) * 32), boundary_key=shared)
        internal = {"nonce": f"{i:032x}", "issued_at": 1_800_000_003, "dest_id": "ext-ai", "grade_ceiling": "O", "body_digest": "b" * 64,
                    "policy_version": f"p-inst-{i}", "sig": {"key_id": f"INST-CERT-0{i}", "value": "x"}}
        issued = IssuedCertificate(internal, certificate_hash(internal), "a" * 64, xcert.new_c_salt())
        certs.append(issuer.for_external_node(issued))
    for x in certs:
        assert xcert.problem(x, ring) is None and inst_fields(x, xcert.header_names(x)) == []
    same = {k for k in xcert.FIELDS if certs[0][k] == certs[1][k]}
    assert same >= {"xcert_version", "issued_at", "expires_at", "dest_id", "grade_ceiling", "boundary_kid"}


def test_xc03c_issuer_refuses_institution_key_as_boundary_key():
    from backend.common.refs import InstitutionRefs
    from backend.gateway.core.certificate import CertificateIssuer

    inst = SigningKey.generate("INST-CERT-01")
    with pytest.raises(ValueError):
        CertificateIssuer(inst, InstitutionRefs(b"k" * 32), boundary_key=inst)


# XC04 ----------------------------------------------------------------------


def _node_payload(world, d, cert):
    status, payload = FakeNode(world).respond(world.policy.current().destinations["ext-ai"], cert, None, d.outbound_body)
    assert status == 200, payload
    return payload


def test_xc04_commitment_opens_and_mismatch_is_d_swp(world):
    dest = world.policy.current().destinations["ext-ai"]
    importer = world.pipeline.core.importer
    d = _passed(world, "sess-xc04-0001")
    x = _issuer(world).for_external_node(d.certificate)
    sent = SentContext.from_certificate(x, internal_cert=d.certificate.cert, c_salt_hex=d.certificate.c_salt_hex, internal_dest_id="ext-ai")
    assert sent.cert_commitment == x["cert_commitment"] and sent.commitment_opens()
    assert importer.judge(sent, dest, _node_payload(world, d, x)).ok

    # 보관한 c_salt 가 다름
    d2 = _passed(world, "sess-xc04-0002")
    x2 = _issuer(world).for_external_node(d2.certificate)
    wrong_salt = dataclasses.replace(d2.certificate, c_salt_hex=xcert.new_c_salt())
    r = importer.judge(SentContext.from_certificate(x2, internal_cert=wrong_salt.cert, c_salt_hex=wrong_salt.c_salt_hex, internal_dest_id="ext-ai"),
                       dest, _node_payload(world, d2, x2))
    assert (r.ok, r.code, r.step) == (False, "D-SWP", 4)

    # 공용 경계 키를 가진 쪽이 커밋먼트를 바꿔 다시 서명: 노드는 받지만 반입 판정이 커밋먼트를 열지 못한다
    d3 = _passed(world, "sess-xc04-0003")
    x3 = _resign(_issuer(world).for_external_node(d3.certificate), _shared_key(world), cert_commitment="c" * 64)
    r = importer.judge(SentContext.from_certificate(x3, internal_cert=d3.certificate.cert, c_salt_hex=d3.certificate.c_salt_hex, internal_dest_id="ext-ai"),
                       dest, _node_payload(world, d3, x3))
    assert (r.ok, r.code, r.step) == (False, "D-SWP", 4)

    # 다른 요청의 내부 확인서로 열기
    d4 = _passed(world, "sess-xc04-0004")
    x4 = _issuer(world).for_external_node(d4.certificate)
    other = dataclasses.replace(d4.certificate, cert=d3.certificate.cert)
    r = importer.judge(SentContext.from_certificate(x4, internal_cert=other.cert, c_salt_hex=other.c_salt_hex, internal_dest_id="ext-ai"),
                       dest, _node_payload(world, d4, x4))
    assert (r.ok, r.code, r.step) == (False, "D-SWP", 4)

    # 열기 재료가 없음
    d5 = _passed(world, "sess-xc04-0005")
    x5 = _issuer(world).for_external_node(d5.certificate)
    r = importer.judge(SentContext.from_certificate(x5), dest, _node_payload(world, d5, x5))
    assert (r.ok, r.code, r.step) == (False, "D-SWP", 4)


def test_xc04b_pipeline_end_to_end_passes_with_external_certificate(world):
    node = FakeNode(world)
    o = asyncio.run(world.pipeline.handle(_client(world).request("TPL-FREE-01", "sess-xc04-0101").free_text("안녕하세요").build(), node))
    assert o.action == "PASS" and o.import_result is not None and o.import_result.ok
    assert o.decision.cert_profile == "external" and not o.decision.experimental


@pytest.mark.parametrize(("damaged", "code", "step"), [
    ("missing", "D-SWP", 4),
    ("replaced", "D-SWP", 4),
    ("missing_with_no_evidence", "D-EVI", 1),
])
def test_xc04c_pipeline_reopens_sealed_commitment_material(tmp_path, damaged, code, step):
    w = build_world(audit_dir=tmp_path)
    node = FakeNode(w)

    async def send(dest, envelope, path_mode):
        result = await node(dest, envelope, path_mode)
        assert result.status == 200
        salts = tmp_path / COMMITMENT_SALTS_FILE
        if damaged == "replaced":
            doc = w.store.rows(COMMITMENT_SALTS_FILE)[0]
            row = json.loads(salts.read_bytes())
            changed = seal(w.store._key, "commitment-salt", {**doc, "c_salt": xcert.new_c_salt()},
                           seq=row["seq"], prev=row["prev"])
            salts.write_text(json.dumps(changed) + "\n", encoding="utf-8")
        else:
            salts.unlink()
        if damaged == "missing_with_no_evidence":
            result.payload.pop(EVIDENCE_FIELD)
        return result

    outcome = asyncio.run(w.pipeline.handle(_body(w, "sess-xc04-0102"), send))
    assert outcome.action == "BLOCK" and outcome.codes == [code] and outcome.content is None
    assert outcome.import_result.step == step


# XC05 ----------------------------------------------------------------------


def test_xc05_node_rejects_non_shared_signatures_with_n_sig_and_swaps_with_n_dig(world):
    d = _passed(world, "sess-xc05-0001")
    x = _issuer(world).for_external_node(d.certificate)
    body = d.outbound_body
    fresh = lambda: NodePrecheck("node-01", Grade.O, world.boundary_ring, clock=lambda: world.clock[0], external=True)  # noqa: E731
    assert fresh().check(_resign(x, _shared_key(world), dest_id="ext-ai"), None, body).code == "N-DST"  # 기관 안 목적지 이름은 노드 식별자가 아님
    # 기관별 경계 키(같은 형식의 다른 키 ID)와 기관 확인서 키로 서명
    per_inst = SigningKey.generate("bnd-2026-11")
    assert fresh().check(_resign(x, per_inst, boundary_kid="bnd-2026-11"), None, body).code == "N-SIG"
    inst_key = SigningKey.generate("INST-CERT-01")
    forged = sign_detached(inst_key, {k: v for k, v in x.items() if k != xcert.SIG_FIELD}, sig_field=xcert.SIG_FIELD)
    assert fresh().check(forged, None, body).code == "N-SIG"  # 같은 kid 로 다른 키가 서명
    # 내부 확인서(현행 확인서)를 외부 노드에 보냄
    assert fresh().check(d.certificate.cert, d.certificate.salt_hex, body).code == "N-SIG"
    # 금지 필드를 넣고 공용 키로 다시 서명
    assert fresh().check(_resign(x, _shared_key(world), session_key="s" * 64), None, body).code == "N-SIG"
    # 검사 뒤 본문 바꿔치기(C06)
    swapped = {**body, "messages": [{"role": "user", "content": "바뀐 내용"}]}
    assert fresh().check(x, None, swapped).code == "N-DIG"
    # salt 를 바꾸면 서명이 깨진다
    assert fresh().check({**x, "salt": "0" * 64}, None, body).code == "N-SIG"
    # 정상, 그리고 같은 nonce 재사용
    node = fresh()
    assert node.check(x, None, body).ok and node.check(x, None, body).code == "N-RPL"


# XC06 ----------------------------------------------------------------------


def _ctx(cert, *, profile="external", headers=None, salt_outside=False, experiments=None, ring=None):
    return {"dest_id": "ext-ai", "transport": "ohttp", "relay_id": "relay-lab-1", "key_id": 1,
            "headers": headers if headers is not None else xcert.header_names(cert), "certificate": cert, "certificate_profile": profile,
            "salt_outside": salt_outside, "experiments": experiments or {"ohttp_only": False, "current_certificate": False}, "boundary_ring": ring}


def test_xc06_egress_identity_check_allows_only_the_external_certificate(world):
    d = _passed(world, "sess-xc06-0001")
    x = _issuer(world).for_external_node(d.certificate)
    idn = IdentityHygieneCheck()
    ring = world.boundary_ring
    assert idn.check(_ctx(x, ring=ring), None, {}) is None
    assert xcert.header_names(x) == ["content-type", xcert.HEADER]
    assert idn.check(_ctx(x, ring=ring, headers=["content-type", xcert.HEADER, "x-api-key"]), None, {}) == "B-IDN"
    assert idn.check(_ctx(x, ring=ring, headers=["content-type", xcert.HEADER, xcert.LEGACY_SALT_HEADER]), None, {}) == "B-IDN"
    assert idn.check(_ctx(x, ring=ring, salt_outside=True), None, {}) == "B-IDN"
    assert idn.check(_ctx(_resign(x, _shared_key(world), policy_version="p-x"), ring=ring), None, {}) == "B-IDN"
    inst_key = SigningKey.generate("INST-CERT-01")
    assert idn.check(_ctx(_resign(x, inst_key, boundary_kid="bnd-2026-01"), ring=ring), None, {}) == "B-IDN"
    assert idn.check(_ctx(d.certificate.cert, ring=ring), None, {}) == "B-IDN"  # 내부 확인서를 외부용으로
    assert idn.check(_ctx(x, ring=None), None, {}) == "B-IDN"  # 링이 없으면 닫힌다
    assert idn.check(_ctx(x, ring=ring, profile="unknown"), None, {}) == "B-IDN"
    # 현행 확인서(O1): 서명된 실험 정책이 있을 때만 n2sf-salt 와 내부 확인서를 허용
    cur_headers = xcert.header_names(d.certificate.cert, d.certificate.salt_hex)
    assert idn.check(_ctx(d.certificate.cert, profile="current", headers=cur_headers, salt_outside=True, ring=ring), None, {}) == "B-IDN"
    allowed = {"ohttp_only": False, "current_certificate": True}
    assert idn.check(_ctx(d.certificate.cert, profile="current", headers=cur_headers, salt_outside=True, ring=ring, experiments=allowed),
                     None, {}) is None
    assert idn.check(_ctx(x, profile="current", ring=ring, experiments=allowed), None, {}) == "B-IDN"  # 현행인데 내부 확인서가 아님
    # 설정과 무관하게 path 는 맨 앞, idn 은 맨 뒤에 늘 붙는다(R2-M3)
    assert from_env("path").names == ["path", "key", "idn"]


def test_xc06b_egress_send_refuses_institution_signed_certificate(world, monkeypatch):
    import secrets

    from backend.common.policy_live import BundleWatcher
    from lab.services import egress_app
    from testkit.fixtures import TEST_KEY_CONFIG_SHA256

    d = _passed(world, "sess-xc06-0101")
    x = _issuer(world).for_external_node(d.certificate)
    bundle = world.policy.current()
    monkeypatch.setattr(egress_app, "RELAY_ID", "relay-test-1")
    monkeypatch.setattr(egress_app, "_parts", {"key_config_sha256": TEST_KEY_CONFIG_SHA256, "core_key": secrets.token_bytes(32),
                                               "boundary_ring": world.boundary_ring, "watch": BundleWatcher(None, KeyRing(), bundle)})
    called = []
    monkeypatch.setattr(egress_app.safe_http, "arequest", lambda *a, **k: called.append(a))
    forged = _resign(x, SigningKey.generate("bnd-2026-02"), boundary_kid="bnd-2026-02")
    for cert, salt, profile in ((forged, None, "external"), (x, d.certificate.salt_hex, "external"),
                                (d.certificate.cert, d.certificate.salt_hex, "current")):
        env = egress_app.Envelope(certificate=cert, salt=salt, body=d.outbound_body, transport="ohttp", dest_id="ext-ai", certificate_profile=profile)
        assert asyncio.run(egress_app._send(env, bundle))["transport_code"] == "B-IDN"
    assert called == []


# XC07 ----------------------------------------------------------------------


def _meta(world, profile, roles=("n2sf-user",)):
    return RequestMeta(authorization=f"Bearer {world.token(roles=roles)}", terminal_id=TEST_TERMINAL_ID, cert_profile=profile)


def _body(world, session):
    return _client(world).request("TPL-FREE-01", session).free_text("짧게 요약해 주세요.").build()


def test_xc07_current_certificate_needs_signed_policy_and_experimenter_role():
    plain_world = build_world()
    d = plain_world.pipeline.evaluate(_body(plain_world, "sess-xc07-0001"), _meta(plain_world, "current", ("n2sf-user", EXPERIMENTER_ROLE)))
    assert d.action == "BLOCK" and "B-IDN" in d.codes and d.certificate is None
    w = build_world(current_certificate=True)
    d = w.pipeline.evaluate(_body(w, "sess-xc07-0002"), _meta(w, "current"))
    assert d.action == "BLOCK" and "B-IDN" in d.codes
    d = w.pipeline.evaluate(_body(w, "sess-xc07-0003"), _meta(w, "current", ("n2sf-user", EXPERIMENTER_ROLE)))
    assert d.action == "PASS" and d.cert_profile == "current" and d.experimental
    note = next(s for s in d.stages if s.stage == "certificate").note or ""
    assert "current_certificate" in note
    sent = w.pipeline.core.issuer.node_certificate(d.certificate, d.cert_profile)
    assert sent is d.certificate.cert and "sig" in sent  # O1 구성: 기관 키 서명·세션 연쇄 그대로
    # 기본은 외부용 확인서. 실험 정책이 켜져 있어도 구성 헤더가 없으면 외부용
    d = w.pipeline.evaluate(_body(w, "sess-xc07-0004"), _meta(w, None, ("n2sf-user", EXPERIMENTER_ROLE)))
    assert d.action == "PASS" and d.cert_profile == "external" and not d.experimental
    # 외부 노드는 공용 경계 링만 가지므로 현행 확인서는 N-SIG(O1 은 기관 확인서 공개키를 가진 실험 노드에서만 잰다)
    d = w.pipeline.evaluate(_body(w, "sess-xc07-0005"), _meta(w, "current", ("n2sf-user", EXPERIMENTER_ROLE)))
    assert w.node_ext.check(d.certificate.cert, d.certificate.salt_hex, d.outbound_body).code == "N-SIG"


# XC08 ----------------------------------------------------------------------


def test_xc08_c_salt_stays_in_the_institution_store(tmp_path):
    w = build_world(audit_dir=tmp_path)
    o = asyncio.run(w.pipeline.handle(_body(w, "sess-xc08-0001"), FakeNode(w)))
    assert o.action == "PASS"
    d = o.decision
    c_salt = d.certificate.c_salt_hex
    assert len(bytes.fromhex(c_salt)) == xcert.C_SALT_BYTES and c_salt not in repr(d.certificate)
    salts = w.store.rows("commitment_salts.jsonl")
    assert salts == [{"cert_hash": d.certificate.cert_hash, "c_salt": c_salt}]
    for name in ("audit.jsonl", "certificates.jsonl", "commitment_salts.jsonl"):  # 보관 파일도 저장 시 암호화(R2-M7)
        assert c_salt not in (tmp_path / name).read_text(encoding="utf-8"), name
    for name in ("audit.jsonl", "certificates.jsonl"):
        assert c_salt not in json.dumps(w.store.rows(name), ensure_ascii=False), name
    assert c_salt not in json.dumps([st.record() for st in d.stages], ensure_ascii=False)
    assert c_salt not in json.dumps(o.record, ensure_ascii=False) and c_salt not in json.dumps(d.audit, ensure_ascii=False)
    bad = w.pipeline.evaluate(_body(w, "sess-xc08-0002"), _meta(w, "nonsense"))
    assert bad.action == "BLOCK" and bad.codes == ["B-SCH"]


# XC09 ----------------------------------------------------------------------


def test_xc09_observation_criteria_edition_two(world):
    d = _passed(world, "sess-xc09-0001")
    x = _issuer(world).for_external_node(d.certificate)
    names = xcert.header_names(x)
    assert inst_fields(x, names) == []
    assert inst_fields_prev(x, names) == ["certificate.boundary_kid", "header.n2sf-certificate"]
    cur = d.certificate.cert
    got = inst_fields(cur, xcert.header_names(cur, d.certificate.salt_hex))
    for f in ("certificate.sig.key_id", "certificate.session.session_key", "certificate.policy_version",  # 첫 요청이라 prev_cert_hash 는 null
              "certificate.registry_snapshot", "certificate.catalog_hash", "certificate.user_ref", "certificate.terminal_ref", "certificate.request_ref"):
        assert f in got, f
    assert inst_fields({"terminal_id": "t", "key_id": "k"}, ["Cookie"]) == ["certificate.key_id", "certificate.terminal_id", "header.cookie"]
