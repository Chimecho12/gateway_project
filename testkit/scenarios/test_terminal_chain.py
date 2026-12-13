"""단말 사슬 a(D4): 단말 인증서(mTLS), 단말 상태 수집·보고·판단, B-DEV 강제, 모의 에이전트, 단말 목록 화면 API.

TC01 provision: 시험 CA·서버·단말 인증서·폐기 목록이 쓰는 영역에만 놓이고, 에이전트 수신의 참조값 키가 core 와 같은 참조값을 만든다
TC02 단말 인증서 확인: 다른 CA·서버 인증서·폐기·폐기 목록 없음·오래된 폐기 목록은 거부, 폐기 목록이 바뀌면 다시 읽는다
TC03 1단계: 인증서 없음·폐기·헤더 불일치·토큰 단말 불일치는 B-AUT, 폐기 인증서여도 단말 참조값을 남긴다(B-AUT 반복 계수)
TC04 2단계: 보고 없음·시한 초과·규칙 불일치·자체 점검 실패·다른 인증서의 보고는 B-DEV, 허용이면 통과하고 내부 확인서에 상태 해시
TC05 강제 끔(서명 정책 terminals.enforce=false): 미확인이어도 통과하고 단계 결과는 unknown 으로 남는다
TC06 에이전트 수신(앱): 인증서 없는 보고 401, 형식 오류 400, 크기 초과 413, 관리 경로 없음, 등록부에 단말 ID 원값·규칙 원문 없음
TC07 모의 에이전트 보고 형식(osquery 모양): normal 은 기준 프로필 해시, tamper 는 불일치·NONCOMPLIANT
TC08 실제 TLS(lab.services.serve): 인증서 없는 연결은 TLS 단계에서 끊고, 인증서 연결은 보고가 되며, 폐기 목록 교체를 재기동 없이 반영
TC09 control 단말 목록(/v1/terminals): 관리자만, 상태·이유·개수, 조회 기록, 단말 ID 원값·인증서 지문 없음
TC10 정책 판 7: terminals 칸 검사(채우지 않은 해시·주기≥시한·칸 없음 거부), 판 6 이하는 기본값(강제 켬), 시한 단축 판
"""
from __future__ import annotations

import asyncio
import base64
import copy
import datetime as dt
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from backend.common import tls as pki
from backend.common.policy import PolicyError, load_bundle, sign_bundle
from backend.common.refs import load_refs
from backend.common.schema import errors as schema_errors
from backend.common.signing import KeyRing
from backend.common.terminal_state import RECORD_VERSION, RegistryFolder, TerminalSettings, evaluate, load_profile, profile_digest
from backend.control.terminals import MAX_REPORT_BYTES, ReportError, TerminalIntake, TerminalRefKey
from backend.gateway.core.pipeline import RequestMeta
from backend.gateway.core.posture import RegistryPosture, posture_hash
from lab import config
from lab.agent.__main__ import TAMPER_RULE
from lab.agent.collector import build_report
from lab.store import read_json
from lab.tools import issuer
from lab.tools import policy as policy_tool
from lab.tools.provision import KEY_PLACEMENT, provision
from testkit import devices
from testkit.clients.fake_node import FakeNode
from testkit.clients.manifest_client import ManifestClient
from testkit.fixtures import TEST_TERMINAL_ID, build_world, policy_source

ROOT = Path(__file__).resolve().parents[2]
CERT_SHA = "ab" * 32


@pytest.fixture(scope="module")
def state(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("tc") / "state"
    provision(ROOT / "lab" / "datasets", out)
    return out


def _body(w, session: str) -> dict:
    client = ManifestClient(w.catalog, w.documents, w.user_keys["user-001"])
    return client.request("TPL-SUMMARY-01", session, model="ext-gpt2").slot("length", "3문장").slot("lang", "한국어로").document("D-1001").build()


def _meta(w, *, device=None, device_error=None, header: str | None = TEST_TERMINAL_ID, **token_kw) -> RequestMeta:
    return RequestMeta(authorization=f"Bearer {w.token(**token_kw)}", terminal_id=header, device=device, device_error=device_error)


def _run(w, body, meta):
    return asyncio.run(w.pipeline.handle(body, FakeNode(w), meta))


def _stage(record: dict, name: str) -> dict:
    return next(s for s in record["stages"] if s["stage"] == name)


def _record(w, **kw) -> dict:
    base = {"record_version": RECORD_VERSION, "terminal_ref": w.refs.terminal_ref(TEST_TERMINAL_ID), "ref_kid": w.refs.kid,
            "received_at": round(time.time(), 3), "seq": 1, "report_sha256": "0" * 64, "rules_sha256": profile_digest(), "rule_count": 9,
            "profile_id": "TP-LAB-1", "self_check": "COMPLIANT", "agent_version": "sim-1.0", "collector": "osquery-sim", "os": "Linux 6",
            "cert_sha256": CERT_SHA}
    return {**base, **kw}


@pytest.fixture()
def chain(tmp_path):
    """단말 인증서를 요구하는 core(서비스 조립과 같음)와 단말 상태 등록부."""
    folder = tmp_path / "terminals"
    w = build_world(posture=RegistryPosture(folder))
    w.pipeline.core.device_required = True
    return SimpleNamespace(w=w, folder=folder, registry=RegistryFolder(folder), device=pki.DeviceIdentity(TEST_TERMINAL_ID, CERT_SHA))


# TC01 provision ---------------------------------------------------------------------------------------------------


def test_tc01_provision_places_pki_by_area_and_agent_ref_matches_core(state):
    ca = (state / "admin" / "pki" / "ca.pem").read_bytes()
    for area in ("core", "control_agent", "terminal", "agent"):
        assert (state / area / "tls" / "ca.pem").read_bytes() == ca, area
    assert pki.subject_cn((state / "terminal" / "tls" / "device.pem").read_bytes()) == config.TERMINAL_ID
    assert pki.subject_cn((state / "terminal" / "tls" / "noagent.pem").read_bytes()) == config.NOAGENT_TERMINAL_ID
    assert (state / "agent" / "tls" / "device.pem").read_bytes() == (state / "terminal" / "tls" / "device.pem").read_bytes()
    keys = {p.relative_to(state).as_posix() for p in state.rglob("*.key")}
    assert keys == {"core/tls/server.key", "control_agent/tls/server.key", "terminal/tls/device.key", "terminal/tls/noagent.key",
                    "agent/tls/device.key", "terminal2/tls/device.key", "agent2/tls/device.key", "admin/pki/ca.key"}
    assert KEY_PLACEMENT["tls/device.key"] == ("terminal", "agent", "terminal2", "agent2") and KEY_PLACEMENT["pki/ca.key"] == ("admin",)
    assert pki.subject_cn((state / "terminal2" / "tls" / "device.pem").read_bytes()) == "TERM-LAB-002"  # D5: 단말마다 다른 인증서
    assert not (state / "control" / "tls").exists() and not (state / "core" / "keys" / "terminal_ref.json").exists()
    profile = read_json(state / "agent" / "profile.json")
    assert profile["profile_id"] == "TP-LAB-1" and profile["report_interval_seconds"] == 10
    # 에이전트 수신은 기관 HMAC 주 키가 아닌 terminal-ref 하위 키만 갖고, core 와 같은 참조값을 만든다
    ref_key = read_json(state / "control_agent" / "keys" / "terminal_ref.json")
    assert set(ref_key) == {"kid", "key"} and not (state / "control_agent" / "keys" / "hmac_key.json").exists()
    agent_ref = TerminalRefKey(ref_key["kid"], base64.b64decode(ref_key["key"])).ref(config.TERMINAL_ID)
    refs = load_refs(state / "core" / "keys" / "hmac_key.json")
    assert agent_ref == refs.terminal_ref(config.TERMINAL_ID) and ref_key["kid"] == refs.kid
    # 정책 묶음의 기준 프로필 해시는 provision 이 채운다
    bundle = read_json(state / "core" / "policy" / "policy_bundle.json")
    assert bundle["bundle_version"] == "8" and bundle["terminals"]["profile"]["rules_sha256"] == profile_digest() and bundle["terminals"]["enforce"] is True


# TC02 단말 인증서 확인 ---------------------------------------------------------------------------------------------


def _admin_ca(state: Path) -> pki.Issued:
    return pki.load_ca((state / "admin" / "pki" / "ca.pem").read_bytes(), (state / "admin" / "pki" / "ca.key").read_bytes())


def test_tc02_device_verifier_rejects_foreign_server_revoked_and_stale_crl(state, tmp_path):
    folder = tmp_path / "tls"
    shutil.copytree(state / "core" / "tls", folder)
    verifier = pki.DeviceVerifier(folder)
    good = devices.device_pem(state)
    identity = verifier.verify_pem(good)
    assert identity.terminal_id == config.TERMINAL_ID and len(identity.cert_sha256) == 64
    assert verifier.crl_status() == {"loaded": True, "fresh": True, "revoked": 0}

    with pytest.raises(pki.DeviceAuthError) as e:
        verifier.verify_pem(None)
    assert e.value.reason == "missing"
    other = pki.make_ca("Other CA")
    with pytest.raises(pki.DeviceAuthError) as e:
        verifier.verify_pem(pki.issue_device(other, config.TERMINAL_ID).cert_pem)
    assert e.value.reason == "invalid" and e.value.terminal_id is None  # 다른 CA 의 신원은 믿지 않는다
    with pytest.raises(pki.DeviceAuthError) as e:
        verifier.verify_pem((folder / "server.pem").read_bytes())  # 서버 인증서(서버 인증 용도)는 단말 인증서가 아니다
    assert e.value.reason == "invalid"

    # 폐기: CA 열쇠(관리 PC 전용)로 새 폐기 목록을 쓰면 재기동 없이 반영된다
    ca = _admin_ca(state)
    pki.write_pem(folder / "crl.pem", pki.make_crl(ca, [pki.serial_of(good.encode("ascii"))]))
    with pytest.raises(pki.DeviceAuthError) as e:
        verifier.verify_pem(good)
    assert e.value.reason == "revoked" and e.value.terminal_id == config.TERMINAL_ID
    assert verifier.verify_pem(devices.device_pem(state, "noagent")).terminal_id == config.NOAGENT_TERMINAL_ID

    # 폐기 목록이 없거나, 다른 CA 가 서명했거나, 다음 갱신 시각이 지났으면 모두 거부(실패 시 닫힘)
    (folder / "crl.pem").unlink()
    with pytest.raises(pki.DeviceAuthError) as e:
        pki.DeviceVerifier(folder).verify_pem(good)
    assert e.value.reason == "crl"
    pki.write_pem(folder / "crl.pem", pki.make_crl(other))
    with pytest.raises(pki.DeviceAuthError) as e:
        pki.DeviceVerifier(folder).verify_pem(good)
    assert e.value.reason == "crl"
    pki.write_pem(folder / "crl.pem", pki.make_crl(ca, days=1))
    late = pki.DeviceVerifier(folder, clock=lambda: dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=2))
    with pytest.raises(pki.DeviceAuthError) as e:
        late.verify_pem(good)
    assert e.value.reason == "crl" and late.crl_status()["fresh"] is False


# TC03 1단계(인증서·결속) -------------------------------------------------------------------------------------------


def test_tc03_auth_requires_certificate_and_binds_header_and_token(chain):
    w, device = chain.w, chain.device
    chain.registry.write(_record(w))
    ref = w.refs.terminal_ref(TEST_TERMINAL_ID)

    out = _run(w, _body(w, "sess-tc03-0001"), _meta(w))
    assert out.codes == ["B-AUT"] and _stage(out.record, "auth")["note"] == "client_cert:missing"
    assert out.record["terminal_ref"] is None  # 인증서가 없으면 헤더 값은 믿지 않는다

    revoked = pki.DeviceAuthError("revoked", TEST_TERMINAL_ID)
    out = _run(w, _body(w, "sess-tc03-0002"), _meta(w, device_error=revoked))
    assert out.codes == ["B-AUT"] and _stage(out.record, "auth")["note"] == "client_cert:revoked"
    assert out.record["terminal_ref"] == ref  # CA 가 서명한 인증서의 신원은 B-AUT 이어도 남긴다(반복 단말 계수)
    assert TEST_TERMINAL_ID not in json.dumps(out.record)

    out = _run(w, _body(w, "sess-tc03-0003"), _meta(w, device=device, header="TERM-T-999"))
    assert out.codes == ["B-AUT"] and _stage(out.record, "auth")["note"] == "terminal" and out.record["terminal_ref"] == ref
    out = _run(w, _body(w, "sess-tc03-0004"), _meta(w, device=device, extra={"n2sf_tid": "TERM-T-999"}))
    assert out.codes == ["B-AUT"]  # 토큰의 단말 클레임이 인증서 신원과 다름

    out = _run(w, _body(w, "sess-tc03-0005"), _meta(w, device=device))
    assert out.action == "PASS" and _stage(out.record, "auth")["note"] == "단말 인증서(mTLS)·토큰 결속"
    out = _run(w, _body(w, "sess-tc03-0006"), _meta(w, device=device, header=None))
    assert out.action == "PASS"  # 헤더가 없으면 인증서 신원으로


# TC04 2단계(단말 상태) ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize("case,record_kw,state,reason", [
    ("none", None, "unknown", "no_report"),
    ("stal", {"received_at": round(time.time() - 3600, 3)}, "stale", "heartbeat_timeout"),
    ("rule", {"rules_sha256": "cd" * 32}, "unknown", "rules_mismatch"),
    ("self", {"self_check": "NONCOMPLIANT"}, "unknown", "self_check"),
    ("cert", {"cert_sha256": "ef" * 32}, "unknown", "cert_mismatch"),
])
def test_tc04_posture_blocks_with_b_dev(chain, case, record_kw, state, reason):
    w = chain.w
    if record_kw is not None:
        chain.registry.write(_record(w, **record_kw))
    out = _run(w, _body(w, f"sess-tc04-{case}"), _meta(w, device=chain.device))
    assert out.action == "BLOCK" and out.codes == ["B-DEV"]
    stage = _stage(out.record, "posture")
    assert stage["result"] == "block" and stage["note"] == f"단말 상태 {state}({reason})"
    assert out.record["posture"] == state and _stage(out.record, "format")["result"] == "not_reached"
    assert out.record["policy_version"] == w.policy.current().policy_version  # 막은 근거인 서명 정책 판
    assert schema_errors("verdict_record", out.record) == []


def test_tc04b_allowed_terminal_passes_and_certificate_carries_posture_hash(chain):
    w = chain.w
    record = _record(w)
    chain.registry.write(record)
    decision = w.pipeline.core.evaluate(_body(w, "sess-tc04-0006"), _meta(w, device=chain.device))
    assert decision.action == "PASS" and decision.ctx.posture == "allowed"
    expected = evaluate(record, w.policy.current().terminal_settings, time.time(), CERT_SHA)
    assert decision.certificate.cert["device_posture_hash"] == posture_hash(expected)
    out = _run(w, _body(w, "sess-tc04-0007"), _meta(w, device=chain.device))
    assert out.action == "PASS" and out.record["posture"] == "allowed" and _stage(out.record, "posture")["note"] == "단말 상태 allowed(ok)"
    # 등록부 파일이 깨지면 미확인(registry_error) → B-DEV
    chain.registry.path(record["terminal_ref"]).write_text("{", encoding="utf-8")
    out = _run(w, _body(w, "sess-tc04-0008"), _meta(w, device=chain.device))
    assert out.codes == ["B-DEV"] and "registry_error" in _stage(out.record, "posture")["note"]


# TC05 강제 끔 -----------------------------------------------------------------------------------------------------


def test_tc05_enforce_off_records_unknown_and_passes(chain):
    w = chain.w
    src = policy_source()
    src["terminals"]["enforce"] = False
    bundle = load_bundle(sign_bundle(w.policy_key, src), KeyRing([w.policy_key.verify_key()]))
    w.policy._bundle = w.policy._current = bundle
    assert w.policy.current().terminal_settings.enforce is False
    out = _run(w, _body(w, "sess-tc05-0001"), _meta(w, device=chain.device))
    assert out.action == "PASS" and out.record["posture"] == "unknown"
    stage = _stage(out.record, "posture")
    assert stage["result"] == "unknown" and "강제 끔" in stage["note"]


# TC06 에이전트 수신 ------------------------------------------------------------------------------------------------


def _report(state: Path, mode: str = "normal", seq: int = 1) -> dict:
    profile = read_json(state / "agent" / "profile.json")
    rules = list(profile["rules"]) + ([TAMPER_RULE] if mode == "tamper" else [])
    return build_report(seq, profile, rules, mode)


@pytest.fixture()
def agent(state, tmp_path, monkeypatch):
    from lab.services import agent_app

    monkeypatch.setattr(config, "STATE_DIR", state / "control_agent")
    monkeypatch.setattr(config, "TLS_DIR", "")
    monkeypatch.setattr(config, "TERMINALS_DIR", str(tmp_path / "terminals"))
    return SimpleNamespace(app=agent_app.app, folder=tmp_path / "terminals")


def test_tc06_agent_intake_requires_certificate_and_validates_reports(state, agent):
    body = _report(state)
    with TestClient(agent.app) as plain:
        assert plain.get("/healthz").json()["ok"] is True
        r = plain.post("/agent/report", json=body)
        assert r.status_code == 401 and r.json()["error"] == "client_cert:missing"
    with TestClient(devices.with_client_cert(agent.app, devices.device_pem(state))) as tc:
        ok = tc.post("/agent/report", json=body)
        assert ok.status_code == 200 and ok.json()["ok"] is True and ok.json()["seq"] == 1
        assert tc.post("/agent/report", content=b"{").status_code == 400
        bad = copy.deepcopy(body)
        bad["queries"][1]["snapshot"][0]["rules_sha256"] = "not-hex"
        assert tc.post("/agent/report", json=bad).json()["error"] == "bad_report"
        extra = copy.deepcopy(body)
        extra["terminal_id"] = config.TERMINAL_ID  # 신원은 인증서로만. 보고에 단말 ID 를 넣을 칸은 없다
        assert tc.post("/agent/report", json=extra).json()["error"] == "schema"
        assert tc.post("/agent/report", content=b" " * (MAX_REPORT_BYTES + 1)).status_code == 413
        for path in ("/v1/terminals", "/admin/terminals", "/v1/verdicts", "/admin/policy/drafts"):  # 관리 경로는 이 수신에 없다
            assert tc.get(path).status_code in (404, 405), path
    files = list(agent.folder.glob("*.json"))
    assert len(files) == 1
    raw = files[0].read_text(encoding="utf-8")
    record = json.loads(raw)
    assert schema_errors("terminal_record", record) == [] and record["rules_sha256"] == profile_digest()
    assert config.TERMINAL_ID not in raw and "n2sf_term" not in raw and "10.10.1." not in raw  # 단말 ID·규칙 원문 없음
    refs = load_refs(state / "core" / "keys" / "hmac_key.json")
    assert files[0].stem == refs.terminal_ref(config.TERMINAL_ID)  # core 가 같은 이름으로 찾는다


def test_tc06b_intake_rejects_size_and_bad_rows_without_writing(tmp_path):
    intake = TerminalIntake(RegistryFolder(tmp_path), TerminalRefKey("HMAC-01", b"k" * 32))
    device = pki.DeviceIdentity(TEST_TERMINAL_ID, CERT_SHA)
    with pytest.raises(ReportError) as e:
        intake.accept(device, b"x" * (MAX_REPORT_BYTES + 1))
    assert e.value.status == 413
    profile = load_profile()
    report = build_report(1, profile, profile["rules"], "normal")
    report["queries"] = [q for q in report["queries"] if q["name"] != "n2sf_agent"] + [report["queries"][0]]  # 같은 질의 둘, 점검 없음
    with pytest.raises(ReportError):
        intake.accept(device, json.dumps(report).encode())
    assert list(tmp_path.iterdir()) == []


# TC07 모의 에이전트 보고 ------------------------------------------------------------------------------------------


def test_tc07_mock_agent_reports_in_osquery_shape(state):
    normal, tamper = _report(state, "normal"), _report(state, "tamper", seq=2)
    for report in (normal, tamper):
        assert schema_errors("terminal_report", report) == []
        assert {q["name"] for q in report["queries"]} == {"os_version", "n2sf_firewall", "n2sf_agent", "osquery_info"}
        assert all(q["action"] == "snapshot" and all(isinstance(v, str) for row in q["snapshot"] for v in row.values()) for q in report["queries"])
        assert config.TERMINAL_ID not in json.dumps(report)
    rows = {q["name"]: q["snapshot"][0] for q in normal["queries"]}
    assert rows["n2sf_firewall"]["rules_sha256"] == profile_digest() and rows["n2sf_agent"]["self_check"] == "COMPLIANT"
    rows = {q["name"]: q["snapshot"][0] for q in tamper["queries"]}
    assert rows["n2sf_firewall"]["rules_sha256"] != profile_digest() and rows["n2sf_agent"]["self_check"] == "NONCOMPLIANT"
    assert rows["n2sf_firewall"]["rule_count"] == str(len(load_profile()["rules"]) + 1)


# TC08 실제 TLS 수신 ---------------------------------------------------------------------------------------------


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_tc08_serve_dual_listener_real_tls_round_trip(state, tmp_path):
    area = tmp_path / "control_agent"
    shutil.copytree(state / "control_agent", area)
    plain_port, tls_port = _free_port(), _free_port()
    env = {**os.environ, "N2SF_STATE": str(area), "N2SF_TERMINALS_DIR": str(tmp_path / "terminals"), "PYTHONPATH": str(ROOT),
           "PYTHONIOENCODING": "utf-8"}
    env.pop("N2SF_TLS_DIR", None)
    proc = subprocess.Popen([sys.executable, "-m", "lab.services.serve", "lab.services.agent_app:app", "--host", "127.0.0.1",
                             "--port", str(plain_port), "--tls-host", "127.0.0.1", "--tls-port", str(tls_port), "--tls-dir", str(area / "tls")],
                            cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    term = state / "terminal" / "tls"
    url = f"https://127.0.0.1:{tls_port}"
    try:
        deadline = time.monotonic() + 40
        while True:
            try:
                if httpx.get(f"http://127.0.0.1:{plain_port}/healthz", timeout=2, trust_env=False).status_code == 200:
                    with socket.create_connection(("127.0.0.1", tls_port), timeout=2):
                        break
            except (httpx.HTTPError, OSError):
                pass
            assert proc.poll() is None and time.monotonic() < deadline, "수신이 뜨지 않았다"
            time.sleep(0.3)
        with_cert = pki.client_context(term / "ca.pem", term / "device.pem", term / "device.key")
        r = httpx.post(f"{url}/agent/report", json=_report(state), verify=with_cert, timeout=10, trust_env=False)
        assert r.status_code == 200 and r.json()["ok"] is True
        assert httpx.get(f"{url}/v1/terminals", verify=with_cert, timeout=10, trust_env=False).status_code == 404
        with pytest.raises(httpx.HTTPError):  # 인증서 없는 연결은 TLS 단계에서 끊긴다
            httpx.post(f"{url}/agent/report", json=_report(state), verify=pki.client_context(term / "ca.pem"), timeout=10, trust_env=False)
        plain = httpx.post(f"http://127.0.0.1:{plain_port}/agent/report", json=_report(state), timeout=10, trust_env=False)
        assert plain.status_code == 401 and plain.json()["error"] == "client_cert:missing"  # 평문 수신은 보고를 받지 않는다
        # 관리 PC 가 폐기 목록을 바꿔 넣으면(같은 경로) 재기동 없이 그 인증서의 보고를 거부한다
        serial = pki.serial_of((term / "device.pem").read_bytes())
        pki.write_pem(area / "tls" / "crl.pem", pki.make_crl(_admin_ca(state), [serial]))
        r = httpx.post(f"{url}/agent/report", json=_report(state, seq=2), verify=with_cert, timeout=10, trust_env=False)
        assert r.status_code == 401 and r.json()["error"] == "client_cert:revoked"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=15)


# TC09 control 단말 목록 ------------------------------------------------------------------------------------------


@pytest.fixture()
def ctl(state, monkeypatch, tmp_path):
    from lab.services import control_app

    monkeypatch.setattr(config, "STATE_DIR", state / "control")
    monkeypatch.setattr(config, "CORE_STATE", str(state / "core"))
    monkeypatch.setattr(config, "POLICY_LIVE_DIR", "")
    monkeypatch.setattr(config, "CONTROL_DATA", str(tmp_path / "control"))
    monkeypatch.setattr(config, "TERMINALS_DIR", str(tmp_path / "terminals"))
    monkeypatch.setattr(control_app, "_parts", {})
    monkeypatch.setattr(control_app, "_recent_queries", {})
    priv = issuer.load_private(state / "issuer")
    admin = {"authorization": "Bearer " + issuer.mint(priv, "admin-001", ["n2sf-admin"])}
    user = {"authorization": "Bearer " + issuer.mint(priv, "user-001", ["n2sf-user"])}
    return SimpleNamespace(client=TestClient(control_app.app), admin=admin, user=user, folder=tmp_path / "terminals",
                           trail=lambda: control_app.parts()["trail"])


def test_tc09_admin_terminal_list_states_and_audit(state, ctl):
    registry = RegistryFolder(ctl.folder)
    allowed = devices.record_for(state)
    registry.write(allowed)
    refs = load_refs(state / "core" / "keys" / "hmac_key.json")
    registry.write({**allowed, "terminal_ref": refs.terminal_ref("TERM-LAB-002"), "received_at": round(time.time() - 600, 3)})
    registry.write({**allowed, "terminal_ref": refs.terminal_ref("TERM-LAB-003"), "rules_sha256": "cd" * 32, "self_check": "NONCOMPLIANT"})

    assert ctl.client.get("/v1/terminals").status_code == 401
    assert ctl.client.get("/v1/terminals", headers=ctl.user).status_code == 403
    r = ctl.client.get("/v1/terminals", headers=ctl.admin)
    view = r.json()
    assert r.status_code == 200 and view["view_version"] == "2"
    assert view["counts"] == {"allowed": 1, "unknown": 1, "stale": 1, "isolated": 0}
    assert view["settings"]["enforce"] is True and view["settings"]["heartbeat_ttl_seconds"] == 60
    assert view["settings"]["rules_sha256"] == profile_digest()
    by_reason = {row["reason"]: row for row in view["terminals"]}
    assert set(by_reason) == {"ok", "heartbeat_timeout", "rules_mismatch"}
    assert by_reason["rules_mismatch"]["compliance"] == "NONCOMPLIANT" and by_reason["rules_mismatch"]["rules_match"] is False
    assert by_reason["ok"]["compliance"] == "COMPLIANT" and view["terminals"][-1]["state"] == "allowed"  # 허용이 아닌 단말 먼저
    dumped = json.dumps(view)
    assert "TERM-LAB" not in dumped and allowed["cert_sha256"] not in dumped and "cert_sha256" not in dumped
    assert ctl.client.get("/admin/terminals", headers=ctl.admin).status_code == 200  # 정식 경로
    kinds = [row["kind"] for row in ctl.trail().rows()]
    assert "terminal_view" in kinds and "access_denied" in kinds


# TC10 정책 판 7 -------------------------------------------------------------------------------------------------


def test_tc10_policy_v7_terminals_block_rules():
    w = build_world()
    good = policy_source()
    assert sign_bundle(w.policy_key, good)["bundle_version"] == "8"
    for change in ({"report_interval_seconds": 60}, {"profile": {"profile_id": "TP-LAB-1", "rules_sha256": "provision"}}):
        src = copy.deepcopy(good)
        src["terminals"].update(change)
        with pytest.raises(PolicyError):
            sign_bundle(w.policy_key, src)
    src = copy.deepcopy(good)
    del src["terminals"]
    with pytest.raises(PolicyError):
        sign_bundle(w.policy_key, src)
    # 판 6 이하 묶음에는 칸이 없다: 기본값(강제 켬, 시한 60초, 규칙 해시 비교 없음)
    assert TerminalSettings.parse(None) == TerminalSettings(True, 60, 10, None, None)
    short = policy_tool.build(good, ["short_heartbeat"])  # 시한 초과 시나리오(DV02)용 판
    settings = TerminalSettings.parse(short["terminals"])
    assert (settings.heartbeat_ttl_seconds, settings.report_interval_seconds, settings.enforce) == (3, 2, True)
    assert sign_bundle(w.policy_key, short)["terminals"]["heartbeat_ttl_seconds"] == 3


# W4 B-H1 단말 인증서 요구 끄기는 시험 조립에서만 ------------------------------------------------------------------


def test_w4_b_h1_core_without_device_certificates_starts_only_in_an_explicit_lab_assembly(tmp_path, monkeypatch):
    from lab.services import runtime

    monkeypatch.setattr(config, "DEVICE_MTLS", False)
    monkeypatch.delenv(config.LAB_ONLY_ENV, raising=False)
    with pytest.raises(RuntimeError, match=config.LAB_ONLY_ENV):  # 인증서 요구를 끈 core 는 시험 조립 명시 없이 기동하지 않는다
        runtime.build_core(tmp_path / "state")
    monkeypatch.setenv(config.LAB_ONLY_ENV, "0")
    with pytest.raises(RuntimeError, match=config.LAB_ONLY_ENV):  # 1 만 켠 것으로 본다
        runtime.build_core(tmp_path / "state")
    monkeypatch.setenv(config.LAB_ONLY_ENV, "1")
    with pytest.raises(OSError):  # 시험 조립이면 이 검사는 지나고 다음 단계(상태 폴더 읽기)에서 멈춘다
        runtime.build_core(tmp_path / "state")
    monkeypatch.setattr(config, "DEVICE_MTLS", True)
    monkeypatch.delenv(config.LAB_ONLY_ENV)
    with pytest.raises(OSError):  # 기본(인증서 필수)은 시험 조립 값과 무관하다
        runtime.build_core(tmp_path / "state")
    # 단말 인증서를 끄는 값은 어디에도 허용하지 않는다. control만 시연용 관리자 인증에 실습 플래그를 쓴다.
    root = Path(__file__).resolve().parents[2]
    files = [*root.glob("docker-compose*.yml"), *root.glob("deploy/**/*.yml"), *root.glob("deploy/**/*.env"),
             *root.glob("deploy/vm/**/*.sh"), root / "lab" / "tools" / "vm_state.py"]
    assert len(files) > 10
    for path in files:
        text = path.read_text(encoding="utf-8")
        assert "N2SF_DEVICE_MTLS" not in text, path
        if path == root / "docker-compose.yml":
            services = yaml.safe_load(text)["services"]
            assert services["control"]["environment"][config.LAB_ONLY_ENV] == "${N2SF_LAB_ONLY:-0}"
            assert text.count(config.LAB_ONLY_ENV) == 2  # control의 키 한 번과 기본값 0인 참조 한 번
            for name, service in services.items():
                if name != "control":
                    assert config.LAB_ONLY_ENV not in str(service), name
        else:
            assert config.LAB_ONLY_ENV not in text, path
    assert "N2SF_DEVICE_MTLS" not in (root / "lab" / "tools" / "vm_bundle.py").read_text(encoding="utf-8")  # VM 묶음 .env 를 만드는 도구
