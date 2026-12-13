"""단말 사슬 b(D5): 서명 단말 정책 pull, 격리·해제, 단말 간 차단, 관리망 분리, 내부 통제 시나리오(E01~E04).

TCL01 서명 단말 정책: 용도·서명·형식 확인, 낮은 발행 번호·같은 번호 다른 내용(롤백)·지난 정책 거부, 재시작 + 롤백에도 마지막 정책 유지
TCL02 2인 승인(결정 4와 같은 길): 초안(관리자 A) → 자기 승인 403(기록) → 관리자 B 승인(승인서) → 관리 PC 서명 → control 배포됨
TCL03 관리 PC 도구는 승인 안 된 초안·바뀐 내용·남의 열쇠 승인서·두 번 쓴 승인서·그 사이 다른 판이 배포된 초안을 서명하지 않는다
TCL04 고정 동작의 앞 조건(격리 중 허용 거부·격리 아닌 단말 해제 거부·폐기 단말은 공지만)과 관리 API 오류·권한
TCL05 E01: 격리된 단말은 core 가 B-DEV(policy_isolated), 다른 단말 항목은 그대로, 해제하면 PASS
TCL06 세션 종료(end_session): 그 시각 이전에 발급된 토큰은 B-AUT(session_ended), 새 토큰은 통과
TCL07 인증서 폐기(revoke_cert): 관리 PC 가 폐기 목록을 다시 서명해 바꿔 넣고(재기동 없이 반영), core 는 서명 정책만으로도 B-AUT
TCL08 에이전트 pull(IF-API-02 GET /agent/policy): 인증서 없으면 401, 관리 경로 없음, 서명 확인 뒤 받고 격리 프로필 요청,
      낮은 번호·위조 거부, 재시작 뒤 유지, 적용기 확인 전·변조 중에는 기준 해시를 보고하지 않는다(B-DEV)
TCL09 적용기(E02·E04): 기준 프로필은 core·Keycloak·에이전트 수신만(단말 간 차단), 격리는 에이전트 수신만, 템플릿·요청 검사,
      규칙 삭제 → 변조 감지(고치지 않고 남김) → 다시 걸기, 망 이름공간이 바뀌면 바로 다시 건다
TCL10 격리 제안(IsolationAdvisor): core 색인의 단말별 B-RSK·D-COV·B-AUT 건수가 정책 시작값(3건/600초) 이상이면 제안, 격리 단말 제외
TCL11 관리면 분리(FR-OPS-02·NFR-SEC-06): 적용기 컨테이너는 NET_ADMIN 하나·단말 열쇠 없음·단말 망 공유, 실제 VM 은 root 소유 사본의
      호스트 서비스, control 은 관리망·에이전트 수신은 업무망에만, termui 는 terminal 이미지를 다시 빌드하지 않는다
TCL12 계약: 단말 기록 판 2(정책 발행 번호·적용 프로필·적용기)와 판 1 읽기, 서명 단말 정책 형식
"""
from __future__ import annotations

import asyncio
import copy
import json
import shutil
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from fastapi.testclient import TestClient

from backend.common import terminal_policy as tp
from backend.common import tls as pki
from backend.common.canonical import hash_obj
from backend.common.schema import errors as schema_errors
from backend.common.signing import KeyRing, SigningKey
from backend.common.terminal_state import RegistryFolder, TerminalSettings, evaluate, profile_digest
from backend.control.terminal_drafts import suggestions
from backend.gateway.core.pipeline import RequestMeta
from backend.gateway.core.posture import RegistryPosture
from lab import config
from lab.agent import __main__ as agent_main
from lab.agent import applier
from lab.store import load_ring, load_signing_key, read_json
from lab.tools import issuer
from lab.tools import terminal_ctl
from lab.tools.policy import PolicyToolError
from lab.tools.provision import provision
from testkit import devices
from testkit.clients.fake_node import FakeNode
from testkit.clients.manifest_client import ManifestClient
from testkit.fixtures import TEST_TERMINAL_ID, build_world, in_process_control

ROOT = Path(__file__).resolve().parents[2]
CERT_SHA = "ab" * 32


@pytest.fixture(scope="module")
def master(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("tcl") / "state"
    provision(ROOT / "lab" / "datasets", out)
    return out


def _ring(state: Path) -> KeyRing:
    return load_ring(state / "agent" / "rings" / "policy.json")


def _signed(key: SigningKey, content: dict, issue: int, *, now: float | None = None, ttl: int = 3600) -> dict:
    at = int(time.time() if now is None else now)
    return tp.sign_policy(key, {**content, "issue": issue, "issued_at": at, "expires_at": at + ttl})


# TCL01 서명 단말 정책 ------------------------------------------------------------------------------------------------


def test_tcl01_signed_policy_checks_and_rollback(master, tmp_path):
    key = load_signing_key(master / "admin" / "keys" / "policy_signing.json")
    ring = _ring(master)
    base = read_json(master / "core" / "policy" / tp.POLICY_FILE)
    p1 = tp.load_policy(base, ring)
    assert p1.issue == 1 and p1.entries == {} and p1.advisor == tp.DEFAULT_ADVISOR
    assert base["profiles"]["base"]["rules_sha256"] == profile_digest()  # 기준 프로필 해시는 정책 묶음과 같은 값
    assert base == read_json(master / "control_agent" / "policy" / tp.POLICY_FILE) == read_json(master / "control" / "policy" / tp.POLICY_FILE)
    ref = terminal_ctl.terminal_refs(master)["TERM-LAB-002"]
    isolated = tp.apply_action(tp.content_of(base), ref, "isolate", at=int(time.time()), draft_id="T0001")
    doc2 = _signed(key, isolated, 2)
    with pytest.raises(tp.TerminalPolicyError) as e:  # 관리 PC 정책 서명 열쇠가 아닌 서명
        tp.load_policy(_signed(SigningKey.generate("POL-OTHER-01"), isolated, 2), ring)
    assert e.value.code == "signature"
    other_typ = copy.deepcopy(doc2)
    other_typ["typ"] = "n2sf-policy-bundle"
    with pytest.raises(tp.TerminalPolicyError):
        tp.load_policy(other_typ, ring)
    with pytest.raises(tp.TerminalPolicyError):  # 같은 단말 항목 둘
        tp.load_policy(_signed(key, {**isolated, "terminals": isolated["terminals"] * 2}, 2), ring)
    # 감시자: 새 판은 받고, 낮은 번호·같은 번호 다른 내용은 거부(이전 판 유지)
    live, floor = tmp_path / "live" / tp.POLICY_FILE, tmp_path / "rt" / tp.FLOOR_FILE
    live.parent.mkdir()
    watcher = tp.TerminalPolicyWatcher(live, ring, p1, floor)
    live.write_text(json.dumps(doc2), encoding="utf-8")
    assert watcher.current().issue == 2 and watcher.current().state_of(ref) == "isolated"
    released = tp.apply_action(isolated, ref, "release", at=int(time.time()), draft_id="T0002")
    replay = _signed(key, released, 2)  # 같은 번호의 다른 내용
    live.write_text(json.dumps(replay), encoding="utf-8")
    assert watcher.current().issue == 2 and watcher.current().state_of(ref) == "isolated" and watcher.last_rejection["kind"] == "rollback"
    live.write_text(json.dumps(base), encoding="utf-8")  # 낮은 번호(기준 판)로 되돌리기
    assert watcher.current().state_of(ref) == "isolated" and watcher.rejected == 2
    # 운영 중 파일이 기준 판으로 되돌려진 채 다시 시작해도 마지막으로 받은 정책(격리)을 이어 간다
    restarted = tp.TerminalPolicyWatcher(live, ring, p1, floor)
    assert restarted.current().issue == 2 and restarted.current().state_of(ref) == "isolated" and restarted.rejected == 1
    # 받는 쪽(에이전트)의 판단: 낮은 번호 rollback, 같은 번호 다른 내용 replay, 지난 정책 expired
    p2 = tp.load_policy(doc2, ring)
    assert tp.adopt_reason(p2, p1, time.time()) == "rollback"
    assert tp.adopt_reason(p2, tp.load_policy(replay, ring), time.time()) == "replay"
    old = tp.load_policy(_signed(key, isolated, 3, now=time.time() - 7200, ttl=60), ring)
    assert tp.adopt_reason(p2, old, time.time()) == "expired"
    assert tp.adopt_reason(p2, p2, time.time()) is None and tp.adopt_reason(None, p1, time.time()) is None


# TCL02~04 2인 승인·관리 PC 서명 -----------------------------------------------------------------------------------


@pytest.fixture()
def env(master, tmp_path, monkeypatch):
    state = tmp_path / "state"
    shutil.copytree(master, state)
    live, tlive = tmp_path / "live", tmp_path / "tlive"
    live.mkdir()
    tlive.mkdir()
    monkeypatch.setattr(config, "TERMINAL_POLICY_DIR", str(tlive))
    monkeypatch.setattr(config, "TERMINALS_DIR", str(tmp_path / "terminals"))
    client = in_process_control(monkeypatch, state, live, tmp_path / "control")
    priv = issuer.load_private(state / "issuer")

    def hdr(sub: str, roles=("n2sf-admin",)) -> dict:
        return {"authorization": "Bearer " + issuer.mint(priv, sub, list(roles))}

    from lab.services import control_app

    a, b = hdr("admin-author-001"), hdr("admin-approver-002")
    tool = terminal_ctl.TerminalControlClient("http://testserver", a["authorization"][7:], b["authorization"][7:], client=client)
    return SimpleNamespace(state=state, tlive=tlive, client=client, a=a, b=b, user=hdr("user-001", ("n2sf-user",)), tool=tool,
                           refs=terminal_ctl.terminal_refs(state), trail=lambda kinds=None: control_app.parts()["trail"].rows(kinds=kinds))


def _create(e, ref: str, action: str, headers=None, **body):
    return e.client.post(f"/admin/terminals/{ref}/actions", json={"action": action, "reason": "시험", **body}, headers=headers or e.a)


def test_tcl02_two_person_approval_tool_signing_and_deploy(env):
    e = env
    ref = e.refs["TERM-LAB-002"]
    r = _create(e, ref, "isolate")
    assert r.status_code == 201
    d = r.json()["draft"]
    assert d["status"] == "pending" and d["base_issue"] == 1 and d["action"] == "isolate" and d["terminal_ref"] == ref
    assert _create(e, ref, "notice", notice="두 번째").status_code == 409  # 단말마다 대기 초안 하나
    r = e.client.post(f"/admin/terminal-drafts/{d['draft_id']}/approve", headers=e.a)  # 작성자 자기 승인
    assert r.status_code == 403 and r.json()["error"]["code"] == "GOV-POL-01"
    assert [row["draft_id"] for row in e.trail(("terminal_draft_approve_rejected",))] == [d["draft_id"]]
    r = e.client.post(f"/admin/terminal-drafts/{d['draft_id']}/approve", headers=e.b)
    assert r.status_code == 200 and r.json()["draft"]["status"] == "approved"
    detail = e.client.get(f"/admin/terminal-drafts/{d['draft_id']}", headers=e.b).json()
    approval = detail["approval"]
    assert approval["author_ref"] != approval["approver_ref"] and approval["base_issue"] == 1 and approval["action"] == "isolate"
    assert approval["draft_hash"] == hash_obj(detail["final"])
    signed = terminal_ctl.sign_approved(e.state, e.tlive, detail)
    assert signed["issue"] == 2 and signed["approval"]["draft_id"] == d["draft_id"]
    assert read_json(e.tlive / tp.POLICY_FILE) == signed and read_json(e.state / "admin" / tp.ISSUE_FILE) == {"issue": 2}
    sign_row = terminal_ctl._trail(e.state).rows(kinds=("terminal_policy_sign",))[-1]
    assert sign_row["draft_id"] == d["draft_id"] and sign_row["issue"] == 2 and sign_row["kid"] == "ADM-AUDIT-01"
    # control 이 새 판을 적재: 단말 목록에 격리, 초안은 배포됨, 적재 기록
    view = e.client.get("/admin/terminals", headers=e.b).json()
    assert view["view_version"] == "2" and view["policy"]["issue"] == 2 and view["policy"]["isolated"] == 1
    row = next(x for x in view["terminals"] if x["terminal_ref"] == ref)
    assert row["state"] == "isolated" and row["policy_state"] == "isolated" and row["policy_draft_id"] == d["draft_id"]
    assert "TERM-LAB" not in json.dumps(view)
    drafts = {x["draft_id"]: x["status"] for x in e.client.get("/admin/terminal-drafts", headers=e.b).json()["drafts"]}
    assert drafts[d["draft_id"]] == "deployed"
    loaded = e.trail(("terminal_policy_loaded",))
    assert loaded and loaded[-1]["issue"] == 2 and loaded[-1]["draft_id"] == d["draft_id"]
    # 도구의 한 번에 흐름(시험용 2인 자동 승인): 해제 → 발행 3, 바탕은 control 이 적재한 발행 2
    out = terminal_ctl.act(e.state, e.tlive, "release", ref, client=e.tool)
    assert out["issue"] == 3 and out["approval"]["base_issue"] == 2 and tp.load_policy(out, _ring(e.state)).state_of(ref) == "allowed"
    assert terminal_ctl._trail(e.state).rows(kinds=("terminal_policy_sign",))[-1]["confirm"] == "self_approved_test"
    assert "confirm" not in sign_row  # 사람이 대시보드에서 승인한 초안은 시험 자동 승인 표시가 없다


def test_w4_a_h2_terminal_self_approval_needs_an_explicit_lab_assembly(env, monkeypatch):
    e = env
    ref = e.refs["TERM-LAB-001"]
    monkeypatch.delenv(config.LAB_ONLY_ENV)
    before = e.client.get("/admin/terminal-drafts", headers=e.b).json()["drafts"]
    with pytest.raises(PolicyToolError, match=config.LAB_ONLY_ENV):
        terminal_ctl.act(e.state, e.tlive, "isolate", ref, client=e.tool)
    assert e.client.get("/admin/terminal-drafts", headers=e.b).json()["drafts"] == before  # 초안도 만들지 않았다
    d = terminal_ctl.act(e.state, e.tlive, "isolate", ref, client=e.tool, approve=False)["draft"]  # 초안만은 된다(승인은 다른 관리자)
    assert e.client.post(f"/admin/terminal-drafts/{d['draft_id']}/approve", headers=e.b).status_code == 200
    detail = e.client.get(f"/admin/terminal-drafts/{d['draft_id']}", headers=e.b).json()
    with pytest.raises(PolicyToolError, match=config.LAB_ONLY_ENV):  # 시험 자동 승인 표시로 서명하려 해도 같다
        terminal_ctl.sign_approved(e.state, e.tlive, detail, self_approved=True)
    assert terminal_ctl.sign_approved(e.state, e.tlive, detail)["issue"] == 2


def test_tcl03_tool_refuses_unapproved_tampered_reused_or_stale(env):
    e = env
    r1, r2 = e.refs["TERM-LAB-001"], e.refs["TERM-LAB-002"]
    pending = _create(e, r1, "isolate").json()["draft"]
    with pytest.raises(PolicyToolError):
        terminal_ctl.sign_approved(e.state, e.tlive, e.client.get(f"/admin/terminal-drafts/{pending['draft_id']}", headers=e.b).json())
    e.client.post(f"/admin/terminal-drafts/{pending['draft_id']}/approve", headers=e.b)
    other = _create(e, r2, "notice", notice="점검 예정").json()["draft"]
    e.client.post(f"/admin/terminal-drafts/{other['draft_id']}/approve", headers=e.b)
    good = e.client.get(f"/admin/terminal-drafts/{pending['draft_id']}", headers=e.b).json()
    tampered = copy.deepcopy(good)
    tampered["final"]["terminals"][0]["state"] = "allowed"  # 승인 뒤 내용 바꾸기
    with pytest.raises(PolicyToolError):
        terminal_ctl.sign_approved(e.state, e.tlive, tampered)
    forged = copy.deepcopy(good)
    forged["approval"] = tp.sign_approval(SigningKey.generate("POL-APPROVE-01"), draft_id=pending["draft_id"], final=good["final"], base_issue=1,
                                          action="isolate", terminal_ref=r1, author_ref=good["approval"]["author_ref"],
                                          approver_ref=good["approval"]["approver_ref"])
    with pytest.raises(PolicyToolError):  # 승인 전용 열쇠가 아닌 승인서
        terminal_ctl.sign_approved(e.state, e.tlive, forged)
    assert terminal_ctl.sign_approved(e.state, e.tlive, good)["issue"] == 2
    with pytest.raises(PolicyToolError):  # 두 번 쓴 승인서
        terminal_ctl.sign_approved(e.state, e.tlive, good)
    stale = e.client.get(f"/admin/terminal-drafts/{other['draft_id']}", headers=e.b).json()
    with pytest.raises(PolicyToolError) as exc:  # 발행 1 바탕으로 승인됐는데 그 사이 2 가 배포됐다(되돌림 방지)
        terminal_ctl.sign_approved(e.state, e.tlive, stale)
    assert "그 사이" in str(exc.value)
    assert read_json(e.tlive / tp.POLICY_FILE)["issue"] == 2


def test_tcl04_action_preconditions_and_api_errors(env):
    e = env
    ref = e.refs["TERM-LAB-001"]
    assert _create(e, ref, "release").status_code == 409  # 격리가 아닌 단말 해제
    assert _create(e, ref, "shutdown").status_code == 400  # 고정 동작이 아님
    assert _create(e, "zz" * 32, "isolate").status_code == 400
    assert _create(e, ref, "notice").status_code in (400, 409)  # 공지 문구 없음
    assert _create(e, ref, "isolate", headers=e.user).status_code == 403
    assert e.client.post(f"/admin/terminals/{ref}/actions", json={"action": "isolate"}).status_code == 401
    terminal_ctl.act(e.state, e.tlive, "isolate", ref, client=e.tool)
    assert _create(e, ref, "allow").status_code == 409  # 격리 중에는 허용으로 바꾸지 않는다(해제를 쓴다)
    assert _create(e, ref, "isolate").status_code == 409
    out = terminal_ctl.act(e.state, e.tlive, "revoke_cert", ref, client=e.tool)
    entry = tp.load_policy(out, _ring(e.state)).entry(ref)
    assert entry["cert_revoked"] is True and entry["state"] == "isolated"
    for action in ("release", "allow", "end_session"):
        assert _create(e, ref, action).status_code == 409, action  # 폐기한 단말은 공지만
    r = _create(e, ref, "notice", notice="인증서 폐기됨\x07 다시 발급 필요")
    assert r.status_code == 201 and "\x07" not in r.json()["draft"]["notice"]


# TCL05~07 core 집행 -----------------------------------------------------------------------------------------------


class _Fixed:
    def __init__(self, policy: tp.TerminalPolicy) -> None:
        self.policy = policy

    def current(self) -> tp.TerminalPolicy:
        return self.policy


def _body(w, session: str) -> dict:
    client = ManifestClient(w.catalog, w.documents, w.user_keys["user-001"])
    return client.request("TPL-SUMMARY-01", session, model="ext-gpt2").slot("length", "3문장").slot("lang", "한국어로").document("D-1001").build()


def _meta(w, device, **token_kw) -> RequestMeta:
    return RequestMeta(authorization=f"Bearer {w.token(**token_kw)}", terminal_id=None, device=device)


def _run(w, body, meta):
    return asyncio.run(w.pipeline.handle(body, FakeNode(w), meta))


def _stage(record: dict, name: str) -> dict:
    return next(s for s in record["stages"] if s["stage"] == name)


@pytest.fixture()
def core(tmp_path):
    folder = tmp_path / "terminals"
    holder = _Fixed(tp.EMPTY)
    w = build_world(posture=RegistryPosture(folder, terminal_policy=holder))
    w.pipeline.core.device_required = True
    key = SigningKey.generate("POL-ADMIN-01")
    ring = KeyRing([key.verify_key()])
    ref = w.refs.terminal_ref(TEST_TERMINAL_ID)
    RegistryFolder(folder).write({
        "record_version": "2", "terminal_ref": ref, "ref_kid": w.refs.kid, "received_at": round(time.time(), 3), "seq": 1,
        "report_sha256": "0" * 64, "rules_sha256": profile_digest(), "rule_count": 9, "profile_id": "TP-LAB-1", "self_check": "COMPLIANT",
        "agent_version": "sim-1.0", "collector": "osquery-sim", "os": "Linux 6", "cert_sha256": CERT_SHA,
        "policy_issue": 1, "applied_profile": "base", "enforcer": "nft"})

    def policy_of(*steps: tuple[str, dict], issue: int) -> tp.TerminalPolicy:
        content = tp.baseline_content()
        for n, (action, kw) in enumerate(steps, 1):
            content = tp.apply_action(content, ref, action, at=kw.pop("at", int(time.time())), draft_id=f"T{n:04d}", **kw)
        return tp.load_policy(_signed(key, content, issue), ring)

    return SimpleNamespace(w=w, ref=ref, holder=holder, policy_of=policy_of, device=pki.DeviceIdentity(TEST_TERMINAL_ID, CERT_SHA))


def test_tcl05_e01_isolated_terminal_is_blocked_by_core_and_release_restores(core):
    w = core.w
    assert _run(w, _body(w, "sess-tcl05-0001"), _meta(w, core.device)).action == "PASS"
    core.holder.policy = core.policy_of(("isolate", {}), issue=2)
    out = _run(w, _body(w, "sess-tcl05-0002"), _meta(w, core.device))
    assert out.action == "BLOCK" and out.codes == ["B-DEV"] and out.record["posture"] == "isolated"
    assert _stage(out.record, "posture")["note"] == "단말 상태 isolated(policy_isolated)"
    assert schema_errors("verdict_record", out.record) == []
    other = w.refs.terminal_ref("TERM-LAB-002")  # 격리 항목은 그 단말에만
    assert core.holder.current().entry(other) is None and core.holder.current().state_of(other) == "allowed"
    core.holder.policy = core.policy_of(("isolate", {}), ("release", {}), issue=3)
    assert _run(w, _body(w, "sess-tcl05-0003"), _meta(w, core.device)).action == "PASS"


def test_tcl06_end_session_rejects_tokens_issued_before(core):
    w = core.w
    nb = int(time.time()) - 100
    core.holder.policy = core.policy_of(("end_session", {"at": nb}), issue=2)
    assert core.holder.current().entry(core.ref)["sessions_not_before"] == nb
    out = _run(w, _body(w, "sess-tcl06-0001"), _meta(w, core.device, now=nb - 50))
    assert out.codes == ["B-AUT"] and _stage(out.record, "auth")["note"] == "session_ended"
    assert _run(w, _body(w, "sess-tcl06-0002"), _meta(w, core.device)).action == "PASS"  # 세션 종료 뒤 새로 받은 토큰


def test_tcl07_revoke_cert_resigns_crl_without_restart(env, core):
    e = env
    ref = e.refs["TERM-LAB-001"]
    verifier = pki.DeviceVerifier(e.state / "core" / "tls")
    pem = devices.device_pem(e.state)
    assert verifier.verify_pem(pem).terminal_id == "TERM-LAB-001"
    out = terminal_ctl.act(e.state, e.tlive, "revoke_cert", ref, client=e.tool)
    assert out["approval"]["action"] == "revoke_cert"
    issued = read_json(e.state / "admin" / "pki" / "issued.json")
    serial = next(i["serial"] for i in issued["issued"] if i.get("terminal_ref") == ref)
    assert str(serial) in issued["crl_revoked"]
    for area in ("core", "control_agent"):  # 서비스가 읽는 사본도 바뀌었다(관리 PC 가 CA 로 다시 서명)
        assert (e.state / area / "tls" / pki.CRL_FILE).read_bytes() == (e.state / "admin" / "pki" / pki.CRL_FILE).read_bytes()
    with pytest.raises(pki.DeviceAuthError) as exc:  # 같은 확인기 객체가 재기동 없이 새 목록을 읽는다
        verifier.verify_pem(pem)
    assert exc.value.reason == "revoked"
    assert verifier.verify_pem(devices.device_pem(e.state, "noagent")).terminal_id == config.NOAGENT_TERMINAL_ID  # 다른 단말은 그대로
    # core 1단계: 서명 단말 정책이 폐기라고 하면(폐기 목록이 아직 안 바뀐 VM 이라도) B-AUT
    core.holder.policy = core.policy_of(("revoke_cert", {}), issue=2)
    out = _run(core.w, _body(core.w, "sess-tcl07-0001"), _meta(core.w, core.device))
    assert out.codes == ["B-AUT"] and _stage(out.record, "auth")["note"] == "client_cert:revoked_policy"


# TCL08 에이전트 pull -----------------------------------------------------------------------------------------------


class _Resp:
    def __init__(self, status: int, body: dict) -> None:
        self.status_code, self._body = status, body

    def json(self) -> dict:
        return self._body


def test_tcl08_agent_api_policy_pull_and_adopt(env, tmp_path, monkeypatch):
    e = env
    from lab.services import agent_app

    ref = e.refs["TERM-LAB-001"]
    signed = terminal_ctl.act(e.state, e.tlive, "isolate", ref, client=e.tool)  # control(관리망)에서 2인 승인 → 관리 PC 서명
    monkeypatch.setattr(config, "STATE_DIR", e.state / "control_agent")  # 이제부터 업무망 에이전트 수신
    monkeypatch.setattr(config, "TLS_DIR", "")
    monkeypatch.setattr(config, "RUNTIME_DIR", str(tmp_path / "rt"))
    with TestClient(agent_app.app) as plain:
        assert plain.get("/agent/policy").status_code == 401
    with TestClient(devices.with_client_cert(agent_app.app, devices.device_pem(e.state))) as tc:
        r = tc.get("/agent/policy")
        assert r.status_code == 200 and r.json()["terminal_ref"] == ref and r.json()["policy"]["issue"] == 2
        assert "TERM-LAB" not in r.text
        for path in ("/admin/terminals", "/admin/terminal-drafts", f"/admin/terminals/{ref}/actions"):  # 관리 경로 없음
            assert tc.get(path).status_code in (404, 405) and tc.post(path, json={}).status_code in (404, 405), path
    # 에이전트: 서명 확인 뒤 받고 격리 프로필을 적용기에 요청, 낮은 번호·위조는 거부, 재시작 뒤에도 유지
    runtime = tmp_path / "agent_rt"
    agent = agent_main.Agent(e.state / "agent", runtime, "https://control_agent:8089")
    served = {"policy": signed}
    monkeypatch.setattr(agent_main.safe_http, "call", lambda *a, **k: _Resp(200, {"ok": True, "terminal_ref": ref, **served}))
    agent.pull()
    assert agent.policy.issue == 2 and agent.wanted() == "isolate" and agent.policy_error is None
    agent.request_fw(agent.wanted())
    req = read_json(runtime / agent_main.FW_REQUEST)
    assert req["profile"] == "isolate" and req["issue"] == 2 and set(req) == {"profile", "issue", "resync", "nonce", "at"}
    served["policy"] = read_json(e.state / "core" / "policy" / tp.POLICY_FILE)  # 기준 판(발행 1)으로 되돌리기
    agent.pull()
    assert agent.policy.issue == 2 and agent.policy_error == "rollback"
    forged = copy.deepcopy(signed)
    forged["terminals"][0]["state"] = "allowed"
    served["policy"] = forged
    agent.pull()
    assert agent.policy.issue == 2 and agent.policy_error == "verify:signature"
    again = agent_main.Agent(e.state / "agent", runtime, "https://control_agent:8089")
    assert again.policy.issue == 2 and again.wanted() == "isolate"
    # 적용기 확인 전·변조 중에는 기준 해시를 보고하지 않는다(core 가 규칙 불일치로 B-DEV), 확인 뒤에만 템플릿 규칙 그대로
    fw_dir = tmp_path / "fw"
    fw_dir.mkdir()
    agent.fw_dir = fw_dir
    assert agent.fw_state("isolate") == {"enforcer": "none", "synced": False, "drift": False, "error": "no_status"}
    status = {"profile": "isolate", "profile_sha256": agent.digests["isolate"], "error": None, "drift": False, "updated_at": time.time()}
    (fw_dir / agent_main.FW_STATUS).write_text(json.dumps(status), encoding="utf-8")
    fw = agent.fw_state("isolate")
    assert fw["synced"] is True and agent.applied_rules("normal", "isolate", fw) == agent.templates["isolate"]["rules"]
    assert agent.fw_state("base")["synced"] is False  # 요청과 다른 프로필이 걸려 있으면 확인 안 됨
    (fw_dir / agent_main.FW_STATUS).write_text(json.dumps({**status, "drift": True}), encoding="utf-8")
    assert agent_main.DRIFT_RULE in agent.applied_rules("normal", "isolate", agent.fw_state("isolate"))


# TCL09 적용기 ------------------------------------------------------------------------------------------------------


HOSTS = {"gateway_core": ["10.10.1.10"], "keycloak": ["10.10.1.11"], "control_agent": ["10.10.1.12"]}


def test_tcl09_applier_profiles_block_peers_and_keep_core_and_login():
    folder = ROOT / "config" / "terminal"
    base = applier.render(applier.load_template(folder, "base"), HOSTS)
    iso = applier.render(applier.load_template(folder, "isolate"), HOSTS)
    assert base.splitlines()[:2] == ["table inet n2sf_term", "delete table inet n2sf_term"]  # 한 트랜잭션으로 바꿔 넣기
    assert "chain output { type filter hook output priority 0 ; policy drop ; }" in base
    assert "chain input { type filter hook input priority 0 ; policy drop ; }" in base
    accepts = [line for line in base.splitlines() if line.endswith(" accept") and "daddr" in line]
    assert accepts == ["add rule inet n2sf_term output ip daddr 10.10.1.10 tcp dport { 8080, 8088 } accept",
                       "add rule inet n2sf_term output ip daddr 10.10.1.11 tcp dport 8080 accept",  # Keycloak 로그인은 막지 않는다
                       "add rule inet n2sf_term output ip daddr 10.10.1.12 tcp dport 8089 accept"]  # 다른 단말 주소 허용 없음(E04)
    assert [line for line in iso.splitlines() if "daddr" in line or "saddr" in line] == [
        "add rule inet n2sf_term output ip daddr 10.10.1.12 tcp dport 8089 accept",
        "add rule inet n2sf_term input ip saddr 10.10.1.12 tcp sport 8089 ct state established accept"]
    no_kc = applier.render(applier.load_template(folder, "base"), {**HOSTS, "keycloak": []})  # Keycloak 없는 배포: 그 줄만 빠진다
    assert "10.10.1.11" not in no_kc and "10.10.1.10" in no_kc
    with pytest.raises(ValueError):
        applier.render(applier.load_template(folder, "base"), {**HOSTS, "gateway_core": ["10.10.1.10; flush ruleset"]})
    assert applier.digest("inet n2sf_term", read_json(folder / "profile.json")["rules"]) == profile_digest()
    assert read_json(folder / "isolate.json")["profile_id"] == "TP-ISO-1"


def test_tcl09b_applier_template_and_request_checks(tmp_path):
    bad = tmp_path / "bad"
    bad.mkdir()
    doc = read_json(ROOT / "config" / "terminal" / "profile.json")
    (bad / "profile.json").write_text(json.dumps({**doc, "rules": doc["rules"] + ["flush ruleset"]}), encoding="utf-8")
    with pytest.raises(applier.ApplyError):
        applier.load_template(bad, "base")
    (bad / "profile.json").write_text(json.dumps({**doc, "table": "ip nat"}), encoding="utf-8")
    with pytest.raises(applier.ApplyError):
        applier.load_template(bad, "base")
    req = tmp_path / "req"
    req.mkdir()
    assert applier.read_request(req)["profile"] == "base"  # 요청이 없으면 기준 프로필(단말 간 차단은 늘 켠다)
    (req / applier.REQUEST_FILE).write_text(json.dumps({"profile": "flush; rm", "nonce": "../x", "issue": True}), encoding="utf-8")
    assert applier.read_request(req) == {"profile": "base", "nonce": None, "issue": None, "resync": None}


class _FakeNs:
    def __init__(self) -> None:
        self.ns = "net:[1]"

    def refresh(self):
        return self.ns

    def prefix(self):
        return []

    def lookup(self):
        return lambda name: HOSTS.get(name, [])


def test_tcl09c_applier_detects_drift_and_resyncs(tmp_path, monkeypatch):
    table: dict = {"text": None, "loads": 0}

    def fake_nft(netns, args, stdin=None):
        if args[:2] == ["-f", "-"]:
            table["text"], table["loads"] = stdin, table["loads"] + 1
            return ""
        if args[0] == "list":
            if table["text"] is None:
                raise applier.ApplyError("no table")
            return table["text"]
        raise AssertionError(args)

    monkeypatch.setattr(applier, "nft", fake_nft)
    req, status = tmp_path / "req", tmp_path / "fw"
    req.mkdir()
    ns = _FakeNs()
    a = applier.Applier(ROOT / "config" / "terminal", req, status, ns)
    doc = a.tick()
    assert doc["profile"] == "base" and doc["error"] is None and doc["drift"] is False and table["loads"] == 1
    assert read_json(status / applier.STATUS_FILE)["profile_sha256"] == profile_digest()
    assert a.tick()["drift"] is False and table["loads"] == 1  # 바뀐 것이 없으면 다시 걸지 않는다
    table["text"] = None  # E02: 누군가 nft delete table
    doc = a.tick()
    assert doc["drift"] is True and table["loads"] == 1  # 고치지 않고 남긴다(에이전트 보고 → core B-DEV, 관리자가 본다)
    (req / applier.REQUEST_FILE).write_text(json.dumps({"profile": "base", "resync": "a1b2c3d4e5f60718"}), encoding="utf-8")
    doc = a.tick()
    assert doc["drift"] is False and table["loads"] == 2  # 다시 걸기 요청
    (req / applier.REQUEST_FILE).write_text(json.dumps({"profile": "isolate", "resync": "a1b2c3d4e5f60718"}), encoding="utf-8")
    doc = a.tick()
    assert doc["profile"] == "isolate" and "10.10.1.10" not in table["text"] and table["loads"] == 3
    ns.ns = "net:[2]"  # 단말 컨테이너가 다시 떠 망 이름공간이 바뀜: 변조가 아니라 바로 다시 건다
    assert a.tick()["drift"] is False and table["loads"] == 4
    doc = read_json(status / applier.STATUS_FILE)
    assert {"profile", "profile_sha256", "listing_sha256", "drift", "error", "updated_at"} <= set(doc) and "TERM-LAB" not in json.dumps(doc)
    assert applier.main(["check", "--status", str(status)]) == 0
    assert applier.main(["check", "--status", str(tmp_path / "none")]) == 1


# TCL10 격리 제안 ---------------------------------------------------------------------------------------------------


def test_tcl10_isolation_advisor_counts_by_reference(core):
    w = core.w
    policy = core.policy_of(issue=1)
    assert policy.advisor == {"threshold": 3, "window_seconds": 600, "codes": ["B-RSK", "D-COV", "B-AUT"]}
    nodev = RequestMeta(authorization=f"Bearer {w.token()}", terminal_id=None, device=None)
    for i in range(2):
        assert _run(w, _body(w, f"sess-tcl10-{i:04d}"), nodev).codes == ["B-AUT"]  # 인증서 없음: 단말 참조값이 없어 세지 않는다
    revoked = pki.DeviceAuthError("revoked", TEST_TERMINAL_ID)
    for i in range(3):
        meta = RequestMeta(authorization=f"Bearer {w.token()}", terminal_id=None, device=None, device_error=revoked)
        assert _run(w, _body(w, f"sess-tcl10-r{i:03d}"), meta).codes == ["B-AUT"]
    out = w.store.terminal_incidents(since=time.time() - 600, codes=tuple(policy.advisor["codes"]))
    rows = {r["terminal_ref"]: r for r in out["terminals"]}
    assert set(rows) == {core.ref} and rows[core.ref]["count"] == 3 and "TERM-LAB" not in json.dumps(out)
    sugg = suggestions(policy, out["terminals"], lambda ref: None)
    assert [s["terminal_ref"] for s in sugg] == [core.ref] and sugg[0]["count"] == 3 and sugg[0]["threshold"] == 3
    assert suggestions(policy, out["terminals"], lambda ref: "T0009")[0]["pending_draft"] == "T0009"
    assert suggestions(core.policy_of(("isolate", {}), issue=2), out["terminals"], lambda ref: None) == []  # 이미 격리한 단말은 빼고
    two = [{**rows[core.ref], "count": 2}]
    assert suggestions(policy, two, lambda ref: None) == []  # 기준 아래


# TCL11 관리면 분리·배치 ------------------------------------------------------------------------------------------


def _compose_loader():
    class Loader(yaml.SafeLoader):
        pass

    def tagged(loader, node):
        if isinstance(node, yaml.SequenceNode):
            return loader.construct_sequence(node)
        if isinstance(node, yaml.MappingNode):
            return loader.construct_mapping(node)
        return loader.construct_scalar(node)

    for tag in ("!reset", "!override"):
        Loader.add_constructor(tag, tagged)
    return Loader


def test_tcl11_management_plane_separation_and_applier_placement():
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    fw = compose["terminal_fw"]
    assert fw["cap_drop"] == ["ALL"] and fw["cap_add"] == ["NET_ADMIN"] and fw["read_only"] is True
    assert fw["network_mode"] == "service:terminal" and "no-new-privileges:true" in fw["security_opt"]
    assert not any(":/state" in v for v in fw["volumes"])  # 단말 인증서·열쇠 폴더를 붙이지 않는다
    assert any(v.endswith("/runtime/agent:/data/agent:ro") for v in fw["volumes"])  # 요청(프로필 이름)은 읽기만
    assert compose["control"]["networks"] == ["zone_b", "mgmt"] and compose["control_agent"]["networks"] == ["zone_a"]
    assert any(v.endswith("terminal_policy_live:/terminal-policy:ro") for v in compose["control_agent"]["volumes"])
    assert any(v.endswith("/runtime/fw:/data/fw:ro") for v in compose["terminal_agent"]["volumes"])
    assert all("/admin:" not in v and not v.endswith("/admin") for s in compose.values() for v in s.get("volumes", []) if isinstance(v, str))
    assert "build" not in compose["terminal_ui"] and compose["terminal_ui"]["pull_policy"] == "never"  # terminal 이미지를 다시 빌드하지 않는다
    assert compose["terminal_ui"]["cap_drop"] == ["ALL"] and compose["terminal_ui"]["user"] == "10001:10001"
    override = yaml.load((ROOT / "deploy" / "vm" / "term" / "compose.override.yml").read_text(encoding="utf-8"), Loader=_compose_loader())
    assert override["services"]["terminal_fw"]["profiles"] == ["not-on-this-vm"]  # 실제 VM 은 호스트 서비스
    for vm in ("gw", "relay", "node"):  # 단말이 없는 VM 에는 적용기도 없다(단말 망을 같이 쓰므로)
        other = yaml.load((ROOT / "deploy" / "vm" / vm / "compose.override.yml").read_text(encoding="utf-8"), Loader=_compose_loader())
        assert other["services"]["terminal_fw"]["profiles"] == ["not-on-this-vm"], vm
    sim = yaml.load((ROOT / "deploy" / "vm" / "sim" / "term.yml").read_text(encoding="utf-8"), Loader=_compose_loader())
    assert sim["services"]["terminal_fw"]["profiles"] == []  # 다중 VM 모의는 컨테이너로 다시 켠다
    unit = (ROOT / "deploy" / "vm" / "term" / "n2sf-term-fw.service").read_text(encoding="utf-8")
    assert "ExecStart=/usr/bin/python3 -I /usr/local/lib/n2sf/term-fw.py run --profiles /etc/n2sf/terminal" in unit
    assert "--container n2sf-lab-terminal-1" in unit and "NoNewPrivileges=yes" in unit
    installer = (ROOT / "deploy" / "vm" / "common" / "install-bundle.sh").read_text(encoding="utf-8")
    assert 'sudo install -m 644 "$L/lab/agent/applier.py" /usr/local/lib/n2sf/term-fw.py' in installer  # root 는 root 소유 사본만 돈다
    src = (ROOT / "lab" / "agent" / "applier.py").read_text(encoding="utf-8")
    assert "shell=True" not in src and "os.system" not in src
    imports = {line.split()[1].split(".")[0] for line in src.splitlines() if line.startswith(("import ", "from "))}
    assert imports <= {"__future__", "argparse", "hashlib", "ipaddress", "json", "os", "re", "socket", "subprocess", "sys", "time", "pathlib"}


# TCL12 계약 -----------------------------------------------------------------------------------------------------


def test_tcl12_record_v2_and_v1_compatibility(master):
    record = devices.record_for(master)
    assert record["record_version"] == "2" and schema_errors("terminal_record", record) == []
    v2 = {**record, "policy_issue": 3, "applied_profile": "isolate", "enforcer": "nft"}
    assert schema_errors("terminal_record", v2) == []
    assert schema_errors("terminal_record", {**v2, "enforcer": "iptables"})
    v1 = {**record, "record_version": "1"}
    assert schema_errors("terminal_record", v1) == []  # 옛 판 읽기
    assert evaluate(v1, TerminalSettings.parse(None), time.time(), None)["state"] == "allowed"
    assert schema_errors("terminal_policy", read_json(master / "core" / "policy" / tp.POLICY_FILE)) == []
