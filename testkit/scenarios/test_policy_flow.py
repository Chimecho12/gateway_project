"""정책 초안·2인 승인·관리 PC 서명 흐름과 관리 API 시험(D3).

PF01 초안(관리자 A) → 같은 계정 승인 403(GOV-POL-01, 기록) → 관리자 B 승인(승인서) → 관리 PC 서명 → control 적재·배포됨·보존
PF02 관리 PC 도구는 승인되지 않은 초안·남의 열쇠 승인서·바뀐 내용·작성자=승인자·지난 승인서·두 번 쓴 승인서를 서명하지 않는다
PF03 근거(GOV-REF-01): 새 항목은 등록자·승인자를 비워 내고 control 이 채운다. 그대로 둔 항목은 처음 근거를 이어 간다
PF04 바탕 판이 바뀐 초안은 승인하지 않는다(stale). 거절한 초안은 승인할 수 없다
PF05 적재 거부(NFR-AVL-03): 위조 묶음·낮은 발행 번호는 Rejected 로 남기고 이전 판을 유지한다(기록·화면 상태)
PF06 판 이력(GOV-POL-02): 판마다 서명 묶음·범위표를 보존하고 발행 번호·시각으로 되찾는다
PF07 범위표 현황(FR-OPS-08): 칸 상태·칸 수·묶음 대조·기본값 칸 판정 건수(core 색인 집계)
PF08 경로 관제 핀 갱신 제안(update_pin) → 초안 → 2인 승인 → 관리 PC 서명
PF09 /admin/* 가 정본이고 /v1/* 는 같은 응답의 별칭이다. 관리자 아닌 토큰은 401·403
PF10 묶음 판 4·5 는 그대로 읽고, 판 6 의 승인서는 승인 전용 공개키로 확인한다
PF11 control 을 다시 열면 초안·승인 상태를 기록과 파일에서 되살리고, 고친 초안 파일은 내려주지 않는다
PF12 core 판정 기록 색인: 기본값 칸으로 판정된 건수(scope_usage)
"""
from __future__ import annotations

import copy
import json
import shutil
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from backend.common.policy import PolicyError, draft_content, load_bundle, sign_bundle
from backend.common.policy_draft import DraftError, fill_provenance, sign_approval, verify_for_signing
from backend.common.signing import KeyRing, SigningKey, sign_object
from lab import config
from lab.store import load_ring, load_signing_key, read_json
from lab.tools import issuer
from lab.tools import policy as policy_tool
from lab.tools.provision import provision
from testkit.fixtures import in_process_control, policy_client

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def master(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("pf") / "state"
    provision(ROOT / "lab" / "datasets", out)
    return out


@pytest.fixture()
def env(master, tmp_path, monkeypatch):
    state = tmp_path / "state"
    shutil.copytree(master, state)
    live = tmp_path / "live"
    live.mkdir()
    client = in_process_control(monkeypatch, state, live, tmp_path / "control")
    priv = issuer.load_private(state / "issuer")

    def hdr(sub: str, roles=("n2sf-admin",)) -> dict:
        return {"authorization": "Bearer " + issuer.mint(priv, sub, list(roles))}

    from lab.services import control_app

    return SimpleNamespace(state=state, live=live, client=client, tool=policy_client(state, client), control=control_app,
                           a=hdr("admin-author-001"), b=hdr("admin-approver-002"), user=hdr("user-001", ("n2sf-user",)),
                           trail=lambda kinds=None: control_app.parts()["trail"].rows(kinds=kinds))


def _template(e) -> dict:
    r = e.client.get("/admin/policy/draft-template", headers=e.a)
    assert r.status_code == 200
    return r.json()["proposed"]


def _variant(e, change) -> dict:
    proposed = _template(e)
    change(proposed)
    return proposed


def _ohttp(proposed: dict) -> None:
    proposed["transport"]["mode"] = "plain_allowed"
    proposed["policy_version"] = proposed["policy_version"] + "-pf"


def _create(e, proposed: dict, headers=None, reason="시험 초안"):
    return e.client.post("/admin/policy/drafts", headers=headers or e.a, json={"proposed": proposed, "reason": reason, "origin": "dashboard"})


def _detail(e, draft_id: str) -> dict:
    r = e.client.get(f"/admin/policy/drafts/{draft_id}", headers=e.b)
    assert r.status_code == 200, r.text
    return r.json()


# PF01 ---------------------------------------------------------------------------------------------------


def test_pf01_draft_two_person_approval_tool_signing_and_load(env):
    e = env
    r = _create(e, _variant(e, _ohttp))
    assert r.status_code == 201, r.text
    d = r.json()["draft"]
    assert d["status"] == "pending" and d["base_issue"] == 1 and d["changes_total"] >= 2
    assert any(c["path"] == "transport.mode" and c["change"] == "changed" for c in d["changes"]), d["changes"]
    # 같은 계정 승인: 403 이고 기록에 남는다(GOV-POL-01)
    r = e.client.post(f"/admin/policy/drafts/{d['draft_id']}/approve", headers=e.a)
    assert r.status_code == 403 and r.json()["error"]["code"] == "GOV-POL-01"
    assert [row["draft_id"] for row in e.trail(("policy_draft_approve_rejected",))] == [d["draft_id"]]
    r = e.client.post(f"/admin/policy/drafts/{d['draft_id']}/approve", headers=e.b)
    assert r.status_code == 200 and r.json()["draft"]["status"] == "approved"
    detail = _detail(e, d["draft_id"])
    approval = detail["approval"]
    assert approval["author_ref"] != approval["approver_ref"] and approval["base_issue"] == 1
    # 관리 PC 도구가 승인서를 확인하고 서명한다. 승인서는 서명된 묶음 안에 들어간다
    bundle = policy_tool.sign_approved(e.state, e.live, detail, confirm="yes_flag")
    assert bundle["issue"] == 2 and bundle["approval"] == approval and bundle["bundle_version"] == "8"  # 판 8(D6 릴레이 A·B·위험 규칙 임계)
    loaded = load_bundle(bundle, load_ring(e.state / "control" / "rings" / "policy.json"),
                         load_ring(e.state / "control" / "rings" / config.APPROVAL_RING_FILE))
    assert loaded.draft_id == d["draft_id"] and loaded.scope_sha256 == bundle["scope_sha256"]
    # control 이 적재하면 배포됨, 적재 기록에 초안 번호·범위표 해시·보존 해시
    view = e.client.get("/admin/policy", headers=e.b).json()
    assert view["issue"] == 2 and view["approval"]["draft_id"] == d["draft_id"]
    assert _detail(e, d["draft_id"])["draft"]["status"] == "deployed"
    row = e.trail(("policy_loaded",))[-1]
    assert row["draft_id"] == d["draft_id"] and row["scope_sha256"] == bundle["scope_sha256"] and len(row["archive_sha256"]) == 64
    kinds = [r["kind"] for r in e.trail()]
    assert kinds.index("policy_draft") < kinds.index("policy_draft_approve") < len(kinds) - 1
    # 관리 PC 의 서명은 관리 PC 사슬(ADM-AUDIT-01)에 초안 번호·작성자·승인자 참조와 함께
    signs = [json.loads(line) for line in (e.state / "admin" / "audit" / "admin_audit.jsonl").read_text(encoding="utf-8").splitlines()]
    sign = [s for s in signs if s["kind"] == "policy_sign"][-1]
    assert sign["draft_id"] == d["draft_id"] and sign["approver_ref"] == approval["approver_ref"] and sign["kid"] == "ADM-AUDIT-01"
    assert sign["confirm"] == "yes_flag" and sign["diff_total"] >= 1 and sign["diff_base_issue"] == 1  # 서명 전 확인(W4 A-H1)
    # 기록·화면에 원 sub 가 없다
    assert "admin-author-001" not in json.dumps(e.trail()) and "admin-author-001" not in json.dumps(view)


def test_pf01b_tool_apply_runs_the_whole_two_person_flow(env):
    first = policy_tool.apply(env.state, env.live, ["plain_allowed"], client=env.tool)
    second = policy_tool.apply(env.state, env.live, ["default"], client=env.tool)
    assert (first["issue"], second["issue"]) == (2, 3)
    assert second["approval"]["base_issue"] == 2  # control 이 앞 판을 적재한 뒤의 초안
    drafts = env.client.get("/admin/policy/drafts", headers=env.b).json()["drafts"]
    assert {d["draft_id"]: d["status"] for d in drafts} == {first["approval"]["draft_id"]: "superseded", second["approval"]["draft_id"]: "deployed"}


# PF02 ---------------------------------------------------------------------------------------------------


def test_pf02_tool_refuses_anything_but_an_approved_untouched_draft(env):
    e = env
    d = _create(e, _variant(e, _ohttp)).json()["draft"]
    pending = _detail(e, d["draft_id"])
    with pytest.raises(SystemExit, match="승인되지 않은"):
        policy_tool.sign_approved(e.state, e.live, pending)
    e.client.post(f"/admin/policy/drafts/{d['draft_id']}/approve", headers=e.b)
    good = _detail(e, d["draft_id"])

    tampered = copy.deepcopy(good)
    tampered["proposed"]["experiments"]["ohttp_only"] = True
    with pytest.raises(SystemExit, match="draft_hash"):
        policy_tool.sign_approved(e.state, e.live, tampered)

    rogue = SigningKey.generate("POL-APPROVE-01")  # 같은 이름의 다른 열쇠
    forged = copy.deepcopy(good)
    forged["approval"] = sign_approval(rogue, draft_id=d["draft_id"], final=good["proposed"], base_issue=1,
                                       base_policy_version=good["approval"]["base_policy_version"],
                                       author_ref=good["approval"]["author_ref"], approver_ref=good["approval"]["approver_ref"], now=time.time())
    with pytest.raises(SystemExit, match="POL-APPROVE-01"):
        policy_tool.sign_approved(e.state, e.live, forged)

    key = load_signing_key(e.state / "control" / "keys" / config.APPROVAL_KEY_FILE)
    with pytest.raises(DraftError):  # control 의 승인서 함수부터 작성자=승인자를 서명하지 않는다
        sign_approval(key, draft_id=d["draft_id"], final=good["proposed"], base_issue=1, base_policy_version=good["approval"]["base_policy_version"],
                      author_ref=good["approval"]["author_ref"], approver_ref=good["approval"]["author_ref"], now=time.time())
    same = copy.deepcopy(good)  # 승인 열쇠를 가진 누가 직접 만들어도 관리 PC 도구가 거부한다
    body = {k: v for k, v in good["approval"].items() if k != "sig"}
    same["approval"] = sign_object(key, {**body, "approver_ref": body["author_ref"]})
    with pytest.raises(SystemExit, match="GOV-POL-01"):
        policy_tool.sign_approved(e.state, e.live, same)

    ring = load_ring(e.state / "admin" / "rings" / config.APPROVAL_RING_FILE)
    with pytest.raises(DraftError) as exc:
        verify_for_signing(good["approval"], good["proposed"], ring, now=good["approval"]["expires_at"] + 1, used=set())
    assert exc.value.code == "expired"

    assert not (e.live / "policy_bundle.json").exists()  # 여기까지 하나도 서명·배포하지 않았다
    signed = policy_tool.sign_approved(e.state, e.live, good, confirm="yes_flag")
    with pytest.raises(SystemExit, match="두 번"):
        policy_tool.sign_approved(e.state, e.live, good)
    assert read_json(e.live / "policy_bundle.json") == signed


def test_pf02b_container_state_holds_no_policy_signing_key(master):
    for comp in ("control", "core", "pathmon", "egress", "dlp", "node", "relay"):
        if (master / comp).exists():
            assert not list((master / comp).rglob("policy_signing.json")), comp
    assert (master / "admin" / "keys" / "policy_signing.json").is_file()
    assert list(master.rglob(config.APPROVAL_KEY_FILE)) == [master / "control" / "keys" / config.APPROVAL_KEY_FILE]


# PF03 ---------------------------------------------------------------------------------------------------


def _add_model(proposed: dict, **people) -> None:
    proposed["policy_version"] += "-m2"
    proposed["destinations"][0]["approved_models"].append({
        "model_id": "pf-model", "file_sha256": "a" * 64, "deepprove_commitment": None,
        "provenance": {"source": "시험 공개 모델 고정 해시", "registered_by": None, "approved_by": None, "approved_in": None, **people}})


def test_pf03_provenance_is_filled_by_control_and_inherited(env):
    e = env
    r = _create(e, _variant(e, lambda p: _add_model(p, registered_by="0" * 16)))
    assert r.status_code == 400 and r.json()["error"]["code"] == "provenance"  # 등록자를 스스로 적어 낼 수 없다
    missing = _variant(e, _add_model)
    del missing["destinations"][0]["approved_models"][-1]["provenance"]
    assert _create(e, missing).status_code == 400
    d = _create(e, _variant(e, _add_model)).json()["draft"]
    e.client.post(f"/admin/policy/drafts/{d['draft_id']}/approve", headers=e.b)
    detail = _detail(e, d["draft_id"])
    new = detail["proposed"]["destinations"][0]["approved_models"][-1]["provenance"]
    assert new == {"source": "시험 공개 모델 고정 해시", "registered_by": detail["approval"]["author_ref"],
                   "approved_by": detail["approval"]["approver_ref"], "approved_in": d["draft_id"]}
    old = detail["proposed"]["destinations"][0]["approved_models"][0]["provenance"]
    assert old["approved_in"] == "provision"  # 그대로 둔 기준 판 항목
    bundle = policy_tool.sign_approved(e.state, e.live, detail, confirm="yes_flag")
    view = e.client.get("/admin/policy", headers=e.b).json()
    assert bundle["issue"] == 2
    models = [m for dest in view["destinations"] if dest["dest_id"] == "ext-ai" for m in dest["approved_models"]]
    assert [m["provenance"]["approved_in"] for m in models] == ["provision", d["draft_id"]]
    nodes = [n for dest in view["destinations"] if dest["dest_id"] == "ext-ai" for n in dest["approved_nodes"]]
    assert nodes and all(n["provenance"]["source"] for n in nodes)


def test_pf03b_fill_provenance_rules():
    base = {"destinations": [{"dest_id": "ext-ai", "approved_node_kids": [], "node_provenance": {}, "approved_models": [
        {"model_id": "m", "file_sha256": "b" * 64, "provenance": {"source": "s", "registered_by": "1" * 16, "approved_by": "2" * 16, "approved_in": "D0001"}}]}]}
    same = copy.deepcopy(base)
    same["destinations"][0]["approved_models"][0]["provenance"] = {"source": "s", "registered_by": None, "approved_by": None, "approved_in": None}
    filled = fill_provenance(same, base, author="3" * 16)
    assert filled["destinations"][0]["approved_models"][0]["provenance"]["approved_in"] == "D0001"  # 이어 받음
    with pytest.raises(ValueError):
        fill_provenance(same, base)


# PF04 ---------------------------------------------------------------------------------------------------


def test_pf04_stale_and_rejected_drafts_are_not_approved(env):
    e = env
    old = _create(e, _variant(e, _ohttp)).json()["draft"]
    policy_tool.apply(e.state, e.live, ["ohttp_only"], client=e.tool)  # 그 사이 다른 판이 적재됐다
    e.client.get("/admin/policy", headers=e.b)
    r = e.client.post(f"/admin/policy/drafts/{old['draft_id']}/approve", headers=e.b)
    assert r.status_code == 409 and r.json()["error"]["code"] == "stale"
    d = _create(e, _variant(e, lambda p: p.__setitem__("policy_version", p["policy_version"] + "-x"))).json()["draft"]
    assert e.client.post(f"/admin/policy/drafts/{d['draft_id']}/reject", headers=e.b, json={"reason": "시험 거절"}).status_code == 200
    r = e.client.post(f"/admin/policy/drafts/{d['draft_id']}/approve", headers=e.b)
    assert r.status_code == 409 and r.json()["error"]["code"] == "state"
    assert [row["draft_id"] for row in e.trail(("policy_draft_reject",))] == [d["draft_id"]]


# PF05 ---------------------------------------------------------------------------------------------------


def test_pf05_rejected_bundle_keeps_the_previous_policy(env):
    e = env
    good = policy_tool.apply(e.state, e.live, ["plain_allowed"], client=e.tool)
    assert e.client.get("/admin/policy", headers=e.b).json()["issue"] == good["issue"]
    forged = sign_bundle(SigningKey.generate("POL-ADMIN-01"), {**{k: v for k, v in good.items() if k != "sig"}, "issue": good["issue"] + 5})
    (e.live / "policy_bundle.json").write_text(json.dumps(forged), encoding="utf-8")
    view = e.client.get("/admin/policy", headers=e.b).json()
    assert view["issue"] == good["issue"] and view["loader"]["rejected"] >= 1
    assert view["loader"]["last_rejection"]["kind"] == "verify"
    rej = e.trail(("policy_rejected",))[-1]
    assert rej["reject_kind"] == "verify" and rej["policy_version"] == good["policy_version"]
    # 낮은 발행 번호(롤백)도 거부하고 이전 판 유지
    older = read_json(e.state / "control" / "policy" / "policy_bundle.json")  # 발행 번호 1
    (e.live / "policy_bundle.json").write_text(json.dumps(older), encoding="utf-8")
    view = e.client.get("/admin/policy", headers=e.b).json()
    assert view["issue"] == good["issue"] and view["loader"]["last_rejection"]["kind"] == "rollback"
    rej = e.trail(("policy_rejected",))[-1]
    assert rej["reject_kind"] == "rollback" and rej["rejected_issue"] == 1


# PF06 ---------------------------------------------------------------------------------------------------


def test_pf06_every_loaded_version_is_kept_and_found_again(env):
    e = env
    e.client.get("/admin/policy", headers=e.b)  # 기준 판(발행 번호 1) 적재 기록
    t0 = time.time()
    a = policy_tool.apply(e.state, e.live, ["plain_allowed"], client=e.tool)
    e.client.get("/admin/policy", headers=e.b)
    b = policy_tool.apply(e.state, e.live, ["default"], client=e.tool)
    e.client.get("/admin/policy", headers=e.b)
    rows = e.client.get("/admin/policy/versions", headers=e.b).json()["versions"]
    assert [r["issue"] for r in rows] == [3, 2, 1] and all(r["archived"] and r["scope_archived"] for r in rows)
    assert rows[0]["draft_id"] == b["approval"]["draft_id"] and rows[0]["approver_ref"] == b["approval"]["approver_ref"]
    got = e.client.get("/admin/policy/versions", params={"issue": 2}, headers=e.b).json()
    assert got["bundle"] == a  # 서명 묶음 그대로(서명까지 다시 확인할 수 있다)
    at = e.client.get("/admin/policy/versions", params={"at": t0}, headers=e.b).json()["version"]
    assert at["issue"] == 1
    scope = e.client.get(f"/admin/policy/scope/{a['scope_sha256']}", headers=e.b).json()
    assert scope["scope_sha256"] == a["scope_sha256"] and "items" in scope["scope_yaml"]
    assert e.client.get("/admin/policy/versions", params={"issue": 99}, headers=e.b).status_code == 404


# PF07 ---------------------------------------------------------------------------------------------------


def test_pf07_dlp_scope_view_counts_default_cells(env, monkeypatch):
    e = env
    calls = []

    async def fake_arequest(client, method, url, **kw):
        calls.append(url)
        body = {"record_version": "3", "records": 5, "with_defaults": 2, "by_cell": {}, "by_scope_version": {"s": 5},
                "since": None, "until": None}
        return SimpleNamespace(status_code=200, json=lambda: body, content=json.dumps(body).encode(), headers={"content-type": "application/json"})

    monkeypatch.setattr(e.control.safe_http, "arequest", fake_arequest)
    r = e.client.get("/admin/dlp-scope", headers=e.b)
    assert r.status_code == 200, r.text
    v = r.json()
    assert v["matches"] == {"version": True, "sha256": True} and v["usage"]["with_defaults"] == 2 and v["usage_error"] is None
    c = v["counts"]
    assert c["blank"] == c["filled"] + c["default"] and c["filled"] + c["default"] + c["fixed"] + c["na"] == len(v["cells"])
    assert all(c["status"] in ("filled", "default", "fixed", "na") and isinstance(c["defaults_used"], int) for c in v["cells"])
    assert any("/v1/scope-usage" in u for u in calls)

    async def down(client, method, url, **kw):
        raise e.control.httpx.ConnectError("down")

    monkeypatch.setattr(e.control.safe_http, "arequest", down)
    v = e.client.get("/admin/dlp-scope", headers=e.b).json()
    assert v["usage"] is None and v["usage_error"] == "upstream_unavailable" and all(c["defaults_used"] is None for c in v["cells"])


# PF08 ---------------------------------------------------------------------------------------------------


def test_pf08_pin_update_from_path_monitor_proposal(env, monkeypatch):
    e = env
    monkeypatch.setattr(config, "PATHMON_URL", "http://pathmon.test")
    new_sha = "c" * 64
    actions = {"proposals": [{"proposal_id": 7, "kind": "update_pin", "dest_id": "ext-ai", "applied": False,
                              "detail": {"key_id": 2, "config_sha256": new_sha}}]}

    async def fake_arequest(client, method, url, **kw):
        assert url.startswith("http://pathmon.test/v1/actions")
        return SimpleNamespace(status_code=200, json=lambda: actions, content=json.dumps(actions).encode(), headers={})

    monkeypatch.setattr(e.control.safe_http, "arequest", fake_arequest)
    monkeypatch.setattr(e.tool, "proposals", lambda: actions["proposals"])
    bundle = policy_tool.pin_from_proposal(e.state, e.live, "ext-ai", expect=("ext-ai", 2, new_sha), client=e.tool)
    assert [p for p in bundle["transport"]["key_pins"] if p["dest_id"] == "ext-ai"] == [{"dest_id": "ext-ai", "key_id": 2, "config_sha256": new_sha}]
    row = [r for r in e.trail(("policy_draft",)) if r.get("proposal_id") == 7]
    assert row and row[0]["origin"] == "proposal"
    r = e.client.post("/admin/policy/drafts", headers=e.a, json={"from_proposal": 99})
    assert r.status_code == 404


# PF09 ---------------------------------------------------------------------------------------------------


def test_pf09_admin_paths_are_canonical_and_v1_paths_are_aliases(env):
    e = env
    for path in ("/policy", "/policy/drafts", "/policy/draft-template", "/policy/versions", "/approvals"):
        a, v = e.client.get("/admin" + path, headers=e.b), e.client.get("/v1" + path, headers=e.b)
        assert a.status_code == v.status_code == 200, path
        assert a.json() == v.json(), path
    assert e.client.get("/admin/policy").status_code == 401
    assert e.client.get("/admin/policy/drafts", headers=e.user).status_code == 403
    assert _create(e, _variant(e, _ohttp), headers=e.user).status_code == 403


# PF10 ---------------------------------------------------------------------------------------------------


def test_pf10_old_bundle_versions_still_load_and_v6_approval_needs_the_approval_ring(env):
    e = env
    admin = load_signing_key(e.state / "admin" / "keys" / "policy_signing.json")
    ring = load_ring(e.state / "control" / "rings" / "policy.json")
    base = read_json(e.state / "control" / "policy" / "policy_bundle.json")
    old = {k: v for k, v in base.items() if k not in ("sig", "scope_sha256")}
    old["bundle_version"] = "5"
    for d in old["destinations"]:
        d.pop("node_provenance", None)
        for m in d["approved_models"]:
            m.pop("provenance", None)
    v5 = load_bundle(sign_object(admin, old), ring)
    assert v5.bundle_version == "5" and v5.approval is None and v5.scope_sha256 is None
    with pytest.raises(PolicyError):
        sign_bundle(admin, old)  # 새로 서명하는 묶음은 판 6
    policy_tool.apply(e.state, e.live, ["plain_allowed"], client=e.tool)
    signed = read_json(e.live / "policy_bundle.json")
    assert load_bundle(signed, ring, load_ring(e.state / "control" / "rings" / config.APPROVAL_RING_FILE)).draft_id
    with pytest.raises(PolicyError):
        load_bundle(signed, ring, KeyRing([SigningKey.generate("POL-APPROVE-01").verify_key()]))
    assert draft_content(signed)["policy_version"] == signed["policy_version"] and "approval" not in draft_content(signed)


# PF11 ---------------------------------------------------------------------------------------------------


def test_pf11_drafts_survive_a_restart_and_tampered_files_are_withheld(env, monkeypatch):
    e = env
    d1 = _create(e, _variant(e, _ohttp)).json()["draft"]
    e.client.post(f"/admin/policy/drafts/{d1['draft_id']}/approve", headers=e.b)
    d2 = _create(e, _variant(e, lambda p: p.__setitem__("policy_version", p["policy_version"] + "-y"))).json()["draft"]
    monkeypatch.setattr(e.control, "_parts", {})  # control 다시 열기
    drafts = {d["draft_id"]: d["status"] for d in e.client.get("/admin/policy/drafts", headers=e.b).json()["drafts"]}
    assert drafts == {d1["draft_id"]: "approved", d2["draft_id"]: "pending"}
    assert _detail(e, d1["draft_id"])["approval"]["draft_id"] == d1["draft_id"]
    path = Path(config.CONTROL_DATA) / "policy_drafts" / f"{d2['draft_id']}.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    doc["proposed"]["experiments"]["ohttp_only"] = True
    path.write_text(json.dumps(doc), encoding="utf-8")
    monkeypatch.setattr(e.control, "_parts", {})
    r = e.client.get(f"/admin/policy/drafts/{d2['draft_id']}", headers=e.b)
    assert r.status_code == 409 and r.json()["error"]["code"] == "corrupt"
    assert e.client.post(f"/admin/policy/drafts/{d2['draft_id']}/approve", headers=e.b).status_code == 409


# PF12 ---------------------------------------------------------------------------------------------------


def test_pf12_core_index_counts_verdicts_decided_by_default_cells():
    from testkit.fixtures import build_world

    w = build_world()
    usage = w.store.scope_usage()
    assert usage["records"] == 0 and usage["with_defaults"] == 0 and usage["by_cell"] == {}


# W4 검토 반영(A-H1·A-H2·A-H3) -----------------------------------------------------------------------------


def _approved_detail(e, change=_ohttp) -> dict:
    d = _create(e, _variant(e, change)).json()["draft"]
    assert e.client.post(f"/admin/policy/drafts/{d['draft_id']}/approve", headers=e.b).status_code == 200
    return _detail(e, d["draft_id"])


def test_w4_a_h1_pc_shows_its_own_full_diff_and_signs_only_after_confirmation(env):
    e = env
    detail = _approved_detail(e)
    detail["draft"]["changes"], detail["draft"]["changes_total"] = [], 0  # control 이 준 차이는 믿지 않는다(비워도 PC 가 다시 계산)
    lines: list[str] = []
    # 대화형 콘솔이 아니고 확인 방식도 없으면 서명하지 않는다(pytest 표준 입력은 콘솔이 아니다)
    with pytest.raises(SystemExit, match="서명 전 확인이 없다"):
        policy_tool.sign_approved(e.state, e.live, detail, out=lines.append)
    assert any("transport.mode" in line and "plain_allowed" in line for line in lines), lines  # 이 PC 가 계산한 차이를 먼저 보였다
    with pytest.raises(SystemExit, match="yes 가 아니다"):
        policy_tool.sign_approved(e.state, e.live, detail, ask=lambda prompt: "no", out=lines.append)
    with pytest.raises(SystemExit, match="알 수 없는 확인 방식"):
        policy_tool.sign_approved(e.state, e.live, detail, confirm="skip", out=lines.append)
    assert not (e.live / "policy_bundle.json").exists()  # 여기까지 아무것도 서명·배포하지 않았다
    asked: list[str] = []
    bundle = policy_tool.sign_approved(e.state, e.live, detail, ask=lambda prompt: asked.append(prompt) or "yes", out=lines.append)
    assert bundle["issue"] == 2 and asked
    row = policy_tool._trail(e.state).rows(kinds=("policy_sign",))[-1]
    changes, base = policy_tool.local_changes(e.state, e.live, detail["proposed"], 1)
    assert base == 1 and any(c["path"] == "transport.mode" for c in changes)
    assert (row["confirm"], row["diff_total"], row["diff_base_issue"]) == ("interactive", len(changes), 1)
    # 다음 판의 바탕은 이 PC 가 방금 서명·보관한 판이다(control 이 말하는 바탕이 아니라 PC 사본)
    assert policy_tool.base_bundle(e.state, e.live, 2)["issue"] == 2 and policy_tool.base_bundle(e.state, e.live, 99)["issue"] == 2


def test_w4_a_h2_self_approval_paths_open_only_in_an_explicit_lab_assembly(env, monkeypatch):
    e = env
    monkeypatch.delenv(config.LAB_ONLY_ENV)
    with pytest.raises(SystemExit, match=config.LAB_ONLY_ENV):
        policy_tool.apply(e.state, e.live, ["plain_allowed"], client=e.tool)
    with pytest.raises(SystemExit, match=config.LAB_ONLY_ENV):
        policy_tool.relay_from_proposal(e.state, e.live, "relay-b", client=e.tool)
    with pytest.raises(SystemExit, match=config.LAB_ONLY_ENV):
        policy_tool.pin_from_proposal(e.state, e.live, "ext-ai", expect=("ext-ai", 2, "c" * 64), client=e.tool)
    assert e.client.get("/admin/policy/drafts", headers=e.b).json()["drafts"] == []  # 초안도 만들지 않았다
    detail = _approved_detail(e)
    with pytest.raises(SystemExit, match=config.LAB_ONLY_ENV):  # 시험 자동 승인 표시로 서명하려 해도 같다
        policy_tool.sign_approved(e.state, e.live, detail, confirm=policy_tool.SELF_APPROVED, out=lambda line: None)
    monkeypatch.setenv(config.LAB_ONLY_ENV, "0")
    with pytest.raises(SystemExit, match=config.LAB_ONLY_ENV):
        policy_tool.apply(e.state, e.live, ["plain_allowed"], client=e.tool)
    # pin-proposal 은 노드 콘솔 값(--expect) 없이는 핀을 올리지 않는다(초안만 만드는 경우도)
    with pytest.raises(SystemExit, match="--expect"):
        policy_tool.pin_from_proposal(e.state, e.live, "ext-ai", approve=False, client=e.tool)
    with pytest.raises(SystemExit, match="--expect"):
        policy_tool.pin_from_proposal(e.state, e.live, "ext-ai", expect=("int-ai", 2, "c" * 64), approve=False, client=e.tool)
    # 시험 조립에서는 열리고 조작 기록에 시험 자동 승인으로 남는다
    monkeypatch.setenv(config.LAB_ONLY_ENV, "1")
    bundle = policy_tool.apply(e.state, e.live, ["plain_allowed"], client=e.tool)
    row = policy_tool._trail(e.state).rows(kinds=("policy_sign",))[-1]
    assert row["issue"] == bundle["issue"] and row["confirm"] == policy_tool.SELF_APPROVED and row["diff_total"] >= 1


def _many_models(proposed: dict) -> None:
    proposed["policy_version"] += "-many"
    for i in range(201):
        proposed["destinations"][0]["approved_models"].append({
            "model_id": f"pf-many-{i:03d}", "file_sha256": f"{i:064x}", "deepprove_commitment": None,
            "provenance": {"source": "시험 대량 변경", "registered_by": None, "approved_by": None, "approved_in": None}})


def test_w4_a_h3_draft_with_more_changes_than_shown_cannot_be_approved(env):
    e = env
    r = _create(e, _variant(e, _many_models))
    assert r.status_code == 201, r.text
    d = r.json()["draft"]
    assert d["changes_total"] > len(d["changes"]) == 200
    r = e.client.post(f"/admin/policy/drafts/{d['draft_id']}/approve", headers=e.b)
    assert r.status_code == 409 and r.json()["error"]["code"] == "too_many_changes"
    assert _detail(e, d["draft_id"])["draft"]["status"] == "pending" and _detail(e, d["draft_id"]).get("approval") is None
    rows = [row for row in e.trail(("policy_draft_approve_rejected",)) if row["draft_id"] == d["draft_id"]]
    assert [row["reason"] for row in rows] == ["too_many_changes"]
    # 상한 안의 초안은 그대로 승인된다
    small = _create(e, _variant(e, _ohttp)).json()["draft"]
    assert e.client.post(f"/admin/policy/drafts/{small['draft_id']}/approve", headers=e.b).status_code == 200
