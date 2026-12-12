"""운영·배포 지적(r2-dev-c) 시험.

OP01~OP04 R2-M4 정책 발행 번호·상태 사슬·재개 열쇠 분리   OP05 R1-L2 단말 클레임 필수
OP06 R1-L4 API·화면 보안 헤더와 토큰 보관                     OP07~OP09 R2-M7 compose·이미지 하드닝, 관리망
OP10 R2-M1·R1-L3 Keycloak 렐름·비밀번호 주입                  OP11 R1-L8 guard.nft 기본 차단
OP12 R2-L4 docker 모드 컨테이너 명령                           OP13 VM 별 상태 나누기       OP14 관리망 TCP 중계
"""
from __future__ import annotations

import asyncio
import dataclasses
import json
import re
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from backend.common.policy import GENESIS, PolicyError, StatusMark, append_status, chain_break, effective_status, load_bundle, read_status, sign_bundle
from backend.common.policy_live import BundleWatcher
from backend.common.service import API_SECURITY_HEADERS, make_app
from backend.common.signing import KeyRing, SigningKey
from lab.tools import provision as provision_mod
from lab.tools import vm_state
from testkit.clients.manifest_client import ManifestClient
from testkit.fixtures import TEST_TERMINAL_ID, build_world, policy_source

ROOT = Path(__file__).resolve().parents[2]


class _ComposeLoader(yaml.SafeLoader):
    """Compose 의 !override·!reset 태그는 값만 읽는다."""


_ComposeLoader.add_multi_constructor("!", lambda loader, suffix, node: (
    loader.construct_sequence(node) if isinstance(node, yaml.SequenceNode)
    else loader.construct_mapping(node) if isinstance(node, yaml.MappingNode) else loader.construct_scalar(node)))


def _yaml(path: Path):
    return yaml.load(path.read_text(encoding="utf-8"), Loader=_ComposeLoader)  # noqa: S506 - SafeLoader 상속


def _signed(key: SigningKey, issue: int, **kw) -> dict:
    return sign_bundle(key, {**policy_source(**kw), "issue": issue})


# OP01 정책 묶음 발행 번호: 낮은 번호·같은 번호의 다른 내용·삭제 롤백 거부, 재시작 뒤에도 -----------------


def test_op01_bundle_watcher_rejects_lower_issue_and_same_issue_with_other_content(tmp_path):
    key = SigningKey.generate("POL-ADMIN-01")
    ring = KeyRing([key.verify_key()])
    base = load_bundle(_signed(key, 1), ring)
    live, floor = tmp_path / "policy_bundle.json", tmp_path / "rt" / "policy-bundle-floor.json"
    watch = BundleWatcher(live, ring, base, floor)
    live.write_text(json.dumps(_signed(key, 3)), encoding="utf-8")
    third = watch.current()
    assert third.issue == 3 and json.loads(floor.read_text(encoding="utf-8")) == {"issue": 3}
    live.write_text(json.dumps(_signed(key, 2, mode="ohttp_required")), encoding="utf-8")  # 낮은 번호(재생)
    assert watch.current() is third and watch.rollbacks == 1
    live.write_text(json.dumps(_signed(key, 3, mode="ohttp_required")), encoding="utf-8")  # 같은 번호, 다른 내용
    assert watch.current() is third and watch.rollbacks == 2
    live.write_text(json.dumps(_signed(key, 4, mode="ohttp_required")), encoding="utf-8")
    assert watch.current().issue == 4 and watch.current().transport["mode"] == "ohttp_required"
    live.unlink()  # 기동 때 묶음(번호 1)으로 되돌리기
    assert watch.current().issue == 4 and watch.rollbacks == 3


def test_op01b_restart_with_only_older_bundles_refuses_to_start(tmp_path):
    key = SigningKey.generate("POL-ADMIN-01")
    ring = KeyRing([key.verify_key()])
    base = load_bundle(_signed(key, 1), ring)
    live, floor = tmp_path / "policy_bundle.json", tmp_path / "policy-bundle-floor.json"
    live.write_text(json.dumps(_signed(key, 5)), encoding="utf-8")
    assert BundleWatcher(live, ring, base, floor).current().issue == 5
    live.write_text(json.dumps(_signed(key, 4)), encoding="utf-8")  # 재시작 사이에 옛 판으로 바꿔 놓음
    with pytest.raises(PolicyError):
        BundleWatcher(live, ring, base, floor)
    live.unlink()
    with pytest.raises(PolicyError):
        BundleWatcher(live, ring, base, floor)


# OP02 상태 사슬: 끊긴 사슬·잘라내기·재생은 모든 목적지 정지 --------------------------------------------


def _status_world(tmp_path):
    key = SigningKey.generate("POL-ADMIN-01")
    bundle = load_bundle(_signed(key, 1), KeyRing([key.verify_key()]))
    resume = SigningKey.generate("POL-RESUME-01")
    return bundle, resume, KeyRing([resume.verify_key()]), tmp_path / "policy_status.json"


def test_op02_status_entries_form_a_hash_chain_and_breaks_close_everything(tmp_path):
    bundle, resume, ring, path = _status_world(tmp_path)
    v = bundle.policy_version
    append_status(path, dest_id="ext-ai", status="suspended", reason_code="D-DRF", actor="pathmon", policy_version=v)
    append_status(path, dest_id="ext-ai", status="active", reason_code="MANUAL", actor="control:x", policy_version=v, signer=resume)
    entries = read_status(path)
    assert [e["seq"] for e in entries] == [1, 2] and entries[0]["prev"] == GENESIS and chain_break(entries) is None
    assert effective_status(bundle, entries, ring)["ext-ai"] == "active"
    tampered = [dict(entries[0], reason_code="X"), entries[1]]  # 앞 항목을 바꾸면 다음 항목의 prev 가 맞지 않는다
    assert chain_break(tampered) == 1
    assert set(effective_status(bundle, tampered, ring).values()) == {"suspended"}
    replayed = [*entries, entries[1]]  # 지난 재개 항목을 다시 붙임(재생)
    assert chain_break(replayed) == 2
    assert set(effective_status(bundle, replayed, ring).values()) == {"suspended"}
    path.write_text(json.dumps({"status_version": "3", "entries": tampered}), encoding="utf-8")
    with pytest.raises(PolicyError):  # 끊긴 사슬에는 덧붙이지 않는다
        append_status(path, dest_id="ext-ai", status="suspended", reason_code="D-DRF", actor="pathmon", policy_version=v)


def test_op02b_status_mark_catches_truncation_rollback_even_after_restart(tmp_path):
    bundle, resume, ring, path = _status_world(tmp_path)
    v = bundle.policy_version
    markfile = tmp_path / "rt" / "policy-status-mark.json"
    append_status(path, dest_id="ext-ai", status="suspended", reason_code="D-DRF", actor="pathmon", policy_version=v)
    before = read_status(path)
    append_status(path, dest_id="ext-ai", status="active", reason_code="MANUAL", actor="control:x", policy_version=v, signer=resume)
    append_status(path, dest_id="ext-ai", status="suspended", reason_code="D-DRF", actor="pathmon", policy_version=v)
    full = read_status(path)
    mark = StatusMark(markfile)
    assert effective_status(bundle, full, ring, mark)["ext-ai"] == "suspended" and mark.seq == 3
    restarted = StatusMark(markfile)  # 재시작 뒤에도 본 위치를 기억
    assert set(effective_status(bundle, before, ring, restarted).values()) == {"suspended"}  # 잘라낸(되돌린) 파일
    assert not StatusMark(markfile).admit(full[:2])
    assert StatusMark(markfile).admit(full)


# OP03 재개 서명 열쇠 분리 ------------------------------------------------------------------------------


def test_op03_resume_signed_with_the_bundle_key_is_ignored(tmp_path):
    key = SigningKey.generate("POL-ADMIN-01")
    bundle = load_bundle(_signed(key, 1), KeyRing([key.verify_key()]))
    resume = SigningKey.generate("POL-RESUME-01")
    path = tmp_path / "policy_status.json"
    v = bundle.policy_version
    append_status(path, dest_id="ext-ai", status="suspended", reason_code="D-DRF", actor="pathmon", policy_version=v)
    append_status(path, dest_id="ext-ai", status="active", reason_code="MANUAL", actor="control:x", policy_version=v, signer=key)
    ring = KeyRing([resume.verify_key()])
    assert effective_status(bundle, read_status(path), ring)["ext-ai"] == "suspended"
    append_status(path, dest_id="ext-ai", status="active", reason_code="MANUAL", actor="control:x", policy_version=v, signer=resume)
    assert effective_status(bundle, read_status(path), ring)["ext-ai"] == "active"


def test_op03b_runtime_refuses_a_resume_ring_holding_the_bundle_key(tmp_path):
    from lab.services import runtime
    from lab.store import write_json

    state = tmp_path / "state"
    resume = SigningKey.generate("POL-RESUME-01")
    write_json(state / "rings" / "policy_resume.json", [resume.verify_key().to_record()])
    assert runtime.load_resume_ring(state).get("POL-RESUME-01") is not None
    bundle_key = SigningKey.generate("POL-ADMIN-01")
    write_json(state / "rings" / "policy_resume.json", [resume.verify_key().to_record(), bundle_key.verify_key().to_record()])
    with pytest.raises(ValueError):
        runtime.load_resume_ring(state)


def test_op04_provision_separates_resume_key_and_policy_tool_raises_issue(tmp_path, monkeypatch):
    from testkit.fixtures import in_process_control, policy_client

    out = tmp_path / "state"
    provision_mod.provision(ROOT / "lab" / "datasets", out)
    control_keys = sorted(p.name for p in (out / "control" / "keys").iterdir())
    assert "resume_signing.json" in control_keys and "policy_signing.json" not in control_keys
    assert "policy_approval_signing.json" in control_keys  # 2인 승인서 열쇠는 control 에만(서명 열쇠는 관리 PC 에만)
    assert not any(p.name == "policy_approval_signing.json" for p in out.rglob("*.json") if "control" not in p.parts)
    assert not any(p.name == "policy_signing.json" for p in out.rglob("*.json") if "admin" not in p.parts)
    for comp in ("core", "pathmon", "control"):
        ids = {k["key_id"] for k in json.loads((out / comp / "rings" / "policy_resume.json").read_text(encoding="utf-8"))}
        assert ids == {"POL-RESUME-01"}
    from lab.tools import policy as policy_tool

    live = out / "policy_live"
    assert policy_tool.next_issue(out, live) == 2
    ctl = policy_client(out, in_process_control(monkeypatch, out, live, tmp_path / "control"))
    first = policy_tool.apply(out, live, ["plain_allowed"], client=ctl)
    second = policy_tool.apply(out, live, ["default"], client=ctl)  # 기본 판으로 돌아갈 때도 새 번호로 서명한다(롤백 아님)
    assert first["approval"]["draft_id"] != second["approval"]["draft_id"]
    assert first["approval"]["author_ref"] != first["approval"]["approver_ref"]
    issues = [json.loads((live / "policy_bundle.json").read_text(encoding="utf-8"))["issue"], policy_tool.next_issue(out, live)]
    assert issues == [3, 4] and first is not None and second is not None


# OP05 단말 클레임 필수(R1-L2) ---------------------------------------------------------------------------

def test_op05_oidc_clients_are_configured_independently(tmp_path, monkeypatch):
    from backend.common.oidc import AuthError, TokenVerifier
    from lab import config
    from lab.services.runtime import oidc_config
    from lab.tools import issuer

    state = tmp_path / "state"
    provision_mod.provision(ROOT / "lab" / "datasets", state)
    monkeypatch.setattr(config, "OIDC_AZP", "office-terminal")
    monkeypatch.setattr(config, "CONTROL_OIDC_AZP", "admin-web, admin-cli")
    core = TokenVerifier(oidc_config(state / "core"))
    control = TokenVerifier(oidc_config(state / "control", control=True))
    key = issuer.load_private(state / "issuer")

    def token(azp):
        return "Bearer " + issuer.mint(key, "auth-test", ["n2sf-user", "n2sf-admin"],
                                       extra={"azp": azp, "n2sf_tid": "terminal-test"})

    assert core.verify_terminal(token("office-terminal"), "terminal-test").terminal == "terminal-test"
    for client in ("admin-web", "admin-cli"):
        assert "n2sf-admin" in control.verify(token(client)).roles
        with pytest.raises(AuthError):
            core.verify_terminal(token(client), "terminal-test")
    with pytest.raises(AuthError):
        control.verify(token("office-terminal"))


def test_op05_missing_terminal_from_verifier_is_blocked(monkeypatch):
    from backend.common.oidc import Principal

    w = build_world()
    monkeypatch.setattr(w.pipeline.core.verifier, "verify_terminal", lambda *_: Principal("user-test", "n2sf-user"))
    assert w.pipeline.evaluate({}).codes == ["B-AUT"]



def test_op05_require_terminal_blocks_tokens_without_the_terminal_claim():
    w = build_world()
    client = ManifestClient(w.catalog, w.documents, w.user_keys["user-001"])

    def body(session):
        return client.request("TPL-FREE-01", session).free_text("짧게 요약해 주세요.").build()

    from backend.gateway.core.pipeline import RequestMeta

    def meta(token, tid=TEST_TERMINAL_ID):
        return RequestMeta(authorization=f"Bearer {token}", terminal_id=tid)

    assert w.pipeline.evaluate(body("sess-op05-0001"), meta(w.token(extra={"n2sf_tid": TEST_TERMINAL_ID}))).action == "PASS"
    unbound = w.pipeline.evaluate(body("sess-op05-0002"), meta(w.token(extra={"n2sf_tid": None})))
    assert unbound.action == "BLOCK" and unbound.codes == ["B-AUT"]
    other = w.pipeline.evaluate(body("sess-op05-0003"), meta(w.token(extra={"n2sf_tid": TEST_TERMINAL_ID}), "TERM-LAB-999"))
    assert other.codes == ["B-AUT"]


def test_op05b_core_requires_terminal_header():
    w = build_world()
    req = ManifestClient(w.catalog, w.documents, w.user_keys["user-001"]).request("TPL-FREE-01", "sess-op05-0004")
    meta = dataclasses.replace(w.pipeline.meta(), terminal_id=None)
    assert w.pipeline.evaluate(req.free_text("짧게 요약해 주세요.").build(), meta).codes == ["B-AUT"]


# OP06 보안 헤더(R1-L4) ----------------------------------------------------------------------------------


def test_op06_api_responses_carry_security_headers_and_ui_csp():
    app = make_app("t", ui_headers=True)

    @app.get("/x")
    def x():
        return {"ok": True}

    r = TestClient(app).get("/x")
    for name, value in API_SECURITY_HEADERS:
        assert r.headers[name.decode()] == value.decode()
    csp = r.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in csp and "default-src 'none'" in csp
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["referrer-policy"] == "no-referrer"
    for app_file in ("control_app.py", "pathmon_app.py"):
        assert "ui_headers=True" in (ROOT / "lab" / "services" / app_file).read_text(encoding="utf-8")


def test_op06b_frontend_never_uses_local_storage():
    hits = [p for p in (ROOT / "frontend").rglob("*.ts*") if "node_modules" not in p.parts and "dist" not in p.parts
            and re.search(r"\blocalStorage\s*[.\[]", p.read_text(encoding="utf-8"))]
    assert hits == []
    auth = (ROOT / "frontend" / "shared" / "auth.ts").read_text(encoding="utf-8")
    assert "sessionStorage" in auth


# OP07~OP09 compose·이미지 하드닝, 관리망 -------------------------------------------------------------------

APP_SERVICES = ("terminal", "terminal_ui", "terminal_ui_gate", "gateway_core", "gateway_egress", "pathmon", "control", "control_gate", "dlp",
                "node_int", "relay", "node", "terminal_agent", "control_agent")


def test_op07_every_app_service_is_non_root_read_only_and_capability_free():
    compose = _yaml(ROOT / "docker-compose.yml")
    for name in APP_SERVICES:
        svc = compose["services"][name]
        assert svc["user"] == "10001:10001", name
        assert svc["read_only"] is True and svc["cap_drop"] == ["ALL"], name
        assert "no-new-privileges:true" in svc["security_opt"], name
        assert any(t.startswith("/tmp") for t in svc["tmpfs"]), name
    kc = compose["services"]["keycloak"]
    assert kc["cap_drop"] == ["ALL"] and "no-new-privileges:true" in kc["security_opt"] and "@sha256:" in kc["image"]


def test_op08_only_control_gate_publishes_and_only_on_loopback_and_mgmt_is_internal():
    compose = _yaml(ROOT / "docker-compose.yml")
    published = {n: s["ports"] for n, s in compose["services"].items() if s.get("ports")}
    # 공개는 상태 없는 중계 둘(관리망 control, 시연용 업무 단말 화면)만, 둘 다 호스트 127.0.0.1 에만
    assert published == {"control_gate": ["127.0.0.1:8087:8087"], "terminal_ui_gate": ["127.0.0.1:8090:8090"]}
    nets = compose["networks"]
    assert all(nets[n]["internal"] is True for n in ("zone_a", "zone_b", "relay_net", "zone_c", "mgmt", "ui_net"))
    assert set(compose["services"]["control"]["networks"]) == {"zone_b", "mgmt"}
    # 단말 사슬(D4): 에이전트 수신은 업무망에만(관리망·경계 내부망 없음), 에이전트는 단말 이미지로 따로. 등록부는 수신만 쓴다
    agent_in, agent = compose["services"]["control_agent"], compose["services"]["terminal_agent"]
    assert agent_in["networks"] == ["zone_a"] and agent["network_mode"] == "service:terminal" and agent["image"] == "n2sf-terminal:local"
    assert "build" not in agent and agent["pull_policy"] == "never"  # terminal 이 빌드한 이미지 그대로(이미지 ID 가 바뀌지 않게)
    assert any(str(v).endswith("/terminals:/data/terminals") for v in agent_in["volumes"])
    for name in ("gateway_core", "control"):
        assert any(str(v).endswith("/terminals:/data/terminals:ro") for v in compose["services"][name]["volumes"]), name
    assert "--tls-port" in compose["services"]["gateway_core"]["command"] and "8088" in compose["services"]["gateway_core"]["command"]
    assert set(compose["services"]["control_gate"]["networks"]) == {"mgmt", "mgmt_edge"}
    assert "volumes" not in compose["services"]["control_gate"] and "environment" not in compose["services"]["control_gate"]
    # 업무 단말 화면은 단말 망(zone_a)과 중계용 internal 망에만 붙는다(인터넷으로 나가는 망 없음). 중계는 열쇠·상태가 없다
    ui, gate = compose["services"]["terminal_ui"], compose["services"]["terminal_ui_gate"]
    assert set(ui["networks"]) == {"zone_a", "ui_net"} and "ports" not in ui
    assert set(gate["networks"]) == {"ui_net", "ui_edge"} and "volumes" not in gate and "environment" not in gate
    assert ui["profiles"] == ["termui"] and gate["profiles"] == ["termui"]
    assert ui["image"] == "n2sf-terminal:local" and "build" not in ui and ui["pull_policy"] == "never"  # terminal 이 빌드한 같은 이미지(D5)
    assert ui["environment"]["N2SF_TOKEN_FILE"] == "/run/n2sf-ui/token.json"
    assert any(str(v).endswith(":/run/n2sf-ui") and "N2SF_UI_SOCK_DIR" in str(v) for v in ui["volumes"])
    assert all(":ro" in str(v) for v in ui["volumes"] if "/state" in str(v))
    for name, svc in compose["services"].items():  # 정책 묶음 서명 열쇠·발급자 열쇠는 어느 컨테이너에도 붙이지 않는다
        assert not any(re.search(r"/(admin|issuer)(:|$)", str(v)) for v in svc.get("volumes", [])), name
    assert "N2SF_POLICY_SIGNING_KEY" not in json.dumps(compose["services"]["control"])
    for vm in ("gw", "term", "relay", "node"):  # 다중 VM 에서는 공개 중계를 쓰지 않는다
        override = _yaml(ROOT / "deploy" / "vm" / vm / "compose.override.yml")
        assert override["services"]["control_gate"]["profiles"] == ["not-on-this-vm"], vm


def test_op09_images_are_pinned_non_root_and_build_context_excludes_state_and_secrets():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"^FROM python:3\.12-slim@sha256:[0-9a-f]{64} AS services$", dockerfile, re.M)
    assert re.search(r"^USER 10001:10001$", dockerfile, re.M)
    digest = re.search(r"@sha256:([0-9a-f]{64})", dockerfile).group(1)
    for other in ("Dockerfile.node", "deploy/vm/sim/Dockerfile.nettools"):
        assert digest in (ROOT / other).read_text(encoding="utf-8"), other
    ignore = {line.strip() for line in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")}
    assert {"state", "secure", ".venv", "**/node_modules", ".run", ".git", "lab/models/hf"} <= ignore


# OP10 Keycloak 렐름·비밀번호 주입 --------------------------------------------------------------------------


def test_op10_realm_has_four_lab_accounts_without_literal_passwords():
    realm = json.loads((ROOT / "config" / "iam" / "n2sf-realm.json").read_text(encoding="utf-8"))
    users = {u["username"]: u for u in realm["users"]}
    assert set(users) == set(provision_mod.KEYCLOAK_PASSWORD_ENV)
    for name, user in users.items():
        (cred,) = user["credentials"]
        assert cred["value"] == "${%s}" % provision_mod.KEYCLOAK_PASSWORD_ENV[name], name
        # Keycloak 26 사용자 프로필은 이름·전자우편이 없으면 "Account is not fully set up" 으로 토큰을 주지 않는다(iam_check 실측)
        assert user["firstName"] and user["lastName"] and user["email"].endswith("@n2sf.example"), name
        assert user["emailVerified"] is True and user["requiredActions"] == [], name
    assert set(users["lab-user"]["realmRoles"]) == {"n2sf-user"}
    assert set(users["lab-experimenter"]["realmRoles"]) == {"n2sf-user", "n2sf-experimenter"}
    assert "n2sf-admin" in users["lab-admin"]["realmRoles"] and "n2sf-admin" in users["lab-admin2"]["realmRoles"]
    assert users["lab-user"]["attributes"]["n2sf_tid"] == ["TERM-LAB-001"] and "attributes" not in users["lab-admin"]
    terminal = next(c for c in realm["clients"] if c["clientId"] == "n2sf-terminal")
    mappers = {m["protocolMapper"]: m["config"] for m in terminal["protocolMappers"]}
    assert mappers["oidc-audience-mapper"]["included.custom.audience"] == "n2sf-gateway"
    assert mappers["oidc-usermodel-attribute-mapper"]["claim.name"] == "n2sf_tid"
    assert realm["attributes"]["unmanagedAttributePolicy"] == "ADMIN_EDIT"


def test_op10b_provision_writes_random_passwords_only_to_the_iam_folder(tmp_path):
    out = tmp_path / "state"
    provision_mod.provision(ROOT / "lab" / "datasets", out)
    env = dict(line.split("=", 1) for line in (out / "iam" / "keycloak.env").read_text(encoding="utf-8").splitlines() if "=" in line)
    assert set(env) == set(provision_mod.KEYCLOAK_PASSWORD_ENV.values())
    assert all(len(v) >= 16 for v in env.values()) and len(set(env.values())) == len(env) == 5  # 감사자(lab-auditor, D7) 포함
    for p in out.rglob("*"):
        if p.is_file() and p.parent.name != "iam":
            text = p.read_text(encoding="utf-8", errors="replace")
            assert not any(v in text for v in env.values()), p
    compose = _yaml(ROOT / "docker-compose.yml")
    kc = compose["services"]["keycloak"]
    guard = kc["entrypoint"][2]
    assert all(var in guard for var in env) and "-ge 16" in guard and "exit 64" in guard


# OP11 guard.nft 기본 차단(R1-L8) ---------------------------------------------------------------------------


def test_op11_guard_chains_default_to_drop_and_do_not_depend_on_nic_names_to_block():
    text = (ROOT / "deploy" / "vm" / "common" / "guard.nft").read_text(encoding="utf-8")
    chains = re.findall(r"chain (\w+) \{\s*type filter hook (\w+) priority -?\d+; policy (\w+);(.*?)\n  \}", text, re.S)
    assert {(c[0], c[1], c[2]) for c in chains} == {("forward", "forward", "drop"), ("input", "input", "drop"), ("output", "output", "drop")}
    rules = [line.strip() for c in chains for line in c[3].splitlines() if line.strip()]
    assert all(r.endswith("accept") for r in rules)  # 허용만 나열한다(차단은 기본 정책)
    forward = next(c[3] for c in chains if c[0] == "forward")
    assert "enp0s" not in forward  # NIC 를 이름으로 막지 않는다. 새 NIC 도 기본 차단
    gw = _yaml(ROOT / "deploy" / "vm" / "gw" / "compose.override.yml")
    assert gw["networks"]["zone_b"]["driver_opts"]["com.docker.network.bridge.name"] == "n2sf-zb"


# OP12 docker 모드 컨테이너 명령은 호스트 PYTHON 을 쓰지 않는다(R2-L4) -----------------------------------------------


def test_op12_container_commands_do_not_use_the_host_python():
    for script in ("suite.sh", "attacks.sh", "path_table.sh", "docker_check.sh", "iam_check.sh", "multivm_sim.sh"):
        text = (ROOT / "scripts" / script).read_text(encoding="utf-8")
        for line in text.splitlines():
            if re.search(r"docker (compose .*)?exec", line) and not line.lstrip().startswith("#"):
                assert "$PY" not in line and "${PYTHON" not in line, (script, line)
    for script in ("suite.sh", "attacks.sh", "path_table.sh"):
        text = (ROOT / "scripts" / script).read_text(encoding="utf-8")
        docker_branch = text.split('if [ "$MODE" = "docker" ]; then', 1)[1].split("else", 1)[0]
        assert "XPY=python3" in docker_branch, script


# OP13 VM 별 상태 나누기 --------------------------------------------------------------------------------------


def test_op12b_scenario_scripts_read_host_python_output_as_utf8():
    """로컬 모드의 결과 줄(예: 'A01 일치')은 호스트 Python 이 쓴다. Windows 에서 파이프 출력이 cp949 가 되면
    스크립트가 UTF-8 '일치' 를 찾지 못해 모두 불일치로 센다(r2-dev-c 실측). 세 스크립트가 출력 인코딩을 고정한다."""
    for script in ("suite.sh", "attacks.sh", "path_table.sh", "docker_check.sh", "iam_check.sh", "multivm_sim.sh"):
        text = (ROOT / "scripts" / script).read_text(encoding="utf-8")
        assert "export PYTHONIOENCODING=utf-8" in text, script


def test_op13_vm_state_split_gives_each_vm_only_its_own_secrets(tmp_path):
    master = tmp_path / "master"
    provision_mod.provision(ROOT / "lab" / "datasets", master)
    vm_state.split(master, tmp_path / "vms")
    assert vm_state.check(tmp_path / "vms") == 0
    table = vm_state.secrets_by_vm()
    assert table["pc"] == ["admin/keys/audit_hmac.json", "admin/keys/policy_signing.json", "admin/pki/ca.key", "issuer/issuer_key.json"]
    assert "control/keys/resume_signing.json" in table["gw"] and "control/keys/audit_hmac.json" in table["gw"]
    assert {"core/tls/server.key", "control_agent/tls/server.key", "control_agent/keys/terminal_ref.json"} <= set(table["gw"])  # D4
    assert table["term"] == ["agent/tls/device.key", "terminal/keys/user-001.json", "terminal/login/accounts.json",
                             "terminal/tls/device.key", "terminal/tls/noagent.key"]  # 단말 인증서는 단말 VM 에만(D4)
    for vm in vm_state.VMS:
        assert not (tmp_path / "vms" / vm / "admin").exists() and not (tmp_path / "vms" / vm / "issuer").exists()
    (tmp_path / "vms" / "node" / "core").mkdir()  # 다른 VM 의 폴더가 섞이면 잡는다
    assert vm_state.check(tmp_path / "vms") == 1
    placed = {c for comps in provision_mod.KEY_PLACEMENT.values() for c in comps}
    assert placed <= set(vm_state.COMPONENT_VM)


# OP14 관리망 TCP 중계 ---------------------------------------------------------------------------------------


def test_op14_tcp_gate_relays_bytes_both_ways():
    from lab.tools import tcp_gate

    async def scenario():
        async def echo(reader, writer):
            data = await reader.read(100)
            writer.write(data.upper())
            await writer.drain()
            writer.close()

        target = await asyncio.start_server(echo, "127.0.0.1", 0)
        tport = target.sockets[0].getsockname()[1]
        gate = await tcp_gate.start(("127.0.0.1", 0), ("127.0.0.1", tport))
        gport = gate.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", gport)
        writer.write(b"healthz")
        await writer.drain()
        got = await asyncio.wait_for(reader.read(100), 5)
        writer.close()
        gate.close()
        target.close()
        return got

    assert asyncio.run(scenario()) == b"HEALTHZ"
