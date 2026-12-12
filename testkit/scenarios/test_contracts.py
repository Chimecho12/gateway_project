"""계약·구조 시험(w2-dev-b·c 가 이어받는 경계).

CT01~CT03: 스키마 판(DR-SCH-*), 판정 코드 사전(DR-SCH-10), dlp 판정을 코드로 옮기는 고정 표
MA06: NFR-MAI-06 정적 검사(게이트웨이에 등급 결정 로직 0, backend.dlp 를 가져오지 않음)
TL01: 텔레메트리 발행은 판정을 막지 않는다(NFR-AVL-02)
PB01: 정책 묶음 서명·고정 키 값(DR-SCH-08)
KS01: provision 키 분리(NFR-SEC-03)와 승인 모델 파일 해시(FR-NOD-04)
API01~API02: core 판정 기록 API·dlp-svc 엔드포인트(IF-API)
"""
from __future__ import annotations

import ast
import copy
import json
import secrets
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from backend.common import codes as code_table
from backend.common import delegation, xcert
from backend.common.binding import body_digest
from backend.common.grade import Grade
from backend.common.policy import PolicyError, load_bundle, sign_bundle
from backend.common.schema import errors as schema_errors
from backend.common.schema import versions
from backend.common.signing import KeyRing, SigningKey
from backend.common.telemetry import TelemetryEmitter
from backend.gateway.core.dlp_client import InProcessDlpClient
from backend.gateway.core.pipeline import SendResult
from backend.node.evidence import attach, build_evidence
from backend.node.precheck import NodePrecheck
from backend.node.weights import weights_sha256
from lab import config
from lab.services.runtime import build_dlp, load_catalog, load_documents
from lab.store import load_ring, load_signing_key, read_json
from lab.tools import issuer
from lab.tools.provision import provision
from testkit.clients.manifest_client import ManifestClient
from testkit import devices
from testkit.fixtures import MOCK_MODEL_HASH, policy_source

ROOT = Path(__file__).resolve().parents[2]
WEIGHTS = ROOT / "lab" / "models" / "mock-llm-1.weights.json"


# CT01~CT03 -------------------------------------------------------------------


def test_ct01_schema_versions_are_published():
    v = versions()
    assert v["dlp_request"] == "1.1" and v["dlp_response"] == "1.1"
    assert v["internal_certificate"] == "3" and v["external_certificate"] == "3"  # D1: 분석서 4.6.2 계약(xcert_version "1")
    assert v["node_evidence"] == "2" and v["telemetry_event"] == "3"  # D1: nonce 두 형식, resp_kind unencapsulated
    assert v["emitter_stats"] == "1.1"
    assert v["policy_bundle"] == "8" and v["dlp_scope"] == "1" and v["verdict_codes"] == "1" and v["verdict_record"] == "3"  # D6: 릴레이 A·B, 위험 규칙 임계
    assert v["terminal_report"] == "1" and v["terminal_record"] == "2"  # D4: 에이전트 보고, 단말 상태 등록부(D5 판 2: 적용한 단말 정책·프로필)
    assert v["terminal_policy"] == "1" and v["terminal_approval"] == "1" and v["terminal_draft"] == "1"  # D5: 서명 단말 정책·승인서·초안
    assert v["evidence_export"] == "1" and v["admin_audit_row"] == "1"  # D2: 증적 내보내기, 조작·조회 기록
    assert v["policy_approval"] == "1" and v["policy_draft"] == "1"  # D3: 2인 승인서, 초안 요약


def test_ct02_code_dictionary_fills_only_confirmed_controls():
    d = code_table.dictionary()
    assert schema_errors("verdict_codes", d) == []
    confirmed = {"IF-2", "IF-14", "N2SF-ORG1-1", "N2SF-ORG1-2"}
    assert {c["control_id"] for c in d["confirmed_controls"]} == confirmed
    for c in d["codes"]:
        assert c["stage"] and c["meaning"] and c["action"] in ("PASS", "BLOCK", "HOLD", "RECORD")
        assert c["control_id"] in confirmed | {"부록 1 확인 필요"} or (c["control_id"] == "-" and c["action"] == "PASS"), c


def test_ct02_lab_scenario_expected_codes_are_unchanged_and_in_dictionary():
    from lab.terminal.scenarios import SCENARIOS

    known = {c["code"] for c in code_table.dictionary()["codes"]}
    expected = sorted({code for s in SCENARIOS for code in s.expect_codes} | {"N-SIG"})
    assert set(expected) <= known
    assert len(SCENARIOS) == 21  # C08(검사 우회)는 bypass 도구로 따로 돌려 22건


def test_ct03_dlp_to_code_mapping_is_a_fixed_table():
    assert code_table.FLAG_CODES == {"LABEL_BELOW": "D-LBL", "FINGERPRINT_RAISED": "I-UPG", "RULE_RAISED": "I-EVD", "RULE_ABOVE_LABEL": "D-EVD", "REGISTRY_RECLASSIFY": "D-REG"}
    assert code_table.REASON_CODES == {"UNLABELED": "B-UNR", "GRADE_OVER_CEILING": "B-GRD", "ADVISORY": "B-HLD", "RISK": "B-RSK"}
    assert code_table.map_dlp("BLOCK", ["GRADE_OVER_CEILING"], [["LABEL_BELOW", "FINGERPRINT_RAISED"]]) == ["D-LBL", "I-UPG", "B-GRD"]
    assert code_table.map_dlp("PASS", [], [["DEFAULT_GRADE"]]) == []
    for bad in [("PASS", ["ADVISORY"], []), ("BLOCK", [], []), ("PASS", [], [["NEW_FLAG"]]), ("MAYBE", [], []), ("HOLD", ["NEW_REASON"], [])]:
        with pytest.raises(ValueError):
            code_table.map_dlp(*bad)


# MA06 정적 검사 --------------------------------------------------------------


def _imports(pkg_dir: Path, pkg: str) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for path in pkg_dir.rglob("*.py"):
        rel = path.relative_to(ROOT).with_suffix("")
        module = ".".join(rel.parts)
        package = module if path.name == "__init__.py" else module.rsplit(".", 1)[0]
        names: set[str] = set()
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                names.update(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                base = node.module or ""
                if node.level:
                    parts = package.split(".")
                    base = ".".join(parts[: len(parts) - node.level + 1] + ([base] if base else []))
                names.add(base)
                names.update(f"{base}.{a.name}" for a in node.names)
        out[module] = names
    return out


def test_ma06_gateway_has_no_grade_decision_logic():
    banned = ("backend.dlp",)
    banned_names = {"backend.common.grade.highest", "backend.common.grade.UNRESOLVED_DEFAULT"}
    for module, names in _imports(ROOT / "backend" / "gateway", "backend.gateway").items():
        assert not [n for n in names if n.startswith(banned)], module
        assert not (names & banned_names), module
    for path in (ROOT / "backend" / "gateway").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        for word in ("GradeCombiner", "decisive_floor", "advisory_floor", "SentenceIndex", "EvidenceEngine"):
            assert word not in text, f"{path.name}: {word}"
        for node in ast.walk(ast.parse(text)):
            if isinstance(node, ast.Attribute):
                assert node.attr not in {"highest", "UNRESOLVED_DEFAULT"}, path
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"min", "max"}:
                # 예외 없음(R2-M6): 세션 하한도 dlp-svc 요청 등급을 대입한다
                assert not {"grade", "aggregate_grade", "Grade"} & {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}, path
    assert _dynamic_bypasses(ROOT / "backend" / "gateway") == []


DYNAMIC_BUILTINS = {"__import__", "exec", "eval", "compile"}  # 이름으로 부를 때
DYNAMIC_IMPORTERS = {"import_module", "spec_from_file_location", "find_spec", "load_module", "module_from_spec"}  # 어디서 부르든
BANNED_ATTRS = {"highest", "UNRESOLVED_DEFAULT"}


def _dynamic_bypasses(pkg_dir: Path) -> list[str]:
    """정적 import 검사를 돌아가는 길(R2-M6): importlib·__import__·exec 계열, sys.modules, 금지 이름을 문자열로 꺼내는 getattr,
    'backend.dlp'·'backend/dlp' 를 담은 문자열 상수."""
    found: list[str] = []
    for path in pkg_dir.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        rel = path.relative_to(ROOT).as_posix()
        docstrings = {id(n.body[0].value) for n in ast.walk(tree)
                      if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
                      and n.body and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant)}
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names = [a.name for a in node.names] + ([node.module] if isinstance(node, ast.ImportFrom) and node.module else [])
                if any(n == "importlib" or n.startswith("importlib.") or n == "runpy" for n in names):
                    found.append(f"{rel}: importlib/runpy import")
            elif isinstance(node, ast.Call):
                f = node.func
                name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""
                if name in DYNAMIC_IMPORTERS or (isinstance(f, ast.Name) and name in DYNAMIC_BUILTINS):
                    found.append(f"{rel}: {name}()")
                if name in {"getattr", "hasattr", "setattr"} and len(node.args) >= 2:
                    arg = node.args[1]
                    if not isinstance(arg, ast.Constant):
                        found.append(f"{rel}: getattr 이름이 상수가 아님")
                    elif arg.value in BANNED_ATTRS:
                        found.append(f"{rel}: getattr {arg.value}")
            elif isinstance(node, ast.Attribute) and node.attr == "modules" and isinstance(node.value, ast.Name) and node.value.id == "sys":
                found.append(f"{rel}: sys.modules")
            elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings:
                v = node.value.replace("\\", "/")
                if "backend.dlp" in v or "backend/dlp" in v:
                    found.append(f"{rel}: 문자열 {v[:40]}")
    return found


def test_ma06b_static_check_catches_dynamic_import_bypass(tmp_path, monkeypatch):
    """보강한 정적 검사가 실제로 우회 형태를 잡는지(검사 자체의 시험)."""
    pkg = tmp_path / "gw"
    pkg.mkdir()
    (pkg / "a.py").write_text("import importlib\nm = importlib.import_module('backend.' + 'dlp')\n", encoding="utf-8")
    (pkg / "b.py").write_text("from backend.common import grade\nf = getattr(grade, 'highest')\n", encoding="utf-8")
    (pkg / "c.py").write_text("m = __import__('backend.dlp.judge')\n", encoding="utf-8")
    (pkg / "d.py").write_text("import sys\nx = sys.modules\nname = 'high' + 'est'\ny = getattr(x, name)\n", encoding="utf-8")
    (pkg / "ok.py").write_text("x = getattr(object(), 'c_salt_hex', None)\n", encoding="utf-8")
    monkeypatch.setattr(sys.modules[__name__], "ROOT", tmp_path)
    found = _dynamic_bypasses(pkg)
    for name in ("a.py", "b.py", "c.py", "d.py"):
        assert any(f.startswith(f"gw/{name}") for f in found), (name, found)
    assert not any(f.startswith("gw/ok.py") for f in found), found


def test_ma06_dlp_and_node_boundaries():
    for module, names in _imports(ROOT / "backend" / "dlp", "backend.dlp").items():
        assert not [n for n in names if n.startswith("backend.gateway")], module
    for module, names in _imports(ROOT / "backend" / "node", "backend.node").items():
        assert all(not n.startswith("backend.") or n.startswith(("backend.common", "backend.node", "backend.ohttp")) for n in names), module


# TL01 텔레메트리 --------------------------------------------------------------


def test_tl01_telemetry_never_blocks_and_drops_when_full():
    tel = TelemetryEmitter("http://127.0.0.1:9", "core", key=secrets.token_bytes(32), timeout=0.2, max_queue=5)
    started = time.perf_counter()
    for _ in range(300):
        tel.emit("dlp", "pass", latency_ms=1.0)
    assert time.perf_counter() - started < 1.0
    assert tel.dropped > 0 and tel.stats()["url_set"] is True
    assert tel.emit("no-such-stage", "pass") is None and tel.invalid == 1


# PB01 정책 묶음 --------------------------------------------------------------


def test_pb01_policy_bundle_signature_and_pins():
    key = SigningKey.generate("POL-ADMIN-01")
    ring = KeyRing([key.verify_key()])
    signed = sign_bundle(key, policy_source())
    bundle = load_bundle(signed, ring)
    assert bundle.key_pin("ext-ai")["key_id"] == 1 and bundle.destination_for("ext-gpt2").dest_id == "ext-ai"
    assert bundle.ohttp_only_allowed is False
    forged = copy.deepcopy(signed)
    forged["destinations"][0]["grade_ceiling"] = "S"
    with pytest.raises(PolicyError):
        load_bundle(forged, ring)
    unfinished = policy_source()
    unfinished["transport"]["key_pins"][0]["config_sha256"] = "provision"
    with pytest.raises(PolicyError):
        sign_bundle(key, unfinished)


# KS01 키 분리·모델 해시 -------------------------------------------------------


@pytest.fixture(scope="module")
def state(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("prov") / "state"
    provision(ROOT / "lab" / "datasets", out)
    return out


def _private_ids(directory: Path) -> set[str]:
    found = set()
    for path in directory.rglob("*.json"):
        doc = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and "private" in doc:
            found.add(doc["key_id"] if isinstance(doc.get("key_id"), str) else path.stem)
        if isinstance(doc, dict) and "d" in doc and "kid" in doc:
            found.add(doc["kid"])
    return found


def test_ks01_each_service_directory_holds_only_its_own_keys(state):
    # 사후 표본 감사 묶음 서명 열쇠(AUDIT-EXPORT-01)도 core 에만(D7). 표본 봉인 열쇠(DP-STORE-01)는 대칭 열쇠라 따로 본다
    assert _private_ids(state / "core") == {"INST-CERT-01", config.SHARED_BOUNDARY_KID, "AUDIT-EXPORT-01"}
    assert (state / "core" / "keys" / "hmac_key.json").exists() and (state / "core" / "keys" / "dp_store_key.json").exists()
    assert not any((state / svc / "keys" / "dp_store_key.json").exists() for svc in ("dlp", "egress", "node", "node_int", "control"))
    assert _private_ids(state / "dlp") == set() and not (state / "dlp" / "keys" / "hmac_key.json").exists()
    assert _private_ids(state / "egress") == set()
    assert _private_ids(state / "node") == {"NODE-EXT-01", "ohttp_private"}
    assert _private_ids(state / "node_int") == {"NODE-INT-01"}
    assert _private_ids(state / "terminal") == {"user-001"}
    assert _private_ids(state / "issuer") == {"TEST-ISSUER-01"}
    assert _private_ids(state / "admin") == {"POL-ADMIN-01"}
    assert _private_ids(state / "control") == {"CTL-DELEG-01", "POL-RESUME-01", "POL-APPROVE-01"}  # 묶음 서명 열쇠는 control 에 없다(R2-M4). 2인 승인서 열쇠만(D3)
    for area in ("core", "pathmon", "control"):
        assert [r["key_id"] for r in read_json(state / area / "rings" / config.RESUME_RING_FILE)] == ["POL-RESUME-01"]
    master = read_json(state / "core" / "keys" / "hmac_key.json")["key"]
    assert master not in json.dumps(read_json(state / "dlp" / "keys" / "dlp_hmac.json"))
    assert [r["key_id"] for r in read_json(state / "node" / config.SHARED_BOUNDARY_RING_FILE)] == [config.SHARED_BOUNDARY_KID]
    assert [r["key_id"] for r in read_json(state / "egress" / "rings" / config.SHARED_BOUNDARY_RING_FILE)] == [config.SHARED_BOUNDARY_KID]
    assert not (state / "node" / "inst_cert_ring.json").exists()  # 외부 노드는 기관 확인서 공개키를 받지 않는다
    for area in ("node", "node_int", "relay", "terminal", "egress", "pathmon", "control"):
        assert config.SHARED_BOUNDARY_KID not in _private_ids(state / area)  # 공용 경계 비밀키는 core 에만
    assert [r["key_id"] for r in read_json(state / "node_int" / "inst_cert_ring.json")] == ["INST-CERT-01"]


def test_ks01_approved_model_hash_matches_mock_weights_file(state):
    sha = weights_sha256(WEIGHTS)
    assert sha == MOCK_MODEL_HASH
    source = read_json(ROOT / "config" / "policy" / "policy.json")
    bundle = load_bundle(read_json(state / "core" / "policy" / "policy_bundle.json"), load_ring(state / "core" / "rings" / "policy.json"))
    for d in source["destinations"]:
        assert all(m["file_sha256"] == sha for m in d["approved_models"])
    assert bundle.destinations["ext-ai"].model_ok("mock-llm-1", sha)
    assert bundle.key_pin("ext-ai")["config_sha256"] != "provision"


# API01~API02 lab 서비스 -------------------------------------------------------


def _node_sender(state: Path):
    ring = load_ring(state / "node" / config.SHARED_BOUNDARY_RING_FILE)
    internal_ring = load_ring(state / "node_int" / "inst_cert_ring.json")
    nodes = {"ext-ai": (NodePrecheck(config.EXT_NODE_ID, Grade.O, ring, external=True), load_signing_key(state / "node" / "evidence_signing.json")),
             "int-ai": (NodePrecheck("int-ai", Grade.S, internal_ring), load_signing_key(state / "node_int" / "evidence_signing.json"))}

    async def send(dest, envelope, path_mode):
        precheck, key = nodes[dest.dest_id]
        cert, salt, body = envelope["certificate"], envelope["salt"], envelope["body"]
        schema = "external_certificate" if dest.via_ohttp else "internal_certificate"
        assert not schema_errors(schema, cert)
        if dest.via_ohttp:
            assert not {"request_ref", "terminal_ref", "user_ref", "session", "registry_snapshot", "catalog_hash", "policy_version"} & cert.keys()
            assert salt is None and envelope["certificate_profile"] == "external" and cert["boundary_kid"] == config.SHARED_BOUNDARY_KID
            salt = xcert.salt_hex(cert)  # 외부용 확인서는 salt 를 안에 담는다(FR-CRT-08, base64url)
        assert body_digest(salt, body) == cert["body_digest"]
        if not precheck.check(cert, salt, body).ok:
            return SendResult(403, {"error": {"code": "N-SIG"}})
        resp = {"choices": [{"index": 0, "message": {"role": "assistant", "content": "모의 응답"}}], "model": "mock-llm-1"}
        ev = build_evidence(key, cert=cert, salt_hex=salt, body=body, response=resp, model_id="mock-llm-1", model_hash=weights_sha256(WEIGHTS))
        return SendResult(200, attach(resp, ev), None, "relay-lab-1", "ohttp")

    return send


def test_api01_core_endpoints_and_verdict_api(state, tmp_path, monkeypatch):
    from lab.services import core_app

    monkeypatch.setattr(config, "STATE_DIR", state / "core")
    monkeypatch.setattr(config, "AUDIT_DIR", tmp_path / "audit")
    monkeypatch.setattr(config, "TERMINALS_DIR", str(tmp_path / "terminals"))
    monkeypatch.setattr(core_app, "send", _node_sender(state))
    devices.allow(state, tmp_path / "terminals")  # 모의 에이전트가 보고한 허용 상태(D4)
    term = state / "terminal"
    client = ManifestClient(load_catalog(term), load_documents(term), load_signing_key(term / "keys" / "user-001.json"))
    token = issuer.mint(issuer.load_private(state / "issuer"), "user-001", extra={"n2sf_tid": "TERM-LAB-001"})
    headers = {"authorization": f"Bearer {token}", "x-n2sf-terminal-id": "TERM-LAB-001"}
    admin_token = issuer.mint(issuer.load_private(state / "issuer"), "admin-001", ["n2sf-admin"])
    deleg_key = load_signing_key(state / "control" / "keys" / delegation.KEY_FILE)

    def admin(target=b"/v1/verdicts") -> dict:
        """control 이 관리자 토큰을 검증한 뒤 보내는 위임 주장(R2-L3). 1회용이라 요청마다 새로 만든다."""
        return {delegation.HEADER: delegation.issue(deleg_key, "ab" * 8, target)}

    def summary(session):
        return client.request("TPL-SUMMARY-01", session, model="ext-ai").slot("length", "3문장").slot("lang", "한국어로")

    with TestClient(devices.with_client_cert(core_app.app, devices.device_pem(state))) as tc:  # 단말 인증서(mTLS) 수신
        core_app.runtime.pipeline.dlp = InProcessDlpClient(build_dlp(state / "dlp").judge)
        health = tc.get("/healthz").json()
        assert health["policy_version"] == "p-2026-12-04-lab-1" and health["schemas"]["internal_certificate"] == "3"
        no_token = tc.post("/v1/chat/completions", json=summary("sess-api0-0001").document("D-1001").build())
        assert no_token.status_code == 403 and no_token.json()["n2sf"]["codes"] == ["B-AUT"]
        blocked = tc.post("/v1/chat/completions", json=summary("sess-api0-0002").document("D-3001", claimed="C").build(claimed_grade="C"), headers=headers)
        assert blocked.status_code == 403 and blocked.json()["n2sf"]["codes"] == ["B-GRD"]
        ok = tc.post("/v1/chat/completions", json=summary("sess-api0-0003").document("D-1001").free_text("일정 위주로").build(), headers=headers)
        body = ok.json()
        assert "rendered_user" not in body["n2sf"] and "일정 위주로" not in json.dumps(body, ensure_ascii=False)
        assert ok.status_code == 200 and body["n2sf"]["action"] == "PASS" and body["choices"][0]["message"]["content"] == "모의 응답"
        assert body["n2sf"]["evidence_check"] == "일치" and [s["stage"] for s in body["n2sf"]["stages"]][-1] == "record"
        label = body["n2sf"]["label"]  # 반입 라벨(FR-VER-09): 요청 등급 상속
        assert label["grade"] == "O" and label["basis"] == "inherit_request" and label["turn_ref"] == body["n2sf"]["turn_ref"]
        assert blocked.json()["n2sf"]["label"] is None

        ref = body["n2sf"]["request_ref"]
        for url in ("/v1/verdicts", f"/v1/verdicts/{ref}"):
            assert tc.get(url).status_code == 401
            assert tc.get(url, headers=headers).status_code == 401  # 사용자 토큰
            assert tc.get(url, headers={"authorization": f"Bearer {admin_token}"}).status_code == 401  # 관리자 토큰 원본도 core 는 받지 않는다
            assert tc.get(url, headers={"authorization": "Bearer invalid"}).status_code == 401
        assert tc.get("/audit", headers=admin()).status_code == 404
        listing = tc.get("/v1/verdicts", headers=admin()).json()
        assert listing["record_version"] == "3" and listing["count"] == 3
        assert [r["action"] for r in listing["records"]] == ["PASS", "BLOCK", "BLOCK"]
        for r in listing["records"]:
            assert schema_errors("verdict_record", r) == []
        assert tc.get("/v1/verdicts", params={"action": "BLOCK", "code": "B-GRD"}, headers=admin()).status_code == 401
        filtered = "/v1/verdicts?action=BLOCK&code=B-GRD"
        assert tc.get(filtered, headers=admin(filtered.encode())).json()["count"] == 1
        detail = f"/v1/verdicts/{ref}"
        assert tc.get(detail, headers=admin()).status_code == 401
        saved = tc.get(detail, headers=admin(detail.encode())).json()
        assert saved["cert_hash"]
        missing = "/v1/verdicts/" + "0" * 64
        assert tc.get(missing, headers=admin(missing.encode())).status_code == 404
        raw = (tmp_path / "audit" / "certificates.jsonl").read_text(encoding="utf-8")
        assert "일정 위주로" not in raw and saved["cert_hash"] not in raw  # 저장 시 암호화(R1-M13)
        cert = core_app.runtime.store.rows("certificates.jsonl")[-1]
        assert cert["dlp"]["reason"] == saved["detail"]["dlp"]["reason"] == "NONE"
        assert cert["dlp"]["defaults_used"] == saved["defaults_used"]
        assert cert["dlp"]["engines"] == saved["detail"]["dlp"]["engines"]
        assert [c["rule_ids"] for c in cert["labels"]] == [c["rule_ids"] for c in saved["detail"]["components"]]
        assert saved["record_version"] == "3" and saved["ref_kid"] == "HMAC-01"
        assert saved["response_label"]["grade"] == "O" and saved["inbound_scan"] == {"status": "no_result", "source": None, "result_ref": None}
        blocked_rec = [r for r in listing["records"] if r["action"] == "BLOCK"][0]
        assert blocked_rec["response_label"] is None and blocked_rec["inbound_scan"]["detail"] == "not_delivered"
        saved["detail"]["components"][0].pop("rule_ids")
        assert schema_errors("verdict_record", saved)
        for key in ("ref_kid", "response_label", "inbound_scan"):
            saved.pop(key)
        assert schema_errors("verdict_record", saved)  # 판 3 은 새 칸이 있어야 한다
        saved["record_version"] = "1"
        assert not schema_errors("verdict_record", saved)  # 옛 판 기록은 그대로 읽는다
        assert tc.get("/v1/codes").json()["dictionary_version"]
        dumped = json.dumps(listing, ensure_ascii=False)
        assert "user-001" not in dumped and "TERM-LAB-001" not in dumped and "일정 위주로" not in dumped
    assert (tmp_path / "audit" / "audit.jsonl").exists() and (tmp_path / "audit" / "certificates.jsonl").exists()


@pytest.mark.parametrize(("port", "extra", "body", "code"), [
    ("8080", [], {"ok": True}, 0),
    ("8080", [], {"ok": False}, 1),
    ("8082", ["/admin/state"], {}, 0),
])
def test_healthcheck_requires_ok_for_healthz(monkeypatch, port, extra, body, code):
    from lab.tools import healthcheck

    monkeypatch.setattr(healthcheck.sys, "argv", ["healthcheck", port, *extra])
    monkeypatch.setattr(healthcheck.safe_http, "call", lambda *_a, **_kw: SimpleNamespace(status_code=200, json=lambda: body))
    with pytest.raises(SystemExit) as result:
        healthcheck.main()
    assert result.value.code == code


@pytest.mark.parametrize("flag", [True, False, 1, "true", None])
def test_pathmon_delivery_only_forwards_boolean_store_status(monkeypatch, flag):
    from lab.services import pathmon_app

    async def health(_client, _method, _url, **_kwargs):
        return SimpleNamespace(status_code=200, json=lambda: {
            "ok": False,
            "telemetry": TelemetryEmitter(None, "core").stats(),
            "pc02": {"pending": 1},
            "store": {"write_failed": flag, "private": "omitted"},
        })

    monkeypatch.setattr(pathmon_app.safe_http, "arequest", health)
    monkeypatch.setattr(pathmon_app, "event_authenticator", lambda _state: SimpleNamespace(stats=dict))
    monkeypatch.setattr(pathmon_app, "monitor", lambda: SimpleNamespace(stats=dict))
    response = TestClient(pathmon_app.app).get("/v1/pathmon/delivery")
    assert response.status_code == 200
    core, egress = (response.json()["emitters"][name] for name in ("core", "egress"))
    assert schema_errors("emitter_stats", core) == schema_errors("emitter_stats", egress) == []
    assert core["pc02_pending"] == 1
    assert "private" not in core and "store_write_failed" not in egress
    if isinstance(flag, bool):
        assert core["store_write_failed"] is flag
    else:
        assert "store_write_failed" not in core


def test_legacy_local_policy_status_reports_migration(tmp_path, monkeypatch):
    live, status = tmp_path / "policy_live", tmp_path / "policy_status"
    live.mkdir()
    legacy = live / "policy_status.json"
    legacy.touch()
    monkeypatch.setattr(config, "POLICY_LIVE_DIR", str(live))
    monkeypatch.setattr(config, "POLICY_STATUS_DIR", str(status))
    with pytest.raises(ValueError, match=r"state/policy_live/policy_status\.json을 state/policy_status/로 옮긴다"):
        config.policy_status_path(None)
    assert legacy.exists()


def test_api02_dlp_service_endpoints(state, monkeypatch):
    from lab.services import dlp_app

    monkeypatch.setattr(config, "STATE_DIR", state / "dlp")
    monkeypatch.setattr(config, "DLP_SCOPE", "")
    with TestClient(dlp_app.app) as tc:
        health = tc.get("/healthz").json()
        assert health["ok"] and health["scope_counts"]["blank"] == 34
        req = {
            "contract_version": "1.1", "request_ref": "cd" * 32, "scope_version": health["scope_version"],
            "destination": {"dest_id": "ext-ai", "grade_ceiling": "O"}, "session_floor": "O", "claimed_grade": "O",
            "components": [{"cid": "c1", "kind": "free_text", "target": "free_text", "available": True, "texts": ["민원인 010-1234-5678 회신"],
                            "doc_id": None, "claimed_grade": "O", "label": {"source": "author", "grade": "O", "sig_ok": True}, "notes": []}],
        }
        r = tc.post("/v1/dlp/judge", json=req)
        assert r.status_code == 200 and r.json()["verdict"] == "HOLD" and "010-1234-5678" not in r.text
        bad = tc.post("/v1/dlp/judge", json={**req, "scope_version": "s-other"})
        assert bad.status_code == 400 and bad.json()["error"] == "bad_request"
        assert tc.post("/v1/dlp/judge", content=b"{not json").status_code == 400
