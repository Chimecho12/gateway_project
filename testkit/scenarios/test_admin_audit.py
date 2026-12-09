"""판정 기록 v3·등급 이력·증적 내보내기·관리 조작·조회 기록·HMAC 키 교체 시험(D2).

AU01 조작 기록 사슬: 추가·검증, 고친 행·잘린 꼬리·모르는 키를 잡고, 깨지면 더 쓰지 않는다. 옛 판 평문 행은 사슬 앞에서만 읽는다
AU02 금지 칸(원문·sub·토큰·열쇠)은 기록에 넣지 못한다
AU03 정지·재개 요청·승인·거절이 사슬에 남고, 다시 열면 요청 상태를 되살린다. 사슬이 깨지면 조작을 받지 않는다(503)
AU04 control: 판정 기록 조회·단건 열람·조작 기록 열람이 남고(1분 안 같은 조회는 한 번), 권한 없는 요청도 남는다
AU05 증적 내보내기 JSON·CSV: 통제 ID 별 건수·확인 상태·최근 사례·위치, 묶음 해시, 내려받기 헤더, CSV 수식 주입 막기
AU06 반입 라벨(요청 등급 상속)과 등급 이력 원장(원문 없음), 하향 시도 기록, 증적 집계의 N2SF-ORG1-1·2
AU07 반입 검사 결과 자리(FR-VER-10): 결과를 기록만 하고 판정은 바꾸지 않는다. 장애는 결과 없음
AU08 기관 HMAC 키 교체(GOV-PRV-01): 새 키 ID 로 기록하고, 옛 키 ID 의 참조값으로 옛 기록을 찾는다
AU09 옛 판(1·2) 판정 기록이 든 저장소를 판 3 core 가 그대로 읽는다
"""
from __future__ import annotations

import asyncio
import csv
import io
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from backend.common import audit_trail
from backend.common.audit_trail import AuditTrail, TrailError, TrailKey, open_trail
from backend.common.canonical import canonical_json, sha256_hex
from backend.common.grade import Grade
from backend.common.refs import InstitutionRefs, load_refs
from backend.common.schema import errors as schema_errors
from backend.common.sealed import StoreKey
from backend.common.signing import KeyRing
from backend.control.approvals import Actor, ApprovalBook, ApprovalError
from backend.gateway.core.records import GRADES_FILE, VERDICTS_FILE, VerdictStore
from lab import config
from lab.tools import issuer, rotate_hmac
from lab.tools.provision import provision
from testkit.clients.fake_node import FakeNode
from testkit.clients.manifest_client import ManifestClient
from testkit.fixtures import build_world

ROOT = Path(__file__).resolve().parents[2]


def _trail(tmp_path: Path) -> AuditTrail:
    return AuditTrail(tmp_path / "audit.jsonl", [TrailKey.generate("T-01")])


def _body(w, session, text="짧게 요약해 주세요."):
    return ManifestClient(w.catalog, w.documents, w.user_keys["user-001"]).request("TPL-FREE-01", session).free_text(text).build()


# AU01·AU02 ------------------------------------------------------------------------------------------------


def test_au01_trail_appends_verifies_and_detects_tampering(tmp_path):
    key = TrailKey.generate("T-01")
    t = AuditTrail(tmp_path / "a.jsonl", [key])
    for i in range(3):
        t.append("verdict_query", actor_ref="ab" * 8, filters={"limit": str(i)})
    assert t.verify()["ok"] and t.stats()["rows"] == 3
    lines = (tmp_path / "a.jsonl").read_text(encoding="utf-8").splitlines()
    rows = [json.loads(x) for x in lines]
    assert rows[0]["prev"] == audit_trail.GENESIS and rows[1]["prev"] == rows[0]["mac"] and all(r["kid"] == "T-01" for r in rows)
    assert all(schema_errors("admin_audit_row", r) == [] for r in rows)
    assert AuditTrail(tmp_path / "a.jsonl", [key]).stats()["head"] == t.stats()["head"]  # 다시 열어도 같은 사슬

    tampered = json.loads(lines[1])
    tampered["filters"] = {"limit": "999"}
    (tmp_path / "b.jsonl").write_text("\n".join([lines[0], json.dumps(tampered), lines[2]]) + "\n", encoding="utf-8")
    with pytest.raises(TrailError):
        AuditTrail(tmp_path / "b.jsonl", [key])  # 고친 행
    (tmp_path / "c.jsonl").write_text("\n".join(lines[:1]) + "\n", encoding="utf-8")
    (tmp_path / ".c.jsonl.head").write_bytes((tmp_path / ".a.jsonl.head").read_bytes())
    with pytest.raises(TrailError):
        AuditTrail(tmp_path / "c.jsonl", [key])  # 잘린 꼬리(머리 파일이 두 행 앞서 있다)
    with pytest.raises(TrailError):
        AuditTrail(tmp_path / "a.jsonl", [TrailKey.generate("T-01")])  # 같은 키 ID 의 다른 키
    new = TrailKey.generate("T-02")
    t2 = AuditTrail(tmp_path / "a.jsonl", [new, key])  # 키를 바꿔도 옛 키 행은 그대로 검증되고 새 행은 새 키 ID
    assert t2.append("audit_view")["kid"] == "T-02" and t2.verify()["ok"]


def test_au01b_trail_breaks_on_write_failure_and_reads_legacy_rows(tmp_path, monkeypatch):
    legacy = tmp_path / "l.jsonl"
    legacy.write_text(json.dumps({"seq": 1, "ts": 1.0, "kind": "suspend", "dest_id": "ext-ai"}) + "\n", encoding="utf-8")
    t = AuditTrail(legacy, [TrailKey.generate("T-01")])
    assert t.legacy_rows()[0]["kind"] == "suspend" and t.stats()["legacy_rows"] == 1
    t.append("approve", proposal_id=1)
    with legacy.open("a", encoding="utf-8") as f:  # 사슬 뒤 평문 행은 받지 않는다
        f.write(json.dumps({"seq": 3, "ts": 2.0, "kind": "suspend"}) + "\n")
    with pytest.raises(TrailError):
        t.reload()

    ok = _trail(tmp_path)
    real_open = Path.open

    def boom(self, mode="r", *a, **kw):
        if self == ok.path and "a" in mode:
            raise OSError("disk full")
        return real_open(self, mode, *a, **kw)

    monkeypatch.setattr(Path, "open", boom)
    with pytest.raises(OSError):
        ok.append("audit_view")
    monkeypatch.setattr(Path, "open", real_open)
    assert ok.broken is not None
    with pytest.raises(TrailError):
        ok.append("audit_view")  # 깨진 뒤에는 쓰지 않는다


@pytest.mark.parametrize("fields", [{"text": "원문"}, {"sub": "user-001"}, {"filters": {"token": "x"}}, {"key": "k"},
                                    {"request_id": "req-1"}, {"nested": [{"password": "p"}]}])
def test_au02_forbidden_fields_are_refused(tmp_path, fields):
    t = _trail(tmp_path)
    with pytest.raises(ValueError):
        t.append("verdict_query", **fields)
    assert t.stats()["rows"] == 0


# AU03 ------------------------------------------------------------------------------------------------------


def _book(w, tmp_path, trail):
    return ApprovalBook(policy=w.policy.current, ring=KeyRing([w.resume_key.verify_key()]), status_path=tmp_path / "policy_status.json",
                        signer=lambda: w.resume_key, trail=trail)


def test_au03_approvals_go_to_the_trail_and_reload(tmp_path):
    w = build_world(status_path=tmp_path / "policy_status.json")
    key = TrailKey.generate("CTL-AUDIT-01")
    trail = AuditTrail(tmp_path / "admin_audit.jsonl", [key])
    book = _book(w, tmp_path, trail)
    admin, admin2, user = Actor("a" * 16, ("n2sf-admin",)), Actor("b" * 16, ("n2sf-admin",)), Actor("c" * 16, ("n2sf-user",))
    book.suspend(admin, "ext-ai")
    pid = book.request_resume(user, "ext-ai", "점검 끝")["proposal_id"]
    with pytest.raises(ApprovalError):
        book.approve(pid, user)
    book.approve(pid, admin2)
    kinds = [r["kind"] for r in trail.rows()]
    assert kinds == ["suspend", "request_resume", "approve"]
    assert trail.rows()[0]["actor_ref"] == "a" * 16 and trail.rows()[2]["actor_ref"] == "b" * 16
    assert trail.rows()[1]["actor_ref"] == "c" * 16 and trail.rows()[0]["policy_version"]
    reopened = _book(w, tmp_path, AuditTrail(tmp_path / "admin_audit.jsonl", [key]))
    assert reopened.proposals[pid]["status"] == book.proposals[pid]["status"] == "approved"
    assert [h["kind"] for h in reopened.history] == kinds
    trail._broken = "시험"  # 사슬이 깨진 상태
    with pytest.raises(ApprovalError) as exc:
        book.suspend(admin, "ext-ai")
    assert exc.value.status == 503


# AU04·AU05 control -----------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def state(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("au") / "state"
    provision(ROOT / "lab" / "datasets", out)
    return out


SUMMARY = {
    "record_version": "3", "records": 3, "since": None, "until": None,
    "location": {"store": "core", "verdicts": VERDICTS_FILE, "grade_history": GRADES_FILE, "segments": []},
    "controls": [
        {"control_id": "IF-14", "count": 2, "by_action": {"BLOCK": 2}, "by_code": {"B-GRD": 2},
         "recent": [{"request_ref": "1" * 64, "ts": 10.0, "action": "BLOCK", "codes": ["B-GRD"], "location": f"{VERDICTS_FILE}@0"}]},
        {"control_id": "부록 1 확인 필요", "count": 1, "by_action": {"BLOCK": 1}, "by_code": {"=cmd|' /C calc'!A0": 1},
         "recent": [{"request_ref": "2" * 64, "ts": 11.0, "action": "BLOCK", "codes": ["B-ERR"], "location": None}]},
        {"control_id": "N2SF-ORG1-2", "count": 1, "by_action": {"PASS": 1}, "by_code": {}, "recent": [], "location": GRADES_FILE},
    ],
}


@pytest.fixture()
def ctl(state, monkeypatch, tmp_path):
    from lab.services import control_app

    monkeypatch.setattr(config, "STATE_DIR", state / "control")
    monkeypatch.setattr(config, "CORE_STATE", str(state / "core"))
    monkeypatch.setattr(config, "POLICY_LIVE_DIR", "")
    monkeypatch.setattr(config, "CONTROL_DATA", str(tmp_path / "control"))
    monkeypatch.setattr(control_app, "_parts", {})
    monkeypatch.setattr(control_app, "_recent_queries", {})
    calls: list[str] = []

    async def fake_arequest(client, method, url, **kw):
        calls.append(url)
        body = json.loads(json.dumps(SUMMARY)) if "/v1/evidence" in url else {"records": [], "count": 0, "record_version": "3"}
        return SimpleNamespace(status_code=200, json=lambda: body, content=json.dumps(body).encode(), headers={"content-type": "application/json"})

    monkeypatch.setattr(control_app.safe_http, "arequest", fake_arequest)
    priv = issuer.load_private(state / "issuer")
    admin = {"authorization": "Bearer " + issuer.mint(priv, "admin-001", ["n2sf-admin"])}
    user = {"authorization": "Bearer " + issuer.mint(priv, "user-001", ["n2sf-user"])}
    return SimpleNamespace(client=TestClient(control_app.app), admin=admin, user=user, calls=calls, trail=lambda: control_app.parts()["trail"])


def test_au04_queries_reads_and_denials_are_recorded(ctl):
    c = ctl.client
    assert c.get("/v1/verdicts", params={"action": "BLOCK"}, headers=ctl.admin).status_code == 200
    assert c.get("/v1/verdicts", params={"action": "BLOCK"}, headers=ctl.admin).status_code == 200  # 1분 안 같은 조회
    assert c.get("/admin/records", params={"action": "PASS"}, headers=ctl.admin).status_code == 200  # 정식 경로
    assert c.get("/v1/verdicts/" + "a" * 64, headers=ctl.admin).status_code == 200
    assert c.get("/v1/verdicts", headers=ctl.user).status_code == 403
    assert c.get("/v1/audit", headers=ctl.user).status_code == 403
    rows = ctl.trail().rows()
    kinds = [r["kind"] for r in rows]
    assert kinds.count("verdict_query") == 2 and kinds.count("verdict_read") == 1 and kinds.count("access_denied") == 2
    assert kinds.count("policy_loaded") == 1  # 운영 중 정책 판 적재(관측), 판이 그대로면 다시 남기지 않는다
    read = [r for r in rows if r["kind"] == "verdict_read"][0]
    assert read["request_ref"] == "a" * 64 and len(read["actor_ref"]) == 16 and read["policy_version"]
    view = c.get("/admin/audit", headers=ctl.admin, params={"limit": 50})
    body = view.json()
    assert view.status_code == 200 and body["trail"]["verify"]["ok"] is True and body["trail"]["kid"] == "CTL-AUDIT-01"
    assert body["rows"][0]["kind"] == "audit_view"  # 최근 것부터
    dumped = json.dumps(body, ensure_ascii=False)
    assert "admin-001" not in dumped and "user-001" not in dumped and "Bearer" not in dumped
    assert c.get("/v1/audit", headers=ctl.admin, params={"limit": 0}).status_code == 400
    assert c.get("/v1/audit", headers=ctl.admin, params={"kind": "x;y"}).status_code == 400


def test_au04b_query_is_refused_when_the_trail_is_broken(ctl):
    assert ctl.client.get("/v1/verdicts", headers=ctl.admin).status_code == 200
    ctl.trail()._broken = "시험"
    n = len(ctl.calls)
    r = ctl.client.get("/v1/verdicts", params={"limit": "5"}, headers=ctl.admin)
    assert r.status_code == 503 and r.json()["error"]["code"] == "audit_trail" and len(ctl.calls) == n  # core 에 묻지 않았다
    assert ctl.client.post("/v1/destinations/ext-ai/suspend", headers=ctl.admin).status_code == 503


def test_au05_evidence_export_json_and_csv(ctl):
    c = ctl.client
    r = c.get("/admin/evidence/export", headers=ctl.admin, params={"format": "json", "recent": 3})
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
    assert r.headers["content-disposition"].startswith('attachment; filename="n2sf-evidence-') and r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["cache-control"] == "no-store" and r.headers["x-n2sf-export-sha256"] == sha256_hex(r.content)
    export = r.json()
    assert schema_errors("evidence_export", export) == []
    digest = export.pop("digest")
    assert digest == sha256_hex(canonical_json(export))
    by_id = {x["control_id"]: x for x in export["controls"]}
    assert by_id["IF-14"]["confirmed"] is True and by_id["IF-14"]["by_action"] == {"BLOCK": 2}
    assert by_id["IF-14"]["recent"][0]["location"] == f"{VERDICTS_FILE}@0"
    assert by_id["부록 1 확인 필요"]["confirmed"] is False and by_id["N2SF-ORG1-2"]["location"] == GRADES_FILE
    assert "recent=3" in ctl.calls[-1] and "/v1/evidence?" in ctl.calls[-1]

    r = c.get("/v1/evidence/export", headers=ctl.admin, params={"format": "csv"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv") and r.headers["content-disposition"].endswith('.csv"')
    rows = list(csv.reader(io.StringIO(r.text)))
    assert rows[0][0] == "control_id" and rows[-1][0] == "# digest"
    tbd = [row for row in rows if row[0] == "부록 1 확인 필요"][0]
    assert tbd[1] == "no" and tbd[7].startswith("'=cmd")  # 수식 주입 막기(CRT-32)
    exports = [x for x in ctl.trail().rows() if x["kind"] == "evidence_export"]
    assert [x["format"] for x in exports] == ["json", "csv"] and exports[0]["file_sha256"] and exports[0]["export_digest"] == digest
    for bad in ({"format": "xml"}, {"recent": "99"}, {"since": "abc"}, {"since": "-5"}):
        assert c.get("/v1/evidence/export", headers=ctl.admin, params=bad).status_code == 400
    assert c.get("/v1/evidence/export", headers=ctl.user).status_code == 403


def test_au05b_csv_cell_neutralizes_formula_prefixes():
    from lab.services.control_app import _cell

    for raw in ("=1+1", "+cmd", "-2", "@SUM(A1)", "\tx", "\rx"):
        assert _cell(raw) == "'" + raw
    assert _cell("IF-14") == "IF-14" and _cell(None) == "" and _cell(3) == "3"


# AU06·AU07 core ---------------------------------------------------------------------------------------------


def test_au06_label_inherits_request_grade_and_history_has_no_original(tmp_path):
    w = build_world(audit_dir=tmp_path / "audit")
    secret = "등급이력표지-5c1e"
    out = asyncio.run(w.pipeline.handle(_body(w, "sess-au06-0001", f"{secret} 요약"), FakeNode(w), w.pipeline.meta()))
    assert out.action == "PASS"
    rec = out.record
    label = rec["response_label"]
    assert rec["record_version"] == "3" and rec["ref_kid"] == "HMAC-01"
    assert label["grade"] == rec["aggregate_grade"] and label["basis"] == "inherit_request" and label["turn_ref"] == rec["cert_hash"]
    assert schema_errors("verdict_record", rec) == []
    history = w.store.rows(GRADES_FILE)
    assert len(history) == 1 and history[0]["event"] == "label" and history[0]["grade"] == label["grade"]
    assert history[0]["request_ref"] == rec["request_ref"] and history[0]["ref_kid"] == "HMAC-01"
    raw = b"".join(p.read_bytes() for p in (tmp_path / "audit").iterdir() if p.is_file())
    assert secret.encode() not in raw and secret not in json.dumps(history, ensure_ascii=False)  # 원문 없음, 저장 시 봉인
    by_id = {c["control_id"]: c for c in w.store.evidence()["controls"]}
    assert by_id["N2SF-ORG1-1"]["count"] == 1 and by_id["N2SF-ORG1-2"]["count"] == 1
    assert by_id["N2SF-ORG1-1"]["recent"][0]["location"].startswith(VERDICTS_FILE + "@")
    w.store.close()
    reopened = VerdictStore(tmp_path / "audit", w.store._key)  # 다시 열어도 등급 이력 건수를 센다
    assert {c["control_id"]: c for c in reopened.evidence()["controls"]}["N2SF-ORG1-2"]["count"] == 1


def test_au06b_downgrade_attempt_is_recorded_and_not_delivered():
    w = build_world()
    session = "sess-au06-0002"
    d = w.pipeline.evaluate(_body(w, session))
    assert d.action == "PASS"
    w.pipeline.core.sessions.advance(session, Grade.S, "b" * 64)
    codes, entry = w.pipeline.core.commit_response(d, "응답")
    assert codes == ["B-ERR"] and entry is None and d.response_label is None
    refused = w.store.rows(GRADES_FILE)[-1]
    assert refused["event"] == "downgrade_refused" and refused["grade"] == "O" and refused["floor_after"] == "S"


def test_au06c_grade_history_write_failure_blocks_delivery(monkeypatch):
    w = build_world()
    d = w.pipeline.evaluate(_body(w, "sess-au06-0003"))

    def fail(row):
        raise OSError("disk")

    monkeypatch.setattr(w.store, "append_grade", fail)
    codes, entry = w.pipeline.core.commit_response(d, "응답")
    assert codes == ["B-ERR"] and entry is None


class Scanner:
    def __init__(self, result=None, error=None):
        self.result, self.error = result, error

    def scan(self, request_ref, response_text):
        if self.error:
            raise self.error
        return self.result


@pytest.mark.parametrize(("scanner", "want"), [
    (None, {"status": "no_result", "source": None, "result_ref": None}),
    (Scanner({"status": "flagged", "source": "cds-av", "result_ref": "ab" * 16}), {"status": "flagged", "source": "cds-av", "result_ref": "ab" * 16}),
    (Scanner(error=RuntimeError("down")), {"status": "no_result", "source": None, "result_ref": None, "detail": "scanner_error"}),
    (Scanner({"status": "virus", "source": "x", "result_ref": None}), {"status": "no_result", "source": None, "result_ref": None, "detail": "scanner_error"}),
])
def test_au07_inbound_scan_slot_records_only(scanner, want):
    w = build_world()
    if scanner is not None:
        w.pipeline.core.inbound = scanner
    out = asyncio.run(w.pipeline.handle(_body(w, "sess-au07-0001"), FakeNode(w), w.pipeline.meta()))
    assert out.action == "PASS" and out.record["inbound_scan"] == want  # 결과가 flagged 여도 판정은 그대로(기록만)
    assert schema_errors("verdict_record", out.record) == []


# AU08 HMAC 키 교체 ------------------------------------------------------------------------------------------


def test_au08_hmac_rotation_records_new_kid_and_matches_old_refs(tmp_path):
    state = tmp_path / "state"
    provision(ROOT / "lab" / "datasets", state)
    keys = state / "core" / "keys"
    old = load_refs(keys / "hmac_key.json")
    assert old.kid == "HMAC-01"
    old_ref = old.request_ref("req-au08-0001")
    out = rotate_hmac.rotate(state)
    assert out["old_kid"] == "HMAC-01" and out["new_kid"] == "HMAC-02" and out["retired"] == 1
    new = load_refs(keys / "hmac_key.json")
    assert new.kid == "HMAC-02" and new.request_ref("req-au08-0001") != old_ref
    found = rotate_hmac.match(state, "request-ref", "req-au08-0001")
    assert found[0] == {"kid": "HMAC-02", "ref": new.request_ref("req-au08-0001"), "active": True}
    assert found[1] == {"kid": "HMAC-01", "ref": old_ref, "active": False}
    if sys.platform != "win32":
        assert (os.stat(keys / "hmac_retired.json").st_mode & 0o777) == 0o600
    trail = open_trail(state / "admin" / "audit" / "admin_audit.jsonl", state / "admin" / "keys" / "audit_hmac.json")
    row = trail.rows(kinds=("hmac_rotate",))[-1]
    assert row["old_kid"] == "HMAC-01" and row["new_kid"] == "HMAC-02" and "key" not in row
    raw = (state / "admin" / "audit" / "admin_audit.jsonl").read_text(encoding="utf-8")
    assert json.loads((keys / "hmac_key.json").read_text(encoding="utf-8"))["key"] not in raw
    assert rotate_hmac.rotate(state)["new_kid"] == "HMAC-03"  # 두 번째 교체
    assert [c["kid"] for c in rotate_hmac.match(state, "request-ref", "x")] == ["HMAC-03", "HMAC-01", "HMAC-02"]
    with pytest.raises(SystemExit):
        rotate_hmac.rotate(state, "HMAC-01")  # 이미 쓴 키 ID
    for comp in ("control", "egress", "pathmon", "terminal"):
        assert not (state / comp / "keys" / "hmac_retired.json").exists()


def test_au08b_pipeline_writes_the_active_kid():
    w = build_world()
    w.pipeline.core.refs = InstitutionRefs(os.urandom(32), "HMAC-07")
    out = asyncio.run(w.pipeline.handle(_body(w, "sess-au08-0002"), FakeNode(w), w.pipeline.meta()))
    assert out.record["ref_kid"] == "HMAC-07"


# AU09 옛 판 기록 ---------------------------------------------------------------------------------------------


def test_au09_store_with_v1_v2_records_still_reads(tmp_path):
    key = StoreKey.generate()
    store = VerdictStore(tmp_path, key)
    w = build_world()
    d = w.pipeline.evaluate(_body(w, "sess-au09-0001"))
    base = w.pipeline.core.build_record(d, "BLOCK", ["B-GRD"], d.stages)
    v2 = {k: v for k, v in base.items() if k not in ("ref_kid", "response_label", "inbound_scan")} | {"record_version": "2", "request_ref": "1" * 64}
    v1 = json.loads(json.dumps({**v2, "record_version": "1", "request_ref": "2" * 64}))
    for c in v1["detail"].get("components", []):
        c.pop("rule_ids", None)
    store.append(v1)
    store.append(v2)
    store.append({**base, "request_ref": "3" * 64})
    store.close()
    again = VerdictStore(tmp_path, key)
    assert [r["record_version"] for r in again.query(limit=10)] == ["3", "2", "1"]
    assert again.get("2" * 64)["record_version"] == "1"
    assert again.evidence()["records"] == 3
