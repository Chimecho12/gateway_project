"""검토 2라운드 판정 경로·보안 보강(r2-dev-b)의 동작을 지키는 시험.

HT01 R1-M10  모든 HTTP 호출은 safe_http(backend/common/http.py)를 거친다(정적 검사)
HT02 R2-M5   본문 상한 413 은 인증보다 먼저, 토큰 없는 큰 본문은 읽지 않는다, 모든 서비스 입구가 같은 상한
HT03 R2-L5   모든 서비스의 자동 문서(/docs, /redoc, /openapi.json)가 꺼져 있다
HT04 R2-M3   모르는 코드는 BLOCK, 사전 밖 송신 코드는 B-ERR, dlp 모순 응답은 B-ERR, 가드 순서와 기동 거부
HT05 R1-M13·R2-M7  판정 기록·확인서·c_salt 저장 시 암호화, 열쇠 없이 읽기 실패, 판 1 평문 읽기, 색인·회전
HT06 R2-L1·R1-L1  재시작 뒤 텔레메트리 서명·반입 nonce·노드 nonce 재전송 거부
HT07 R2-L2   core→egress 봉투 재전송·오래된 봉투 거부
HT08 R2-L3   위임 주장 없이·만료·재사용·다른 열쇠면 거부, core 요청에 관리자 토큰 원본 없음
HT09 R2-L6   PC01 경보는 사용자 참조값별로 창마다 한 번
HT10 R2-M2   큐가 밀려도 D-DRF 1건이 정지를 만든다, 사유별 버림
HT11 R2-M6·R1-L10  세션 하한은 대입, 하한 아래 dlp 응답은 B-ERR, 하한을 내리는 갱신은 B-ERR
HT12 R1-L2   단말 ID 헤더가 토큰 결속 클레임과 다르면 B-AUT
HT13 R1-L9   http JWKS 는 명시 설정과 지문 고정이 있을 때만, 지문 밖 열쇠는 버림
HT14 R2-H1   단말 상태 폴더·terminal 마운트에 발급자 비밀키 없음, 토큰 없는 단말 실행 실패, 새 열쇠 배포 표
HT15 R1-L6·R1-L7  정책 서명 객체의 용도(typ)와 판 이관, 회수당한 잠금의 쓰기 버림
"""
from __future__ import annotations

import ast
import asyncio
import base64
import importlib
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from backend.common import codes as code_table
from backend.common import delegation, xcert
from backend.common import oidc as oidc_mod
from backend.common import telemetry as telemetry_mod
from backend.common.canonical import canonical_json, hmac_hex
from backend.common.filelock import FileLock, LockLost
from backend.common.grade import Grade
from backend.common.oidc import JwksFetcher, jwk_thumbprint
from backend.common.policy import BUNDLE_TYP, STATUS_TYP, PolicyError, append_status, effective_status, load_bundle, read_status, sign_bundle
from backend.common.policy_live import append_status_locked
from backend.common.replay import ReplayLedger, ledger_for
from backend.common.sealed import SealedError, StoreKey
from backend.common.service import MAX_BODY_BYTES, BodyLimit
from backend.common.signing import KeyRing, SigningKey, sign_object, strip_signature
from backend.common.telemetry import SENT_AT_HEADER, SIGNATURE_HEADER, SOURCE_HEADER, EventAuthenticator, TelemetryEmitter, sign
from backend.gateway.core.dlp_client import InProcessDlpClient
from backend.gateway.core.import_judge import NonceLedger
from backend.gateway.core.labels.session import LowerFloor, SessionStore
from backend.gateway.core.pipeline import RequestMeta, SendResult
from backend.gateway.core.records import VerdictStore
from backend.gateway.egress.guard import from_env
from backend.node.precheck import NodePrecheck
from backend.pathmon.monitor import Pathmon
from lab import config
from lab.store import load_ring
from lab.tools import issuer
from lab.tools.provision import KEY_PLACEMENT, provision
from testkit.clients.fake_node import FakeNode
from testkit.clients.manifest_client import ManifestClient
from testkit import devices
from testkit.fixtures import TEST_KEY_CONFIG_SHA256, TEST_TERMINAL_ID, build_world, policy_source
from testkit.scenarios.test_node_hooks import RuntimeSender, send

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def state(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("ht") / "state"
    provision(ROOT / "lab" / "datasets", out)
    return out


def _client(w):
    return ManifestClient(w.catalog, w.documents, w.user_keys["user-001"])


def _body(w, session, text="짧게 요약해 주세요."):
    return _client(w).request("TPL-FREE-01", session).free_text(text).build()


# HT01 safe_http ------------------------------------------------------------------

VERBS = {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream", "send"}


def _direct_http_calls(path: Path) -> list[str]:
    """httpx 모듈 함수 호출, httpx 클라이언트 객체의 요청 메서드 호출, 다른 HTTP 클라이언트 모듈 import 를 찾는다."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    rel = path.relative_to(ROOT).as_posix()
    clients: set[str] = set()
    for node in ast.walk(tree):
        value = None
        targets: list[ast.expr] = []
        if isinstance(node, ast.Assign):
            value, targets = node.value, list(node.targets)
        elif isinstance(node, ast.withitem) and node.optional_vars is not None:
            value, targets = node.context_expr, [node.optional_vars]
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr in ("Client", "AsyncClient") \
                and isinstance(value.func.value, ast.Name) and value.func.value.id == "httpx":
            for t in targets:
                if isinstance(t, ast.Name):
                    clients.add(t.id)
                elif isinstance(t, ast.Attribute):
                    clients.add("." + t.attr)
    found = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.name for a in node.names] + ([node.module] if isinstance(node, ast.ImportFrom) and node.module else [])
            if any(n.split(".")[0] in ("requests", "aiohttp", "urllib3") or n in ("urllib.request", "http.client") for n in names):
                found.append(f"{rel}: 다른 HTTP 클라이언트 import")
            if isinstance(node, ast.ImportFrom) and node.module == "httpx" and any(a.name in VERBS for a in node.names):
                found.append(f"{rel}: from httpx import 요청 함수")
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in VERBS:
            owner = node.func.value
            if isinstance(owner, ast.Name) and (owner.id == "httpx" or owner.id in clients):
                found.append(f"{rel}:{node.lineno}: {owner.id}.{node.func.attr}()")
            if isinstance(owner, ast.Attribute) and "." + owner.attr in clients:
                found.append(f"{rel}:{node.lineno}: .{owner.attr}.{node.func.attr}()")
        if isinstance(node, ast.Attribute) and node.attr == "PyJWKClient":
            found.append(f"{rel}: PyJWKClient(자체 HTTP)")
    return found


def test_ht01_every_http_call_goes_through_safe_http():
    files = [p for d in ("backend", "lab", "scripts") for p in (ROOT / d).rglob("*.py") if p != ROOT / "backend" / "common" / "http.py"]
    assert len(files) > 100
    found = [f for p in files for f in _direct_http_calls(p)]
    assert found == []


def test_ht01b_detector_catches_direct_calls(tmp_path, monkeypatch):
    bad = tmp_path / "bad.py"
    bad.write_text("import httpx\nhttpx.get('http://x')\nwith httpx.Client() as c:\n    c.post('http://x')\n"
                   "class A:\n    def __init__(self):\n        self.cl = httpx.Client()\n    def f(self):\n        return self.cl.request('GET', 'u')\n"
                   "import urllib.request\n", encoding="utf-8")
    ok = tmp_path / "ok.py"
    ok.write_text("import httpx\nfrom backend.common import http as safe_http\nwith httpx.Client() as c:\n    safe_http.request(c, 'GET', 'u')\n",
                  encoding="utf-8")
    monkeypatch.setattr(sys.modules[__name__], "ROOT", tmp_path)
    assert len(_direct_http_calls(bad)) == 4
    assert _direct_http_calls(ok) == []


# HT02 본문 상한 --------------------------------------------------------------------


async def _asgi(app, method: str, path: str, headers: list[tuple[bytes, bytes]], chunks: list[bytes]):
    """ASGI 로 직접 부르고, 앱이 받아 간 본문 조각 수를 센다."""
    pulled = 0
    sent: list[dict] = []

    async def receive():
        nonlocal pulled
        if pulled < len(chunks):
            pulled += 1
            return {"type": "http.request", "body": chunks[pulled - 1], "more_body": pulled < len(chunks)}
        return {"type": "http.disconnect"}

    async def send_(message):
        sent.append(message)

    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "http", "path": path,
             "raw_path": path.encode(), "query_string": b"", "root_path": "", "headers": headers, "client": ("127.0.0.1", 5000),
             "server": ("testserver", 80)}
    await app(scope, receive, send_)
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    return status, pulled, b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")


def test_ht02_core_cuts_big_body_before_auth_and_never_reads_tokenless_body(state, tmp_path, monkeypatch):
    from lab.services import core_app

    monkeypatch.setattr(config, "STATE_DIR", state / "core")
    monkeypatch.setattr(config, "AUDIT_DIR", tmp_path / "audit")
    monkeypatch.setattr(config, "TERMINALS_DIR", str(tmp_path / "terminals"))
    devices.allow(state, tmp_path / "terminals")
    app = devices.with_client_cert(core_app.app, devices.device_pem(state))  # 단말 인증서(mTLS) 수신과 같은 범위
    chunk = b"x" * (64 * 1024)
    big = [chunk] * 32  # 2MiB, Content-Length 없음(스트림)
    token = issuer.mint(issuer.load_private(state / "issuer"), "user-001", extra={"n2sf_tid": "TERM-LAB-001"})
    auth = [(b"authorization", f"Bearer {token}".encode()), (b"x-n2sf-terminal-id", b"TERM-LAB-001")]
    with TestClient(core_app.app):
        # 1) Content-Length 가 상한을 넘으면 인증·본문 읽기 전에 413
        status, pulled, _ = asyncio.run(_asgi(app, "POST", "/v1/chat/completions",
                                              [(b"content-length", str(MAX_BODY_BYTES + 1).encode()), (b"content-type", b"application/json")], big))
        assert status == 413 and pulled == 0
        # 2) 토큰 없는 큰 스트림: 인증이 먼저라 본문을 한 조각도 읽지 않고 B-AUT
        status, pulled, body = asyncio.run(_asgi(app, "POST", "/v1/chat/completions", [(b"content-type", b"application/json")], big))
        assert status == 403 and pulled == 0 and json.loads(body)["n2sf"]["codes"] == ["B-AUT"]
        # 2b) 토큰이 맞아도 단말 인증서가 없으면(평문 수신) 본문을 읽지 않고 B-AUT(FR-GW-02)
        status, pulled, body = asyncio.run(_asgi(core_app.app, "POST", "/v1/chat/completions", [(b"content-type", b"application/json"), *auth], big))
        assert status == 403 and pulled == 0 and json.loads(body)["n2sf"]["codes"] == ["B-AUT"]
        # 3) 토큰이 맞아도 스트림이 상한을 넘는 순간 413(상한 근처까지만 읽음)
        status, pulled, _ = asyncio.run(_asgi(app, "POST", "/v1/chat/completions", [(b"content-type", b"application/json"), *auth], big))
        assert status == 413 and pulled <= MAX_BODY_BYTES // len(chunk) + 1


SERVICE_POSTS = {
    "lab.services.core_app": "/v1/chat/completions",
    "lab.services.egress_app": "/send",
    "lab.services.dlp_app": "/v1/dlp/judge",
    "lab.services.control_app": "/v1/observations",
    "lab.services.pathmon_app": "/v1/events",
    "lab.services.relay_app": "/",
    "lab.services.node_app": "/",
    "lab.terminal.termui": "/api/ask",  # 업무 단말 화면(시연)
}


@pytest.mark.parametrize("module", sorted(SERVICE_POSTS))
def test_ht02b_every_service_entry_uses_the_shared_body_limit(module):
    app = importlib.import_module(module).app
    assert any(m.cls is BodyLimit for m in app.user_middleware), module
    headers = [(b"host", b"127.0.0.1"), (b"content-length", str(MAX_BODY_BYTES + 1).encode())]
    status, pulled, _ = asyncio.run(_asgi(app, "POST", SERVICE_POSTS[module], headers, [b"{}"]))
    assert status == 413 and pulled == 0


# HT03 자동 문서 끔 -----------------------------------------------------------------

APP_MODULES = [*SERVICE_POSTS, "backend.node.serving.app"]


def _app_of(module: str):
    if module == "backend.node.serving.app":
        from backend.node.serving.app import create_app
        from backend.node.serving.engine import MockEngine

        return create_app(MockEngine(ROOT / "lab" / "models" / "mock-llm-1.weights.json"))
    return importlib.import_module(module).app


@pytest.mark.parametrize("module", APP_MODULES)
def test_ht03_auto_docs_are_disabled_everywhere(module):
    app = _app_of(module)
    assert app.docs_url is None and app.redoc_url is None and app.openapi_url is None
    client = TestClient(app, base_url="http://127.0.0.1")  # 수명 주기(상태 적재)를 돌리지 않는다
    for path in ("/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"):
        assert client.get(path).status_code == 404, (module, path)


def test_ht03b_every_fastapi_app_is_built_with_make_app():
    found = []
    for p in [*(ROOT / "lab").rglob("*.py"), *(ROOT / "backend").rglob("*.py")]:
        for node in ast.walk(ast.parse(p.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "FastAPI":
                found.append(p.relative_to(ROOT).as_posix())
    assert found == ["backend/common/service.py"]


# HT04 닫히는 판정 ------------------------------------------------------------------


def test_ht04_unknown_codes_block_and_transport_codes_are_a_closed_set():
    assert code_table.action_of(["PASS"]) == "PASS" and code_table.action_of([]) == "PASS"
    assert code_table.action_of(["Z-NEW"]) == "BLOCK"
    assert code_table.action_of(["I-UPG", "Z-NEW"]) == "BLOCK"
    known = {c["code"] for c in code_table.dictionary()["codes"]}
    assert code_table.TRANSPORT_CODES <= known and code_table.REMOTE_ERROR_CODES <= known
    for c in code_table.TRANSPORT_CODES | code_table.REMOTE_ERROR_CODES:
        assert code_table.action_of([c]) == "BLOCK", c


class _Sender:
    def __init__(self, result: SendResult) -> None:
        self.result = result

    async def __call__(self, dest, envelope, path_mode):
        return self.result


@pytest.mark.parametrize("result", [
    SendResult(0, None, "X-NEW", "relay-test-1", "none"),      # 사전에 없는 송신 코드
    SendResult(0, None, "D-DRF", "relay-test-1", "none"),      # 사전에는 있지만 송신 코드가 아님
    SendResult(403, {"error": {"code": "N-NEW"}}, None, "relay-test-1", "json"),  # 노드가 준 모르는 오류 코드
    SendResult(403, {"error": {"code": "PASS"}}, None, "relay-test-1", "json"),
])
def test_ht04b_send_results_outside_the_dictionary_close_with_b_err(result):
    w = build_world()
    out = asyncio.run(w.pipeline.handle(_body(w, "sess-ht04-0001"), _Sender(result)))
    assert out.action == "BLOCK" and out.codes == ["B-ERR"] and out.content is None


def test_ht04c_dlp_pass_above_destination_ceiling_is_a_contradiction():
    base = build_world()

    def lying(req):
        resp = base.dlp.judge(req)
        return {**resp, "aggregate_grade": "S"} if resp["verdict"] == "PASS" else resp

    w = build_world(dlp=InProcessDlpClient(lying))
    d = w.pipeline.evaluate(_body(w, "sess-ht04-0002"))
    assert d.action == "BLOCK" and d.codes == ["B-ERR"]
    assert any("모순" in (s.note or "") for s in d.stages)


def test_ht04d_guard_keeps_path_first_idn_last_and_refuses_bad_settings():
    assert from_env("path").names == ["path", "key", "idn"]  # D1: 키 핀 검사도 늘 켜짐(FR-ENC-05)
    assert from_env("idn,key,path").names == ["path", "key", "idn"]
    assert from_env("key").names == ["path", "key", "idn"]
    for bad in ("", " , ", "path,bogus", "PATH"):
        with pytest.raises(ValueError):
            from_env(bad)
    env = {**os.environ, "N2SF_GUARD_CHECKS": "path,nosuch", "PYTHONIOENCODING": "utf-8"}
    r = subprocess.run([sys.executable, "-c", "import lab.services.egress_app"], cwd=ROOT, env=env, capture_output=True, timeout=60)
    assert r.returncode != 0 and b"nosuch" in r.stderr
    env["N2SF_GUARD_CHECKS"] = ""
    r = subprocess.run([sys.executable, "-c", "import lab.services.egress_app"], cwd=ROOT, env=env, capture_output=True, timeout=60)
    assert r.returncode != 0


# HT05 저장 시 암호화 ---------------------------------------------------------------


def _world_with_records(tmp_path):
    w = build_world(audit_dir=tmp_path)
    c = _client(w)
    secret = "보관 시험 문구-ZK4"
    outs = [asyncio.run(w.pipeline.handle(c.request("TPL-FREE-01", f"sess-ht05-000{i}").free_text(f"{secret} {i}").build(), FakeNode(w)))
            for i in range(3)]
    assert [o.action for o in outs] == ["PASS"] * 3
    return w, outs, secret


def test_ht05_store_files_hold_no_plaintext_and_need_the_key(tmp_path):
    w, outs, secret = _world_with_records(tmp_path)
    key = w.store._key
    refs = [o.record["request_ref"] for o in outs]
    cert_hashes = [o.decision.certificate.cert_hash for o in outs]
    c_salts = [o.decision.certificate.c_salt_hex for o in outs]
    raw = "".join((tmp_path / n).read_text(encoding="utf-8") for n in ("audit.jsonl", "certificates.jsonl", "commitment_salts.jsonl"))
    for needle in [secret, "user-001", TEST_TERMINAL_ID, *refs, *cert_hashes, *c_salts, "PASS", "ext-ai"]:
        assert needle not in raw, needle
    for line in raw.splitlines():
        row = json.loads(line)
        assert set(row) == {"store_version", "kid", "n", "c", "seq", "prev"} and row["store_version"] == "3"
    # 열쇠가 있으면 다시 열어 색인한다
    w.store.close()
    with VerdictStore(tmp_path, key) as again:
        assert again.get(refs[0])["request_ref"] == refs[0] and len(again.query(limit=10)) == 3
    # 열쇠가 없거나 다르면 열지 못한다(기동하지 않는다)
    with pytest.raises(ValueError):
        VerdictStore(tmp_path, None)
    with pytest.raises(SealedError):
        VerdictStore(tmp_path, StoreKey.generate())
    with pytest.raises(SealedError):
        VerdictStore(tmp_path, StoreKey(key.kid, secrets.token_bytes(32)))


@pytest.mark.parametrize("legacy_version", ["1", "2"])
def test_ht05b_legacy_rows_stay_readable_and_new_rows_are_chained(tmp_path, legacy_version):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    w, outs, _ = _world_with_records(tmp_path / "src")
    record = outs[0].record
    key = StoreKey.generate()
    row = record
    if legacy_version == "2":
        nonce = secrets.token_bytes(12)
        ciphertext = AESGCM(key.key).encrypt(nonce, json.dumps(record).encode(), f"n2sf-store:2:verdict:{key.kid}".encode())
        row = {"store_version": "2", "kid": key.kid, "n": base64.b64encode(nonce).decode(), "c": base64.b64encode(ciphertext).decode()}
    legacy = tmp_path / "legacy"
    legacy.mkdir()
    (legacy / "audit.jsonl").write_bytes((json.dumps(row, ensure_ascii=False) + "\n").encode())
    store = VerdictStore(legacy, key)
    assert store.get(record["request_ref"]) == record
    store.append(outs[1].record)
    lines = (legacy / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    assert json.loads(lines[0]) == row and json.loads(lines[1])["store_version"] == "3"
    store.close()
    with VerdictStore(legacy, key) as reopened:
        assert [r["request_ref"] for r in reopened.query(limit=5)] == [outs[1].record["request_ref"], record["request_ref"]]


def test_ht05c_index_reads_only_picked_lines_and_rotates_by_size(tmp_path, monkeypatch):
    import backend.gateway.core.records as records_mod

    w, outs, _ = _world_with_records(tmp_path / "src")
    key = StoreKey.generate()
    store = VerdictStore(tmp_path / "rot", key, rotate_bytes=1)
    for o in outs:
        store.append(o.record)
    segs = sorted(p.name for p in (tmp_path / "rot").iterdir() if p.name.startswith("audit"))
    assert len(segs) == 3 and segs[-1] == "audit.jsonl" and all(n.startswith("audit-0000") for n in segs[:2])
    opened = []
    real_open = records_mod.open_row
    monkeypatch.setattr(records_mod, "open_row", lambda *a: opened.append(1) or real_open(*a))
    assert store.query(limit=1)[0]["request_ref"] == outs[-1].record["request_ref"] and len(opened) == 1
    assert store.get(outs[0].record["request_ref"])["request_ref"] == outs[0].record["request_ref"] and len(opened) == 2
    store.close()
    with VerdictStore(tmp_path / "rot", key, rotate_bytes=1) as reopened:
        assert reopened.stats()["indexed"] == 3 and reopened.stats()["segments"] == 3


def test_ht05d_truncated_or_tampered_line_refuses(tmp_path):
    w, outs, _ = _world_with_records(tmp_path)
    key = w.store._key
    w.store.close()
    path = tmp_path / "audit.jsonl"
    path.write_text(path.read_text(encoding="utf-8") + '{"store_version":"2","kid":', encoding="utf-8")
    with pytest.raises(SealedError):
        VerdictStore(tmp_path, key)
    lines = path.read_text(encoding="utf-8").splitlines()
    row = json.loads(lines[0])
    ct = bytearray(base64.b64decode(row["c"]))
    ct[0] ^= 1
    row["c"] = base64.b64encode(bytes(ct)).decode()
    path.write_text("\n".join([json.dumps(row), *lines[1:3]]) + "\n", encoding="utf-8")
    with pytest.raises(SealedError):
        VerdictStore(tmp_path, key)


def test_ht05f_interrupted_checkpoint_recovers_and_write_latch_clears(tmp_path, monkeypatch):
    from backend.gateway.core import records
    from lab.services import core_app

    w, outs, _ = _world_with_records(tmp_path / "src")
    directory = tmp_path / "interrupted"
    key = StoreKey.generate()
    interval = 2
    now = 10
    monkeypatch.setattr(records, "time", SimpleNamespace(monotonic=lambda: now))
    store = VerdictStore(directory, key, rotate_bytes=1, recheck_seconds=interval)
    monkeypatch.setattr(core_app, "runtime", SimpleNamespace(policy=w.policy, registry=w.registry, store=store,
                        telemetry=w.pipeline.core.telemetry, pipeline=w.pipeline.core))
    client = TestClient(core_app.app)
    assert client.get("/healthz").json()["ok"]
    real_write = records.atomic_write

    def interrupted(path, data, **kwargs):
        if json.loads(data)["seq"] == 2:
            raise OSError("checkpoint unavailable")
        real_write(path, data, **kwargs)

    store.append(outs[0].record)
    with monkeypatch.context() as patch:
        patch.setattr(records, "atomic_write", interrupted)
        with pytest.raises(OSError):
            store.append(outs[1].record)
    path = directory / "audit.jsonl"
    data = path.read_bytes()
    assert store.stats()["write_failed"]
    health = client.get("/healthz").json()
    assert health["ok"] is False and health["store"]["write_failed"] is True
    assert key.kid not in json.dumps(health)
    snapshot = tmp_path / "snapshot"
    shutil.copytree(directory, snapshot, ignore=shutil.ignore_patterns(".verdict-store.lock"))
    with VerdictStore(snapshot, key, rotate_bytes=1) as restarted:
        assert (snapshot / path.name).read_bytes() == data
        assert restarted.query() == [outs[1].record, outs[0].record]
    checkpoint = directory / ".audit.jsonl.head"
    marker = checkpoint.read_bytes()
    now += interval
    assert client.get("/healthz").json()["ok"] is False
    assert checkpoint.read_bytes() == marker and path.read_bytes() == data
    reloads = []

    def fail_reload(name, *, recover):
        assert recover is True
        reloads.append(name)
        raise SealedError("checkpoint not yet recoverable")

    with monkeypatch.context() as patch:
        patch.setattr(store, "_reload", fail_reload)
        with pytest.raises(SealedError, match="재검증 대기"):
            store.append(outs[2].record)
        assert reloads == []
        now += interval
        with pytest.raises(SealedError, match="not yet recoverable"):
            store.append(outs[2].record)
        with pytest.raises(SealedError, match="재검증 대기"):
            store.append(outs[2].record)
        assert reloads == ["audit.jsonl"]
    now += interval
    store.append(outs[2].record)
    assert not store.stats()["write_failed"]
    assert client.get("/healthz").json()["ok"] is True
    expected = [o.record for o in reversed(outs)]
    assert store.query() == expected
    store.close()
    with VerdictStore(directory, key) as reopened:
        assert reopened.query() == expected


def test_ht05_health_rechecks_a_clean_chain_without_writing(tmp_path, monkeypatch):
    from backend.gateway.core import records
    from lab.services import core_app

    w, outs, _ = _world_with_records(tmp_path)
    store = w.store
    now = 10
    monkeypatch.setattr(records, "time", SimpleNamespace(monotonic=lambda: now))
    monkeypatch.setattr(core_app, "runtime", SimpleNamespace(policy=w.policy, registry=w.registry, store=store,
                        telemetry=w.pipeline.core.telemetry, pipeline=w.pipeline.core))

    def fail_rotate(_name):
        raise OSError("write unavailable")

    def audit_files():
        return {p.name: p.read_bytes() for p in tmp_path.iterdir() if p.is_file()}

    original = audit_files()
    real_reload = store._reload
    reloads = []

    def observe_reload(name, *, recover):
        reloads.append((name, recover))
        real_reload(name, recover=recover)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(store, "_rotate_if_needed", fail_rotate)
            with pytest.raises(OSError):
                store.append(outs[0].record)
        monkeypatch.setattr(store, "_reload", observe_reload)
        client = TestClient(core_app.app)
        now += store._recheck_seconds / 2
        assert client.get("/healthz").json()["ok"] is False
        with pytest.raises(SealedError, match="재검증 대기"):
            store.append(outs[0].record)
        assert reloads == []
        now += store._recheck_seconds / 2
        health = client.get("/healthz").json()
        assert health["ok"] is True and health["store"]["write_failed"] is False
        assert client.get("/healthz").json()["ok"] is True
        assert reloads == [("audit.jsonl", False)]
        assert audit_files() == original
        store.append(outs[0].record)
        assert store.query()[0] == outs[0].record
    finally:
        store.close()


def test_ht05g_offline_repair_cuts_only_incomplete_active_tail(tmp_path):
    from backend.gateway.core.records import VerdictStoreLockError

    w, _, _ = _world_with_records(tmp_path / "store")
    directory = tmp_path / "store"
    key_file = tmp_path / "key.json"
    key_file.write_text(json.dumps(w.store._key.to_record()), encoding="utf-8")
    audit = directory / "audit.jsonl"
    original = audit.read_bytes()
    checkpoint = directory / ".audit.jsonl.head"
    marker = checkpoint.read_bytes()
    expected = w.store.query()
    command = [sys.executable, "-m", "backend.gateway.core.repair_records", str(directory), str(key_file)]
    suffix = b'{"store_version":"3",'
    audit.write_bytes(original + suffix)
    with pytest.raises(VerdictStoreLockError, match="사용 중"):
        VerdictStore(directory, w.store._key)
    denied = subprocess.run(command, capture_output=True, env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    assert denied.returncode == 1 and "봉인 저장소가 사용 중" in denied.stderr.decode("utf-8")
    assert audit.read_bytes() == original + suffix and checkpoint.read_bytes() == marker
    w.store.close()
    with pytest.raises(SealedError):
        VerdictStore(directory, w.store._key)
    certs = directory / "certificates.jsonl"
    saved = certs.read_bytes()
    certs.write_bytes(b"".join(saved.splitlines(keepends=True)[1:]))
    assert subprocess.run(command, capture_output=True).returncode == 1
    assert audit.read_bytes() == original + suffix
    certs.write_bytes(saved)
    assert subprocess.run(command, capture_output=True).returncode == 0
    assert audit.read_bytes() == original and checkpoint.read_bytes() == marker
    with VerdictStore(directory, w.store._key) as reopened:
        assert reopened.query() == expected
    audit.write_bytes(original.rstrip(b"\n"))
    assert subprocess.run(command, capture_output=True).returncode == 1


def test_ht05h_refuses_more_than_one_unmarked_row(tmp_path):
    w, outs, _ = _world_with_records(tmp_path / "src")
    directory = tmp_path / "store"
    store = VerdictStore(directory, w.store._key)
    store.append(outs[0].record)
    path = directory / ".audit.jsonl.head"
    old_marker = path.read_bytes()
    for out in outs[1:]:
        store.append(out.record)
    store.close()
    path.write_bytes(old_marker)
    with pytest.raises(SealedError):
        VerdictStore(directory, w.store._key)


@pytest.mark.parametrize("order", [(0, 2), (1, 0, 2), (0, 1), ()])
def test_ht05e_detects_removed_or_reordered_rows(tmp_path, order):
    w, _, _ = _world_with_records(tmp_path)
    w.store.close()
    path = tmp_path / "certificates.jsonl"
    rows = path.read_bytes().splitlines(keepends=True)
    path.write_bytes(b"".join(rows[i] for i in order))
    with pytest.raises(SealedError):
        VerdictStore(tmp_path, w.store._key)


def test_ht05i_closed_store_releases_lock_and_cannot_write(tmp_path):
    from backend.gateway.core.records import VerdictStoreLockError

    key = StoreKey.generate()
    with VerdictStore(tmp_path, key) as first:
        with pytest.raises(VerdictStoreLockError, match="사용 중"):
            VerdictStore(tmp_path, key, repair_tail=True)
    with VerdictStore(tmp_path, key):
        with pytest.raises(SealedError, match="닫혀 있다"):
            first.store_certificate({})


def test_ht05j_process_kill_releases_repair_lock(tmp_path):
    from backend.gateway.core.records import VerdictStoreLockError

    ready = tmp_path / "ready"
    holder = """
import sys
import time
from pathlib import Path
from backend.common.sealed import StoreKey
from backend.gateway.core.records import VerdictStore

directory, ready = map(Path, sys.argv[1:])
with VerdictStore(directory, StoreKey.generate(), repair_tail=True):
    ready.touch()
    time.sleep(60)
"""
    child = subprocess.Popen([sys.executable, "-c", holder, str(tmp_path), str(ready)])
    key = StoreKey.generate()
    try:
        deadline = time.monotonic() + 15
        while not ready.exists() and child.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        assert ready.is_file(), "child did not acquire the store lock"
        with pytest.raises(VerdictStoreLockError, match="사용 중"):
            VerdictStore(tmp_path, key)
    finally:
        child.kill()
        child.wait(timeout=10)
    # Windows는 프로세스 종료 통지 뒤 잠긴 파일 범위를 정리할 수 있다.
    deadline = time.monotonic() + 5
    while True:
        try:
            with VerdictStore(tmp_path, key) as reopened:
                assert reopened.query() == []
            break
        except VerdictStoreLockError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.02)


def test_ht05k_refuses_other_lock_platform_and_reopens_after_moving_marker(tmp_path, monkeypatch, capsys):
    from backend.gateway.core import records, repair_records

    directory = tmp_path / "audit"
    w, _, _ = _world_with_records(directory)
    key = w.store._key
    expected = w.store.query()
    w.store.close()
    backup = tmp_path / "backup"
    shutil.copytree(directory, backup, ignore=shutil.ignore_patterns(".verdict-store.lock"))
    lock_dir = directory / ".verdict-store.lock"
    own_marker, = lock_dir.iterdir()
    other = own_marker.with_name("posix" if os.name == "nt" else "windows")
    own_marker.rename(other)

    def no_retry(_seconds):
        pytest.fail("잠금 환경 불일치를 재시도했다")

    monkeypatch.setattr(records, "time", SimpleNamespace(monotonic=time.monotonic, sleep=no_retry))
    hint = ("core를 끄고 감사 폴더를 백업한 뒤 .verdict-store.lock 폴더를 옮기고(삭제하지 않는다) "
            "core와 같은 환경에서 다시 연다")
    with pytest.raises(records.VerdictStoreLockError) as denied:
        VerdictStore(directory, key, lock_wait_seconds=5)
    assert hint in str(denied.value)
    key_file = tmp_path / "key.json"
    key_file.write_text(json.dumps(key.to_record()), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["repair_records", str(directory), str(key_file)])
    with pytest.raises(SystemExit) as repair:
        repair_records.main()
    assert repair.value.code == 1 and f"복구 거부: 봉인 저장소의 잠금 환경이 다르다. {hint}" in capsys.readouterr().err
    moved = lock_dir.rename(tmp_path / "previous-lock")
    with VerdictStore(directory, key) as reopened:
        assert reopened.query() == expected
    assert (moved / other.name).exists() and own_marker.exists()
    assert all((directory / file.name).read_bytes() == file.read_bytes() for file in backup.iterdir())


def test_ht05_core_waits_for_busy_lock_and_repair_refuses_immediately(tmp_path, monkeypatch, capsys):
    from backend.gateway.core import records, repair_records
    from lab.services import core_app

    state = tmp_path / "state"
    provision(ROOT / "lab" / "datasets", state)
    audit = tmp_path / "audit"
    audit.mkdir()
    ready = tmp_path / "ready"
    release = tmp_path / "release"
    holder = """
import sys
import time
from pathlib import Path
from backend.common.filelock import close_exclusive_directory_lock, open_exclusive_directory_lock

audit, ready, release = map(Path, sys.argv[1:])
handle = open_exclusive_directory_lock(audit / '.verdict-store.lock')
try:
    ready.touch()
    while not release.exists():
        time.sleep(0.02)
    time.sleep(1)
finally:
    close_exclusive_directory_lock(handle)
"""
    child = subprocess.Popen([sys.executable, "-c", holder, str(audit), str(ready), str(release)])
    monkeypatch.setattr(config, "STATE_DIR", state / "core")
    monkeypatch.setattr(config, "AUDIT_DIR", audit)
    monkeypatch.setattr(config, "STORE_LOCK_WAIT_SECONDS", "0.2")
    try:
        deadline = time.monotonic() + 15
        while not ready.exists() and child.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        assert ready.is_file(), "child did not acquire the store lock"
        started = time.monotonic()
        with pytest.raises(records.VerdictStoreLockError, match="사용 중"), TestClient(core_app.app):
            pytest.fail("core가 사용 중인 저장소를 열었다")
        assert time.monotonic() - started >= 0.2 and child.poll() is None

        def no_retry(_seconds):
            pytest.fail("복구 도구가 사용 중인 잠금을 재시도했다")

        with monkeypatch.context() as patch:
            patch.setattr(records, "time", SimpleNamespace(monotonic=time.monotonic, sleep=no_retry))
            patch.setattr(sys, "argv", ["repair_records", str(audit), str(state / "core" / "keys" / "store_key.json")])
            with pytest.raises(SystemExit) as repair:
                repair_records.main()
        assert repair.value.code == 1 and "복구 거부: 봉인 저장소가 사용 중이다" in capsys.readouterr().err

        real_open = records.open_exclusive_directory_lock

        def release_after_contention(lock_dir):
            try:
                return real_open(lock_dir)
            except records.FileLockBusy:
                release.touch()
                raise

        monkeypatch.setattr(config, "STORE_LOCK_WAIT_SECONDS", "5")
        monkeypatch.setattr(records, "open_exclusive_directory_lock", release_after_contention)
        with TestClient(core_app.app) as client:
            assert client.get("/healthz").json()["ok"] is True
        assert release.exists() and child.wait(timeout=10) == 0
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=10)


# HT06 재시작 뒤 재전송 -------------------------------------------------------------


def test_ht06_file_ledgers_survive_restart(tmp_path):
    now = time.time()
    path = tmp_path / "replay-x.jsonl"
    first = ReplayLedger(path)
    assert first.consume("n-1", at=now, expires_at=now + 60)
    assert not first.consume("n-1", at=now, expires_at=now + 60)
    restarted = ReplayLedger(path)
    assert "n-1" in restarted and not restarted.consume("n-1", at=now, expires_at=now + 60)
    assert restarted.consume("n-2", at=now, expires_at=now + 60)
    expired = ReplayLedger(path, clock=lambda: now + 120)
    assert "n-1" not in expired  # 만료가 지난 값은 신선도 검사가 맡는다


def test_ht06b_restart_fence_refuses_values_from_before_start():
    started = time.time()
    fence = ledger_for(None, "x", clock=lambda: started)
    assert fence.stats()["fence"] and not fence.consume("old", at=started - 5, expires_at=started + 60)
    assert fence.consume("new", at=started + 1, expires_at=started + 60)
    slack = ledger_for(None, "y", clock=lambda: started, fence_slack=xcert.TIME_QUANTUM)  # 확인서 시각은 10초 단위로 내림
    assert slack.consume("cert", at=xcert.quantize(started), expires_at=started + 60)
    assert not slack.consume("older", at=started - 30, expires_at=started + 60)


def test_ht06c_telemetry_signature_replay_is_refused_after_restart(tmp_path):
    key = secrets.token_bytes(32)
    event = TelemetryEmitter(None, "core").emit("import", "block", codes=["D-DRF"], dest_id="ext-ai")
    raw = canonical_json(event)
    sent = str(int(time.time()))
    sig = sign(key, raw, sent)
    path = tmp_path / "replay-telemetry.jsonl"
    assert EventAuthenticator({"core": key}, ReplayLedger(path)).verify("core", sig, raw, sent) is not None
    restarted = EventAuthenticator({"core": key}, ReplayLedger(path))
    assert restarted.verify("core", sig, raw, sent) is None and restarted.stats()["rejected_by_reason"]["replay"] == 1
    fenced = EventAuthenticator({"core": key}, ledger_for(None, "telemetry", clock=lambda: float(sent) + 5))
    assert fenced.verify("core", sig, raw, sent) is None  # 파일이 없어도 기동 전 전송 시각이면 거부


def test_ht06d_import_and_node_nonces_are_refused_after_restart(tmp_path):
    w = build_world()
    d = w.pipeline.evaluate(_body(w, "sess-ht06-0001"))
    assert d.action == "PASS"
    x = w.pipeline.core.issuer.for_external_node(d.certificate)

    def clock() -> float:
        return w.clock[0]

    path = tmp_path / "replay-node.jsonl"
    node = NodePrecheck("node-01", Grade.O, w.boundary_ring, clock, external=True, ledger=ReplayLedger(path, clock=clock))
    assert node.check(x, None, d.outbound_body).ok
    again = NodePrecheck("node-01", Grade.O, w.boundary_ring, clock, external=True, ledger=ReplayLedger(path, clock=clock))
    assert again.check(x, None, d.outbound_body).code == "N-RPL"

    ipath = tmp_path / "replay-import.jsonl"
    nonce, deadline = secrets.token_hex(16), int(w.clock[0]) + 120
    assert NonceLedger(clock, ReplayLedger(ipath, clock=clock)).consume(nonce, deadline, w.clock[0])
    assert not NonceLedger(clock, ReplayLedger(ipath, clock=clock)).consume(nonce, deadline, w.clock[0])


# HT07 봉투 ------------------------------------------------------------------------


def test_ht07_envelope_replay_stale_and_tampering_are_refused(monkeypatch):
    from lab.services import core_app, egress_app

    key = secrets.token_bytes(32)
    monkeypatch.setattr(egress_app, "_parts", {"core_key": key, "envelopes": ReplayLedger(), "key_config_sha256": TEST_KEY_CONFIG_SHA256})
    base = {"certificate": None, "salt": None, "body": {"messages": []}, "certificate_profile": "external"}

    def env(outbound):
        return egress_app.Envelope(**outbound)

    out, sig = core_app.sign_envelope(key, base, "ext-ai", "ohttp")
    assert {"sent_at", "envelope_nonce"} <= set(out) and len(out["envelope_nonce"]) == 32
    assert egress_app.envelope_ok(env(out), sig)
    assert not egress_app.envelope_ok(env(out), sig)  # 같은 봉투 재전송
    old, old_sig = core_app.sign_envelope(key, base, "ext-ai", "ohttp", now=time.time() - config.ENVELOPE_WINDOW - 5)
    assert not egress_app.envelope_ok(env(old), old_sig)  # 오래된 봉투
    fresh, fresh_sig = core_app.sign_envelope(key, base, "ext-ai", "ohttp")
    assert not egress_app.envelope_ok(env({**fresh, "sent_at": fresh["sent_at"] + 1}), fresh_sig)  # 시각 변조
    legacy = {k: v for k, v in fresh.items() if k not in ("sent_at", "envelope_nonce")}
    assert not egress_app.envelope_ok(env(legacy), hmac_hex(key, canonical_json(legacy)))  # 시각·nonce 없는 봉투
    sent = []

    async def fake_send(e, pol):
        sent.append(e)
        return {"status": 200, "payload": None, "transport_code": None, "relay_id": "relay-test-1", "resp_kind": "ohttp"}

    monkeypatch.setattr(egress_app, "_send", fake_send)
    monkeypatch.setattr(egress_app, "policy", lambda: None)
    monkeypatch.setattr(egress_app, "_emit", lambda *a, **k: None)
    client = TestClient(egress_app.app)
    new, new_sig = core_app.sign_envelope(key, base, "ext-ai", "ohttp")
    headers = {config.EGRESS_SIGNATURE_HEADER: new_sig}
    assert client.post("/send", json=new, headers=headers).json()["transport_code"] is None
    assert client.post("/send", json=new, headers=headers).json()["transport_code"] == "B-PTH"
    assert len(sent) == 1


# HT08 위임 주장 --------------------------------------------------------------------


def test_ht08_delegation_assertion_is_short_lived_single_use_and_key_bound():
    key = SigningKey.generate(delegation.KEY_ID)
    verifier = delegation.DelegationVerifier(KeyRing([key.verify_key()]), ReplayLedger())
    target = b"/v1/verdicts?limit=20"
    header = delegation.issue(key, "ab" * 8, target)
    with pytest.raises(delegation.DelegationError, match="target"):
        verifier.verify(header, b"/v1/verdicts?limit=200")
    assert verifier.verify(header, target)["sub_ref"] == "ab" * 8
    cases = {
        "missing": None,
        "replay": header,
        "expired": delegation.issue(key, "ab" * 8, target, now=time.time() - 120),
        "signature": delegation.issue(SigningKey.generate(delegation.KEY_ID), "ab" * 8, target),
        "scope": delegation.issue(key, "ab" * 8, target, scope="approvals:write"),
        "format": "not-base64-json",
    }
    for reason, value in cases.items():
        with pytest.raises(delegation.DelegationError) as e:
            verifier.verify(value, target)
        assert e.value.reason == reason, (reason, e.value.reason)
    with pytest.raises(ValueError):
        delegation.issue(key, "user-001", target)
    with pytest.raises(ValueError):
        delegation.issue(key, "ab" * 8, target, ttl=delegation.MAX_TTL + 1)


def test_ht08b_control_never_forwards_the_admin_token_to_core(state, monkeypatch, tmp_path):
    from lab.services import control_app

    monkeypatch.setattr(config, "STATE_DIR", state / "control")
    monkeypatch.setattr(config, "CORE_STATE", str(state / "core"))
    monkeypatch.setattr(config, "POLICY_LIVE_DIR", "")
    monkeypatch.setattr(config, "CONTROL_DATA", str(tmp_path / "control"))
    monkeypatch.setattr(control_app, "_parts", {})
    token = issuer.mint(issuer.load_private(state / "issuer"), "admin-001", ["n2sf-admin"])
    captured: list[dict] = []

    async def fake_arequest(client, method, url, **kw):
        captured.append({"url": url, "headers": dict(kw.get("headers") or {})})
        return SimpleNamespace(status_code=200, json=lambda: {"records": [], "count": 0, "record_version": "2"})

    monkeypatch.setattr(control_app.safe_http, "arequest", fake_arequest)
    client = TestClient(control_app.app)
    assert client.get("/v1/verdicts", headers={"authorization": f"Bearer {token}"}).status_code == 200
    assert client.get("/v1/verdicts").status_code == 401 and len(captured) == 1
    sent = captured[0]["headers"]
    assert {k.lower() for k in sent} == {delegation.HEADER}
    assert all(token not in v for v in sent.values()) and "admin-001" not in json.dumps(sent)
    ring = load_ring(state / "core" / "rings" / delegation.RING_FILE)
    claim = delegation.DelegationVerifier(ring, ReplayLedger()).verify(sent[delegation.HEADER], b"/v1/verdicts")
    assert claim["scope"] == delegation.SCOPE_VERDICTS and claim["exp"] - claim["iat"] <= delegation.TTL


# HT09 PC01 묶음 --------------------------------------------------------------------


def _pc01_event(actor, ref, pv):
    return {"event_version": "3", "ts": time.time(), "source": "core", "stage": "certificate", "verdict": "block", "request_ref": ref,
            "terminal_ref": "b" * 64, "actor_ref": actor, "transport": "plain", "relay_id": None, "dest_id": "ext-ai", "key_id": None,
            "key_config_sha256": None, "attestation": None, "req_bytes_bucket": 1024, "resp_kind": None, "latency_ms": 1.0,
            "codes": ["B-PTH"], "policy_version": pv}


def test_ht09_pc01_fires_once_per_actor_per_window(tmp_path):
    w = build_world(status_path=tmp_path / "policy_status.json")
    t = [1000.0]
    mon = Pathmon(w.policy.current, KeyRing([w.resume_key.verify_key()]), tmp_path / "policy_status.json", clock=lambda: t[0])
    pv = w.policy.current().policy_version
    a, b = "1" * 64, "2" * 64
    for i in range(5):
        assert mon.ingest(_pc01_event(a, f"{i:064x}", pv))
    assert mon.ingest(_pc01_event(b, "f" * 64, pv))
    alerts = list(mon.rules.hit_log)
    assert len(alerts) == 2 and alerts[0]["count"] == 5 and alerts[0]["last_request_ref"] == f"{4:064x}" and alerts[1]["count"] == 1
    rule = {r["rule_id"]: r for r in mon.rules.rules_view()}["PC01"]
    assert rule["hits"] == 2 and rule["suppressed"] == 4
    t[0] += 61  # 창이 지나면 다시 한 번
    assert mon.ingest(_pc01_event(a, "e" * 64, pv))
    assert len(mon.rules.hit_log) == 3
    assert mon.ingest(_pc01_event(None, "d" * 64, pv)) and mon.ingest(_pc01_event(None, "c" * 64, pv))  # 참조값이 없으면 묶지 않는다
    assert len(mon.rules.hit_log) == 5
    assert all("actor_ref" not in alert for alert in mon.rules.hit_log)  # 경보·화면에는 참조값도 내보내지 않는다


def test_ht09b_core_emits_actor_ref_only_for_b_pth():
    tel = TelemetryEmitter(None, "core")
    w = build_world(telemetry=tel)
    out = asyncio.run(w.pipeline.handle(_body(w, "sess-ht09-0001"), FakeNode(w), w.pipeline.meta("plain")))
    assert out.codes == ["B-PTH"]  # 실험자 역할 없는 평문 요청
    events = list(tel.recent)
    with_actor = [e for e in events if e["actor_ref"]]
    assert with_actor and all("B-PTH" in e["codes"] for e in with_actor)
    assert len(with_actor[0]["actor_ref"]) == 64 and with_actor[0]["actor_ref"] != w.refs.user_ref("user-001")
    ok = TelemetryEmitter(None, "core")
    w2 = build_world(telemetry=ok)
    asyncio.run(w2.pipeline.handle(_body(w2, "sess-ht09-0002"), FakeNode(w2)))
    assert all(e["actor_ref"] is None for e in ok.recent)


# HT10 정지 이벤트 바로 보내기 ------------------------------------------------------


def _receiver(monkeypatch, key, mon):
    auth = EventAuthenticator({"core": key})
    calls = []

    def fake_request(client, method, url, *, content, headers, max_bytes=None, **kw):
        calls.append(headers)
        event = auth.verify(headers[SOURCE_HEADER], headers[SIGNATURE_HEADER], content, headers[SENT_AT_HEADER])
        ok = event is not None and mon.ingest(event)
        return SimpleNamespace(status_code=202 if ok else 401)

    monkeypatch.setattr(telemetry_mod.safe_http, "request", fake_request)
    return calls


def test_ht10_one_d_drf_suspends_even_when_the_queue_is_backed_up(tmp_path, monkeypatch):
    key = secrets.token_bytes(32)
    tel = TelemetryEmitter("http://pathmon.test", "core", key=key, max_queue=1)
    monkeypatch.setattr(tel, "_ensure_worker", lambda: None)  # 큐가 비지 않는다(밀린 상황)
    w = build_world(status_path=tmp_path / "policy_status.json", telemetry=tel)
    mon = Pathmon(w.policy.current, KeyRing([w.resume_key.verify_key()]), tmp_path / "policy_status.json",
                  {"key_id": 1, "key_config_sha256": TEST_KEY_CONFIG_SHA256})
    calls = _receiver(monkeypatch, key, mon)
    out = send(w, _client(w), RuntimeSender(w, "model_swap"), "sess-ht10-0001")
    assert out.codes == ["D-DRF"]
    assert mon.rules.dest_status()["ext-ai"] == "suspended"
    stats = tel.stats()
    assert stats["urgent_sent"] == 1 and len(calls) == 1 and stats["dropped_by_reason"]["queue_full"] >= 1
    assert stats["dropped"] == sum(stats["dropped_by_reason"].values())


def test_ht10b_urgent_send_retries_briefly_then_counts_the_drop(monkeypatch):
    tel = TelemetryEmitter("http://pathmon.test", "core", key=secrets.token_bytes(32), timeout=0.2)
    tries = []

    def down(*a, **k):
        tries.append(1)
        raise httpx.ConnectError("down")

    monkeypatch.setattr(telemetry_mod.safe_http, "request", down)
    started = time.perf_counter()
    assert tel.emit("import", "block", codes=["D-FNO"], dest_id="ext-ai") is not None
    assert len(tries) == telemetry_mod.URGENT_ATTEMPTS and time.perf_counter() - started < 2.0
    assert tel.stats()["dropped_by_reason"]["urgent_failed"] == 1 and tel.urgent_sent == 0


def test_ht10c_core_suspends_before_telemetry_even_if_pathmon_is_down(tmp_path, monkeypatch):
    status = tmp_path / "policy_status.json"
    checked = []
    with socket.socket() as offline:
        offline.bind(("127.0.0.1", 0))  # 포트는 예약하고 수신은 하지 않는다.
        port = offline.getsockname()[1]
        tel = TelemetryEmitter(f"http://127.0.0.1:{port}", "core", key=secrets.token_bytes(32))
        monkeypatch.setattr(tel, "_ensure_worker", lambda: None)
        w = build_world(status_path=status, telemetry=tel)
        post = tel._post

        def check_then_post(client, event):
            assert read_status(status)[-1]["by"] == "core:PC02"
            result = post(client, event)
            checked.append(result)
            return result

        monkeypatch.setattr(tel, "_post", check_then_post)
        out = send(w, _client(w), RuntimeSender(w, "model_swap"), "sess-ht10-0002")
    assert out.codes == ["D-DRF"] and out.content is None
    assert checked == ["network"] * telemetry_mod.URGENT_ATTEMPTS
    assert tel.stats()["dropped_by_reason"]["urgent_failed"] == 1
    assert send(w, _client(w), RuntimeSender(w), "sess-ht10-0003").codes == ["B-APV"]
    restarted = build_world(status_path=status)
    assert send(restarted, _client(restarted), RuntimeSender(restarted), "sess-ht10-0004").codes == ["B-APV"]


def test_ht10d_failed_pc02_persists_until_new_signed_resume(tmp_path, monkeypatch):
    from backend.gateway.core import policy_store
    from lab.services import core_app

    status = tmp_path / "policy_status.json"
    w = build_world(status_path=status)
    version = w.policy.current().policy_version

    def resume(key):
        return append_status_locked(status, dest_id="ext-ai", status="active", reason_code="APPROVED",
                                    actor="control:test", policy_version=version, signer=key)

    resume(w.resume_key)
    thread_ids = []

    def fail_write(*args, **kwargs):
        thread_ids.append(threading.get_ident())
        raise OSError("shared status unavailable")

    with monkeypatch.context() as patch:
        patch.setattr(policy_store, "append_status_locked", fail_write)
        out = send(w, _client(w), RuntimeSender(w, "model_swap"), "sess-ht10-0005")
    assert out.codes == ["D-DRF"]
    assert thread_ids and thread_ids[0] != threading.get_ident()
    mark = w.policy._failure_path
    assert mark.is_file()
    ring = KeyRing([w.resume_key.verify_key()])
    restarted = policy_store.PolicyStore(w.policy._bundle, ring, status)
    assert w.policy.current().status_of("ext-ai") == restarted.current().status_of("ext-ai") == "suspended"
    monkeypatch.setattr(core_app, "runtime", SimpleNamespace(policy=restarted, registry=w.registry,
                        telemetry=w.pipeline.core.telemetry, store=w.store, pipeline=w.pipeline.core))
    health = TestClient(core_app.app).get("/healthz").json()
    assert health["pc02"] == {"pending": 1} and health["ok"] is False
    assert health["device_mtls"] is w.pipeline.core.device_required  # 단말 인증서 필수 여부를 드러낸다(W4 B-H1)
    resume(w.policy_key)
    assert restarted.current().status_of("ext-ai") == "suspended"
    resume(w.resume_key)
    assert w.policy.current().status_of("ext-ai") == restarted.current().status_of("ext-ai") == "active"
    health = TestClient(core_app.app).get("/healthz").json()
    assert health["pc02"] == {"pending": 0} and health["ok"] is True


def test_ht10e_record_has_certificate_after_projection_failure(tmp_path, monkeypatch):
    from backend.common.canonical import hash_obj

    w = build_world(audit_dir=tmp_path)

    def fail_projection(*args, **kwargs):
        raise ValueError("projection failed")

    async def unexpected_send(*args):
        pytest.fail("failed projection must not be sent")

    monkeypatch.setattr(w.pipeline.core.issuer, "node_certificate", fail_projection)
    out = send(w, _client(w), unexpected_send, "sess-ht10-0006")
    assert out.codes == ["B-ERR"]
    assert out.record["cert_hash"] == hash_obj(w.store.rows("certificates.jsonl")[0])

    monkeypatch.setattr(w.store, "store_certificate", fail_projection)
    out = send(w, _client(w), unexpected_send, "sess-ht10-0007")
    assert out.codes == ["B-ERR"] and out.record["cert_hash"] is None


def test_ht10f_restarted_core_blocks_if_observed_status_file_is_missing(tmp_path):
    from backend.common.policy import StatusMark
    from backend.gateway.core.policy_store import PolicyStore

    w = build_world()
    bundle = w.policy.current()
    ring = KeyRing([w.resume_key.verify_key()])
    status, marker = tmp_path / "status.json", tmp_path / "mark.json"
    first = PolicyStore(bundle, ring, status, mark=StatusMark(marker))
    first.suspend_on_import("ext-ai", "D-DRF")
    assert marker.is_file() and first.current().status_of("ext-ai") == "suspended"
    status.unlink()
    restarted = PolicyStore(bundle, ring, status, mark=StatusMark(marker))
    assert restarted.current().status_of("ext-ai") == "suspended"


# HT11 세션 하한 --------------------------------------------------------------------


def test_ht11_session_floor_is_assigned_not_combined():
    s = SessionStore(secrets.token_bytes(32))
    s.advance("sess-a", Grade.S, "1" * 64)
    assert s.floor("sess-a") == Grade.S
    s.advance("sess-a", Grade.C, "2" * 64)
    assert s.floor("sess-a") == Grade.C
    with pytest.raises(LowerFloor):
        s.advance("sess-a", Grade.S, "3" * 64)
    assert s.floor("sess-a") == Grade.C and s.last_cert("sess-a") == "2" * 64
    assert s.floor("sess-b") == Grade.O  # 하한은 session_id 단위(R1-L10, 다른 세션 이력은 원장 등급으로만 본다)


def test_ht11b_stage5_refuses_dlp_grade_below_the_session_floor():
    base = build_world()

    def lower(req):
        return {**base.dlp.judge(req), "aggregate_grade": "O"}

    w = build_world(dlp=InProcessDlpClient(lower))
    session = "sess-ht11-0001"
    w.pipeline.core.sessions.advance(session, Grade.S, "a" * 64)
    d = w.pipeline.evaluate(_body(w, session))
    assert d.action == "BLOCK" and d.codes == ["B-ERR"]
    assert w.pipeline.core.sessions.floor(session) == Grade.S


def test_ht11c_commit_that_would_lower_the_floor_closes_with_b_err():
    w = build_world()
    session = "sess-ht11-0002"
    d = w.pipeline.evaluate(_body(w, session))
    assert d.action == "PASS"
    w.pipeline.core.sessions.advance(session, Grade.S, "b" * 64)  # 그 사이 같은 세션의 다른 요청이 하한을 올림
    codes, entry = w.pipeline.core.commit_response(d, "응답")
    assert codes == ["B-ERR"] and entry is None and w.pipeline.core.sessions.floor(session) == Grade.S


# HT12 단말 결속 --------------------------------------------------------------------


def test_ht12_terminal_header_must_match_the_token_claim():
    w = build_world()

    def meta(token):
        return RequestMeta(authorization=f"Bearer {token}", terminal_id=TEST_TERMINAL_ID)

    ok = w.pipeline.evaluate(_body(w, "sess-ht12-0001"), meta(w.token(extra={"n2sf_tid": TEST_TERMINAL_ID})))
    assert ok.action == "PASS"
    assert any("토큰 결속" in (s.note or "") for s in ok.stages)
    bad = w.pipeline.evaluate(_body(w, "sess-ht12-0002"), meta(w.token(extra={"n2sf_tid": "TERM-LAB-999"})))
    assert bad.action == "BLOCK" and bad.codes == ["B-AUT"]
    weird = w.pipeline.evaluate(_body(w, "sess-ht12-0003"), meta(w.token(extra={"n2sf_tid": ["x"]})))
    assert weird.codes == ["B-AUT"]
    unbound = w.pipeline.evaluate(_body(w, "sess-ht12-0004"), meta(w.token(extra={"n2sf_tid": None})))
    assert unbound.codes == ["B-AUT"]


@pytest.mark.parametrize("claims", [{"typ": "ID"}, {"typ": None}, {"azp": "other-client"}, {"azp": None}])
def test_ht12b_signed_non_access_or_other_client_token_is_blocked(claims):
    w = build_world()
    meta = w.pipeline.meta(extra=claims)
    assert w.pipeline.evaluate(_body(w, "sess-ht12-0005"), meta).codes == ["B-AUT"]


# HT13 JWKS -----------------------------------------------------------------------


def _two_public_jwks() -> list[dict]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    out = []
    for kid in ("K-1", "K-2"):
        raw = Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        out.append({"kty": "OKP", "crv": "Ed25519", "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode(), "kid": kid, "alg": "EdDSA", "use": "sig"})
    return out


def test_ht13_http_jwks_needs_explicit_setting_and_pins(monkeypatch):
    for url, kw in (("http://iam:8080/certs", {}), ("http://iam:8080/certs", {"allow_http": True}), ("ftp://iam/certs", {})):
        with pytest.raises(ValueError):
            JwksFetcher(url, **kw)
    keys = _two_public_jwks()
    seen = []

    def fake_call(method, url, **kw):
        seen.append((url, kw.get("max_bytes")))
        return SimpleNamespace(status_code=200, json=lambda: {"keys": keys})

    monkeypatch.setattr(oidc_mod.safe_http, "call", fake_call)
    fetcher = JwksFetcher("http://iam:8080/certs", allow_http=True, pins=(jwk_thumbprint(keys[0]),))
    assert [k.key_id for k in fetcher.keys().keys] == ["K-1"] and seen[0][1] == oidc_mod.MAX_JWKS_BYTES
    with pytest.raises(oidc_mod.AuthError):
        JwksFetcher("http://iam:8080/certs", allow_http=True, pins=("0" * 43,)).keys()


def test_ht13b_thumbprint_follows_rfc7638():
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", "kid": "ignored", "alg": "EdDSA"}
    assert jwk_thumbprint(jwk) == "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"  # RFC 8037 부록 A.3


# HT14 단말과 발급자 열쇠 -----------------------------------------------------------


class _ComposeLoader(yaml.SafeLoader):
    """Compose 의 !override·!reset 태그는 값만 읽는다."""


_ComposeLoader.add_multi_constructor("!", lambda loader, suffix, node: (
    loader.construct_sequence(node) if isinstance(node, yaml.SequenceNode)
    else loader.construct_mapping(node) if isinstance(node, yaml.MappingNode) else loader.construct_scalar(node)))


def _yaml(path: Path):
    return yaml.load(path.read_text(encoding="utf-8"), Loader=_ComposeLoader)  # noqa: S506 - SafeLoader 상속


def test_ht14_terminal_holds_no_issuer_secret_and_compose_does_not_mount_it(state):
    issuer_doc = json.loads((state / "issuer" / "issuer_key.json").read_text(encoding="utf-8"))
    secret_d = issuer_doc.get("d") or issuer_doc.get("private")
    assert isinstance(secret_d, str) and secret_d
    for p in (state / "terminal").rglob("*"):
        if p.is_file():
            assert p.name != "issuer_key.json" and secret_d not in p.read_text(encoding="utf-8", errors="replace"), p
    compose = _yaml(ROOT / "docker-compose.yml")
    vols = [str(v) for v in compose["services"]["terminal"].get("volumes", [])]
    # 상태 폴더 위치와 단말 영역 이름(term-2 는 terminal2, D5)만 바꿀 수 있다(검증 스크립트·다중 VM 모의)
    assert vols == ["${N2SF_STATE_ROOT:-./state}/${N2SF_TERMINAL_STATE:-terminal}:/state:ro"]
    for override in (ROOT / "deploy").rglob("compose.override.yml"):
        doc = _yaml(override) or {}
        term = (doc.get("services") or {}).get("terminal") or {}
        assert all("issuer" not in str(v) for v in term.get("volumes", [])), override


def test_ht14b_terminal_run_without_token_fails_clearly(state):
    env = {k: v for k, v in os.environ.items() if not k.startswith("N2SF_TOKEN")}
    env.update(N2SF_STATE=str(state / "terminal"), PYTHONIOENCODING="utf-8")
    for args in (["-m", "lab.terminal.run", "A01"], ["-m", "lab.terminal.attack", "send", "R01"]):
        r = subprocess.run([sys.executable, *args], cwd=ROOT, env=env, capture_output=True, timeout=60)
        assert r.returncode == 2, (args, r.stdout, r.stderr)
        assert "토큰" in r.stderr.decode("utf-8", "replace")


def test_ht14c_token_file_is_read_when_env_is_absent(tmp_path, monkeypatch):
    from lab.terminal import client

    path = tmp_path / "tokens.json"
    path.write_text(json.dumps({"user": "tok-user"}), encoding="utf-8")
    for name in config.TOKEN_ENV.values():
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(config, "TOKEN_FILE", str(path))
    assert client.access_token("user") == "tok-user"
    with pytest.raises(client.MissingToken):
        client.access_token("admin")


def test_ht14d_key_placement_table_matches_provisioned_folders(state):
    areas = sorted(p.name for p in state.iterdir() if p.is_dir())
    for rel, owners in KEY_PLACEMENT.items():
        for area in areas:
            assert (state / area / rel).exists() == (area in owners), (rel, area)
    assert json.loads((state / "core" / "keys" / config.STORE_KEY_FILE).read_text(encoding="utf-8"))["kid"]
    assert (state / "core" / "rings" / delegation.RING_FILE).exists() and not (state / "core" / "keys" / delegation.KEY_FILE).exists()


def test_ht14e_host_token_tool_mints_role_tokens_bound_to_the_terminal(state):
    from lab.tools import token as token_tool

    private = issuer.load_private(state / "issuer")

    def claims(t: str) -> dict:
        return json.loads(base64.urlsafe_b64decode(t.split(".")[1] + "==="))

    user = claims(token_tool.mint_kind(private, "user"))
    assert user["sub"] == "user-001" and user["n2sf_tid"] == config.TERMINAL_ID and "n2sf-user" in user["realm_access"]["roles"]
    admin = claims(token_tool.mint_kind(private, "admin"))
    assert "n2sf_tid" not in admin and "n2sf-admin" in admin["realm_access"]["roles"]


def test_ht14f_host_issuer_cli_binds_user_tokens(state, capsys, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["issuer", "token", "--state", str(state / "issuer"), "--terminal-id", TEST_TERMINAL_ID])
    issuer.main()
    token = capsys.readouterr().out.strip()
    from lab.services.runtime import oidc_config

    verifier = oidc_mod.TokenVerifier(oidc_config(state / "core"))
    assert verifier.verify_terminal(f"Bearer {token}", TEST_TERMINAL_ID).terminal == TEST_TERMINAL_ID


# HT15 정책 서명 용도와 잠금 ----------------------------------------------------------


def test_ht15_policy_objects_carry_a_purpose_and_old_bundles_are_refused():
    key = SigningKey.generate("POL-T")
    ring = KeyRing([key.verify_key()])
    signed = sign_bundle(key, policy_source())
    assert signed["typ"] == BUNDLE_TYP and load_bundle(signed, ring)
    old = {k: v for k, v in strip_signature(policy_source()).items() if k != "typ"}
    old["bundle_version"] = "2"
    with pytest.raises(PolicyError):
        load_bundle(sign_object(key, old), ring)  # 판 2(용도 필드 없음)는 서명이 맞아도 받지 않는다
    with pytest.raises(PolicyError):
        load_bundle(sign_object(key, {**strip_signature(signed), "typ": STATUS_TYP}), ring)


def test_ht15b_status_entries_need_the_status_purpose(tmp_path):
    key = SigningKey.generate("POL-T")
    ring = KeyRing([key.verify_key()])
    bundle = load_bundle(sign_bundle(key, policy_source()), ring)
    path = tmp_path / "policy_status.json"
    pv = bundle.policy_version
    append_status(path, dest_id="ext-ai", status="suspended", reason_code="D-DRF", actor="pathmon", policy_version=pv)
    entry = append_status(path, dest_id="ext-ai", status="active", reason_code="APPROVED", actor="control:x", policy_version=pv, signer=key)
    assert entry["typ"] == STATUS_TYP and json.loads(path.read_text(encoding="utf-8"))["status_version"] == "3"
    assert effective_status(bundle, read_status(path), ring)["ext-ai"] == "active"
    # 판 1 파일: 정지는 효력이 있고, 용도 필드 없는 서명 재개는 효력이 없다
    legacy_active = sign_object(key, {k: v for k, v in strip_signature(entry).items() if k != "typ"})
    suspended = {k: v for k, v in read_status(path)[0].items() if k != "typ"}
    path.write_text(json.dumps({"status_version": "1", "entries": [suspended, {**legacy_active, "seq": 2}]}), encoding="utf-8")
    assert effective_status(bundle, read_status(path), ring)["ext-ai"] == "suspended"


def test_ht15c_reclaimed_lock_holder_does_not_overwrite(tmp_path):
    path = tmp_path / "policy_status.json"
    slow = FileLock(path, timeout=1, stale=0.2)
    slow.acquire()
    old = time.time() - 5
    os.utime(slow.lock_path, (old, old))  # 오래 쥔 잠금(멈춘 쓰기)
    key = SigningKey.generate("POL-T")
    bundle = load_bundle(sign_bundle(key, policy_source()), KeyRing([key.verify_key()]))
    entry = append_status_locked(path, stale=0.2, dest_id="ext-ai", status="suspended", reason_code="D-DRF", actor="pathmon",
                                 policy_version=bundle.policy_version)
    assert entry["seq"] == 1 and not slow.still_held()
    with pytest.raises(LockLost):
        append_status(path, dest_id="ext-ai", status="suspended", reason_code="MANUAL", actor="control:x",
                      policy_version=bundle.policy_version, still_held=slow.still_held)
    assert [e["seq"] for e in read_status(path)] == [1]  # 회수당한 쓰기는 버려졌다
    slow.release()  # 이미 회수당했으면 남의 잠금을 지우지 않는다
    fresh = FileLock(path, timeout=1)
    fresh.acquire()
    fresh.release()
