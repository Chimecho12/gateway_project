"""업무 단말 화면 서버(lab.terminal.termui) 시험.

TU01 로그인하지 않았거나 토큰 없음·만료·형식 오류면 게이트웨이에 보내지 않는다. 토큰 파일은 로그인·갱신 때 다시 읽는다
TU02 PASS·BLOCK 응답 형식(판정·코드·사전 설명·단계·멈춘 단계·응답은 PASS 만·모델 ID·시간·가린 참조값·OHTTP 여부)
TU03 질문 원문·모델 응답이 서버 로그에 남지 않는다(성공·게이트웨이 실패 모두). 오류는 코드만
TU04 입력 상한(글자 수·자료 수·본문 크기)과 형식 오류, 모르는 자료·목적지·전송 경로
TU05 질문은 Terminal 클라이언트로만 나가고 자료 표지 등급을 그대로 신고한다(진짜 게이트웨이 경로는 로컬 실행에서 본다)
TU06 /api/info 는 단말 ID 를 가린 값으로만 보이고, 보안 헤더(CSP 등)를 붙인다. TCP 기본은 127.0.0.1
TU07 유닉스 소켓: 0660·그룹, 옛 소켓만 지우고 소켓이 아닌 파일·듣고 있는 소켓은 지우지 않는다(유닉스에서만)
TU08 put-token 은 user·experimenter 칸만 원자적으로 쓰고 관리자 토큰 칸을 두지 않는다
TU09 화면 안 로그인(FR-OPS-07): 대조값 확인, 같은 실패 문구, 연속 실패 잠금, 쿠키 속성, 로그아웃, Origin·Content-Type 검사,
     Keycloak 모드(비밀번호 부여·갱신 토큰), 비밀번호·토큰이 응답·로그에 남지 않음
TU10 템플릿 선택(정해진 칸 값만)과 반입 라벨 표시(PASS 만)
"""
from __future__ import annotations

import base64
import json
import logging
import os
import socket
import stat
import sys
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from lab import config
from lab.terminal import login, termui
from lab.terminal.client import Reply

PW = {"lab-user": "pw-user-synthetic-1", "lab-experimenter": "pw-exp-synthetic-2"}  # 시험용 합성 값
MARK_Q = "질문표지-7f3a9c"
MARK_A = "응답표지-2b81de"
ALL = ("auth", "posture", "format", "dlp", "certificate", "send", "import", "deliver", "record")


def jwt(exp: float, **claims) -> str:
    def part(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    return f"{part({'alg': 'EdDSA', 'typ': 'JWT'})}.{part({'exp': int(exp), **claims})}.c2ln"


class FakeTerminal:
    """게이트웨이 대신 정해 둔 Reply 를 돌려준다. 질문은 진짜 Terminal.question 과 같은 인자로 받는다."""

    calls: list[dict] = []
    reply: Reply | None = None
    error: Exception | None = None

    def __init__(self, user_id: str = "user-001", *, experimenter: bool = False, token: str | None = None):
        self.experimenter, self.token = experimenter, token

    def question(self, text, docs=(), declare="O", model=config.EXT_MODEL, doc_grades=None, template=None, slots=None):
        FakeTerminal.calls.append({"text": text, "docs": list(docs), "declare": declare, "model": model, "doc_grades": doc_grades,
                                   "experimenter": self.experimenter, "token": self.token, "template": template, "slots": slots})
        return {"n2sf": {"template_id": "TPL-QA-DOC-01" if docs else "TPL-FREE-01"}}

    def send(self, body, transport="ohttp"):
        if "external_model" in body:
            FakeTerminal.calls[-1]["external_model"] = body["external_model"]
        FakeTerminal.calls[-1]["transport"] = transport
        if FakeTerminal.error is not None:
            raise FakeTerminal.error
        return FakeTerminal.reply


LABEL = {"grade": "S", "basis": "inherit_request", "turn_ref": "7" * 64, "floor_before": "O", "floor_after": "S"}


def reply_pass() -> Reply:
    return Reply(200, "PASS", [], "O", notices=[], content=f"{MARK_A} <b>굵게</b>", transport="ohttp", evidence_check="ok",
                 stages=[{"stage": s, "result": "pass", "codes": []} for s in ALL], request_ref="9" * 64, latency_ms=412.5,
                 model_id="lab-ext-1", label=dict(LABEL), template="TPL-FREE-01")


def reply_block() -> Reply:
    stages = [{"stage": s, "result": "pass" if s in ("auth", "format") else "block" if s == "dlp" else "unknown" if s == "posture" else "not_reached",
               "codes": ["I-EVD", "B-GRD"] if s == "dlp" else []} for s in ALL]
    return Reply(200, "BLOCK", ["I-EVD", "B-GRD"], "S", content=None, transport="ohttp", stages=stages, request_ref="8" * 64,
                 latency_ms=12.0, model_id=None)


@pytest.fixture()
def tu(tmp_path, monkeypatch):
    state = tmp_path / "terminal"
    (state / "documents").mkdir(parents=True)
    for doc in ("D-1001", "D-3001"):
        (state / "documents" / f"{doc}.txt").write_text("합성 자료", encoding="utf-8")
    token_file = tmp_path / "ui" / "token.json"
    token_file.parent.mkdir()
    monkeypatch.setattr(config, "STATE_DIR", state)
    monkeypatch.setenv("N2SF_TOKEN_FILE", str(token_file))
    monkeypatch.setattr(termui, "Terminal", FakeTerminal)
    monkeypatch.setattr(termui, "limiter", login.LoginLimiter())
    accounts = {name: {"kind": kind, "verifier": verifier(name)} for name, kind in login.TERMINAL_ACCOUNTS.items()}
    (state / "login").mkdir()
    (state / login.ACCOUNTS_FILE).write_text(json.dumps({"accounts": accounts}), encoding="utf-8")
    termui.sessions.provider = termui.login_provider()
    termui.sessions.clear()
    FakeTerminal.calls, FakeTerminal.reply, FakeTerminal.error = [], reply_pass(), None
    with TestClient(termui.app, base_url="http://127.0.0.1:18090") as client:
        yield client, token_file
    termui.sessions.clear()


_VERIFIERS: dict[str, dict] = {}


def verifier(name: str) -> dict:
    if name not in _VERIFIERS:  # scrypt 는 느리므로 시험 묶음에서 한 번만 만든다
        _VERIFIERS[name] = login.make_verifier(PW[name])
    return _VERIFIERS[name]


def put(token_file: Path, **tokens: str) -> None:
    token_file.write_text(json.dumps(tokens), encoding="utf-8")


def sign_in(client, account: str = "lab-user", password: str | None = None):
    return client.post("/api/login", json={"account": account, "password": PW[account] if password is None else password})


def ready(client, token_file, **tokens):
    """토큰을 넣고 로그인한 상태(기본은 사용자 토큰)."""
    put(token_file, **(tokens or {"user": jwt(time.time() + 300)}))
    r = sign_in(client, "lab-experimenter" if "experimenter" in tokens and "user" not in tokens else "lab-user")
    assert r.status_code == 200, r.text
    return r


def ask(client, **over):
    body = {"text": "교육 일정을 정리해 주세요.", "docs": [], "declare": "O", "model": "ext-ai", "transport": "ohttp", **over}
    return client.post("/api/ask", json=body)


def test_preview_is_session_scoped_and_never_sends(tu):
    client, token_file = tu
    payload = {"doc_id": "D-1001"}
    assert client.post("/api/document", json=payload).status_code == 401
    ready(client, token_file)
    r = client.post("/api/document", json=payload)
    assert r.status_code == 200 and r.json()["text"] == "합성 자료"
    assert "no-store" in r.headers["cache-control"]
    assert r.json()["grade"] == "O"
    assert "합성 자료" not in client.get("/api/info").text
    for invalid in ("D-1001.txt", "D-9999", "../catalog", ["D-1001"], None):
        r = client.post("/api/document", json={"doc_id": invalid})
        assert r.status_code in (400, 404) and "합성 자료" not in r.text
    client.post("/api/logout", json={})
    assert client.post("/api/document", json=payload).status_code == 401
    assert not FakeTerminal.calls


@pytest.mark.parametrize("selected", ["gemma-3-270m-it", "gpt2"])
def test_external_choice_does_not_change_destination(tu, selected, monkeypatch):
    client, token_file = tu
    monkeypatch.setenv("N2SF_EXTERNAL_MODELS", "gemma3,gpt2")
    ready(client, token_file)
    assert set(client.get("/api/info").json()["external_models"]) == {"gpt2", "gemma-3-270m-it"}
    assert ask(client, external_model=selected).status_code == 200
    assert FakeTerminal.calls[-1]["model"] == "ext-ai"
    assert FakeTerminal.calls[-1]["external_model"] == selected
    assert ask(client).status_code == 200 and "external_model" not in FakeTerminal.calls[-1]
    for kwargs in ({"model": "int-ai"}, {"transport": "ohttp-only"}):
        assert ask(client, external_model=selected, **kwargs).status_code == 400
    for invalid in ("distilgpt2", "", ["gpt2"], None):
        assert ask(client, external_model=invalid).status_code == 400
    monkeypatch.delenv("N2SF_EXTERNAL_MODELS")
    assert ask(client, external_model=selected).status_code == 400
    assert len(FakeTerminal.calls) == 2


# TU01 ------------------------------------------------------------------------------------------------


def test_tu01_missing_expired_or_bad_token_is_refused_without_sending(tu):
    client, token_file = tu
    r = ask(client)
    assert r.status_code == 401 and r.json()["error"] == {"code": "login_required", "message": termui.LOGIN_MESSAGE}
    assert client.get("/api/info").json()["token"]["state"] == "missing"
    r = sign_in(client)  # 비밀번호는 맞지만 단말에 넣은 토큰이 없다
    assert r.status_code == 503 and r.json()["error"]["code"] == "token_missing"
    put(token_file, user=jwt(time.time() - 10))
    assert sign_in(client).json()["error"]["code"] == "token_expired"
    assert client.get("/api/info").json()["token"]["state"] == "expired"
    put(token_file, user=jwt(time.time() + 3))  # 만료 직전(여유 5초 안)도 만료로 본다
    assert sign_in(client).json()["error"]["code"] == "token_expired"
    token_file.write_text("{not json", encoding="utf-8")
    assert sign_in(client).json()["error"]["code"] == "token_invalid"
    put(token_file, user="not-a-jwt")
    assert sign_in(client).json()["error"]["code"] == "token_invalid"
    assert ask(client).json()["error"]["code"] == "login_required"
    assert FakeTerminal.calls == []  # 어느 경우에도 게이트웨이로 보내지 않았다
    good = jwt(time.time() + 300)
    put(token_file, user=good)
    assert client.get("/api/info").json()["token"]["state"] == "ok"
    assert sign_in(client).status_code == 200
    assert ask(client).status_code == 200
    assert FakeTerminal.calls[-1]["token"] == good and FakeTerminal.calls[-1]["experimenter"] is False


def test_tu01a_session_refreshes_from_token_file_near_expiry(tu, monkeypatch):
    client, token_file = tu
    put(token_file, user=jwt(time.time() + 20))  # 갱신 여유(30초) 안
    assert sign_in(client).status_code == 200
    fresh = jwt(time.time() + 600)
    put(token_file, user=fresh)  # PC 가 새로 넣었다
    assert ask(client).status_code == 200 and FakeTerminal.calls[-1]["token"] == fresh
    token_file.unlink()  # 갱신할 토큰이 없다
    monkeypatch.setattr(termui.sessions, "clock", lambda: time.time() + 700)
    assert ask(client).json()["error"]["code"] == "login_required"  # 갱신이 안 되면 세션을 닫는다
    assert len(termui.sessions) == 0


def test_tu01b_experimenter_account_uses_experimenter_token(tu):
    client, token_file = tu
    user, exp = jwt(time.time() + 300, kind="u"), jwt(time.time() + 300, kind="e", realm_access={"roles": ["n2sf-user", "n2sf-experimenter"]})
    put(token_file, user=user)
    assert sign_in(client).status_code == 200
    assert ask(client, transport="plain").status_code == 200
    assert FakeTerminal.calls[-1]["token"] == user and FakeTerminal.calls[-1]["experimenter"] is False  # 게이트웨이가 역할로 거른다
    assert sign_in(client, "lab-experimenter").json()["error"]["code"] == "token_missing"  # 실험자 토큰을 넣지 않았다
    put(token_file, user=user, experimenter=exp)
    r = sign_in(client, "lab-experimenter")
    assert r.status_code == 200 and r.json()["session"]["experimenter"] is True
    assert client.get("/api/info").json()["experimenter"] is True
    assert ask(client, transport="ohttp-only").status_code == 200
    assert FakeTerminal.calls[-1]["token"] == exp and FakeTerminal.calls[-1]["experimenter"] is True


# TU02 ------------------------------------------------------------------------------------------------


def test_tu02_pass_and_block_response_shape(tu):
    client, token_file = tu
    ready(client, token_file)
    r = ask(client)
    assert r.status_code == 200
    a = r.json()
    assert a["action"] == "PASS" and a["codes"] == [] and a["stopped_at"] is None
    assert a["answer"] == f"{MARK_A} <b>굵게</b>"  # 서버는 글자 그대로 돌려주고 화면이 텍스트로만 그린다
    assert a["model_id"] == "lab-ext-1" and a["ohttp"] is True and a["transport"] == "ohttp" and a["gateway_ms"] == 412.5
    assert isinstance(a["elapsed_ms"], int) and a["elapsed_ms"] >= 0
    assert a["request_ref"] == "9" * 12 + "…"
    assert [s["stage"] for s in a["stages"]] == list(ALL)
    assert a["label"]["grade"] == "S" and a["label"]["basis"] == "inherit_request" and a["label"]["turn_ref"] == "7" * 12 + "…"
    FakeTerminal.reply = reply_block()
    b = ask(client).json()
    assert b["action"] == "BLOCK" and b["codes"] == ["I-EVD", "B-GRD"] and b["stopped_at"] == "dlp"
    assert b["answer"] is None and b["model_id"] is None and b["label"] is None
    assert [e["code"] for e in b["explain"]] == ["I-EVD", "B-GRD"]
    assert all(e["meaning"] and e["control_id"] and e["stage"] for e in b["explain"])
    assert b["request_ref"] == "8" * 12 + "…"
    # PASS 가 아니면 응답 본문이 있어도 내지 않는다
    FakeTerminal.reply = Reply(200, "HOLD", ["B-HLD"], "O", content="보이면 안 됨", transport="ohttp", stages=[], model_id="x")
    h = ask(client).json()
    assert h["action"] == "HOLD" and h["answer"] is None and h["model_id"] is None


# TU03 ------------------------------------------------------------------------------------------------


def test_tu03_question_and_answer_never_reach_logs(tu, caplog, capfd):
    client, token_file = tu
    caplog.set_level(logging.DEBUG)
    ready(client, token_file)
    FakeTerminal.reply = Reply(200, "PASS", [], "O", content=MARK_A, transport="ohttp", stages=[])
    assert ask(client, text=f"{MARK_Q} 교육 일정").status_code == 200
    FakeTerminal.error = httpx.ConnectError(f"연결 실패 {MARK_Q}")
    r = ask(client, text=f"{MARK_Q} 두 번째")
    assert r.status_code == 502 and r.json()["error"]["code"] == "gateway_unreachable"
    assert MARK_Q not in r.text
    FakeTerminal.error = ValueError(f"응답 해석 실패 {MARK_A}")
    r = ask(client, text=f"{MARK_Q} 세 번째")
    assert r.status_code == 502 and r.json()["error"]["code"] == "gateway_error" and MARK_A not in r.text
    out, err = capfd.readouterr()
    logs = caplog.text + out + err
    assert "ConnectError" in caplog.text and "ValueError" in caplog.text  # 오류는 남기되 형식 이름만
    for mark in (MARK_Q, MARK_A):
        assert mark not in logs


# TU04 ------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("over", "code"),
    [
        ({"text": ""}, "empty_text"),
        ({"text": "   "}, "empty_text"),
        ({"text": "가" * (termui.MAX_TEXT + 1)}, "too_long"),
        ({"text": "a\x00b"}, "bad_text"),
        ({"text": 3}, "empty_text"),
        ({"docs": "D-1001"}, "bad_docs"),
        ({"docs": ["D-1001", "D-1001"]}, "bad_docs"),
        ({"docs": ["D-9999"]}, "unknown_doc"),
        ({"docs": ["../core/keys/store_key"]}, "unknown_doc"),
        ({"declare": "X"}, "bad_declare"),
        ({"model": "evil-ai"}, "bad_model"),
        ({"transport": "carrier-pigeon"}, "bad_transport"),
    ],
)
def test_tu04_input_limits_and_format(tu, over, code):
    client, token_file = tu
    ready(client, token_file)
    r = ask(client, **over)
    assert r.status_code == 400 and r.json()["error"]["code"] == code
    assert FakeTerminal.calls == []


@pytest.mark.parametrize("count", [4, 10, 11])
def test_tu04_multiple_registered_documents(tu, count):
    client, token_file = tu
    docs = ["D-1001", "D-1002", "D-2001", "D-2002"] + [f"D-{4000 + i}" for i in range(count - 4)]
    for doc in docs:
        (config.STATE_DIR / "documents" / f"{doc}.txt").write_text("합성 자료", encoding="utf-8")
    ready(client, token_file)
    response = ask(client, docs=docs)
    if count > 10:
        assert response.status_code == 400 and response.json()["error"]["code"] == "bad_docs"
        assert not FakeTerminal.calls
    else:
        assert response.status_code == 200
        assert FakeTerminal.calls[0]["docs"] == docs
        assert [FakeTerminal.calls[0]["doc_grades"][d] for d in docs[:4]] == ["O", "O", "S", "S"]


def test_tu04b_text_at_limit_passes_and_body_size_is_capped(tu):
    client, token_file = tu
    ready(client, token_file)
    assert ask(client, text="가" * termui.MAX_TEXT).status_code == 200
    big = json.dumps({"text": "a" * (termui.MAX_BODY + 10)})
    r = client.post("/api/ask", content=big, headers={"content-type": "application/json"})
    assert r.status_code == 413
    assert client.post("/api/ask", content=b"not json", headers={"content-type": "application/json"}).json()["error"]["code"] == "bad_json"


@pytest.mark.parametrize(("path", "headers", "status"), [
    ("/api/info", {"host": "demo.example"}, 421),
    ("/api/ask", {"content-type": "text/plain"}, 415),
    ("/api/ask", {}, 415),
    ("/api/ask", {"content-type": "application/json", "origin": "http://127.0.0.1:8090"}, 403),
    ("/api/ask", {"content-type": "application/json", "origin": "null"}, 403),
    ("/api/login", {"content-type": "text/plain"}, 415),
    ("/api/login", {"content-type": "application/json", "origin": "http://evil.example"}, 403),
    ("/api/login", {"host": "demo.example", "content-type": "application/json"}, 421),
    ("/api/logout", {}, 415),
])
def test_tu04b_rejects_untrusted_browser_requests(tu, path, headers, status):
    client, token_file = tu
    ready(client, token_file)
    response = client.request("GET" if path == "/api/info" else "POST", path,
                              content=b'{"text":"hello"}', headers=headers)
    assert response.status_code == status and not FakeTerminal.calls
    assert response.headers["x-content-type-options"] == "nosniff"


@pytest.mark.parametrize(("host", "origin"), [
    ("127.0.0.1:18090", "http://127.0.0.1:18090"),
    ("localhost:8090", "http://localhost:8090"),
    ("localhost:80", "http://localhost"),
])
def test_tu04c_accepts_same_origin_on_browser_ports(tu, host, origin):
    client, token_file = tu
    ready(client, token_file)
    response = client.post("/api/ask", headers={"host": host, "origin": origin,
                                               "content-type": "application/json; charset=utf-8"},
                           json={"text": "hello"})
    assert response.status_code == 200 and len(FakeTerminal.calls) == 1


def test_tu04d_adds_configured_hosts_without_replacing_loopback(monkeypatch, caplog):
    from backend.common.service import make_app

    monkeypatch.setenv("N2SF_UI_ALLOWED_HOSTS", " demo.example , wrong.example:9000, ")
    app = make_app("test", allowed_hosts=termui.allowed_hosts())
    assert "N2SF_UI_ALLOWED_HOSTS 에 호스트 이름만" in caplog.text
    assert "wrong.example" not in caplog.text
    with TestClient(app) as client:
        assert client.get("/", headers={"host": "demo.example:8000"}).status_code == 404
        assert client.get("/", headers={"host": "127.0.0.1:8090"}).status_code == 404
        assert client.get("/", headers={"host": "www.demo.example"}).status_code == 421
        assert client.get("/", headers={"host": "wrong.example:9000"}).status_code == 421


def test_ask_cli_converts_escaped_newlines(tu, monkeypatch):
    from lab.terminal import ask as ask_cli

    monkeypatch.setattr(ask_cli, "Terminal", FakeTerminal)
    monkeypatch.setattr(sys, "argv", ["ask", "--text", r"first\nsecond"])
    ask_cli.main()
    assert FakeTerminal.calls[-1]["text"] == "first\nsecond"


# TU05 ------------------------------------------------------------------------------------------------


def test_tu05_question_goes_through_terminal_with_document_labels(tu):
    client, token_file = tu
    ready(client, token_file)
    assert ask(client, docs=["D-3001"], declare="none", model="int-ai").status_code == 200
    call = FakeTerminal.calls[-1]
    assert call["docs"] == ["D-3001"] and call["declare"] is None and call["model"] == "int-ai"
    assert call["doc_grades"]["D-3001"] == "C" and call["transport"] == "ohttp"


# TU06 ------------------------------------------------------------------------------------------------


def test_tu06_info_masks_terminal_id_and_sets_security_headers(tu, monkeypatch):
    client, _ = tu
    monkeypatch.setattr(config, "TERMINAL_ID", "TERM-LAB-001")
    r = client.get("/api/info")
    info = r.json()
    assert info["terminal"] == "TERM…" and "001" not in info["terminal"]
    assert [d["doc_id"] for d in info["documents"]] == ["D-1001", "D-3001"]
    assert {d["doc_id"]: d["grade"] for d in info["documents"]} == {"D-1001": "O", "D-3001": "C"}
    assert info["limits"] == {"text_chars": termui.MAX_TEXT, "docs": 10} and info["model_display"] is True
    assert {d["model"] for d in info["destinations"]} == {"ext-ai", "int-ai"}
    for path in ("/api/info", "/healthz", "/"):
        h = client.get(path).headers
        assert "frame-ancestors 'none'" in h["content-security-policy"] and h["x-content-type-options"] == "nosniff", path
    assert "default-src 'none'" in client.get("/api/info").headers["content-security-policy"]  # API 응답은 더 좁다
    page = client.get("/")
    if page.status_code == 200:  # 화면을 빌드한 경우: control 과 같은 CSP(script-src·style-src 'self', unsafe-inline 없음)
        assert page.headers["content-security-policy"] == termui.ui.response("termui/index.html").headers["content-security-policy"]
        assert "script-src 'self'" in page.headers["content-security-policy"] and "unsafe-inline" not in page.headers["content-security-policy"]
    assert client.get("/docs").status_code == 404 and client.get("/openapi.json").status_code == 404


def test_tu06b_tcp_defaults_to_loopback(monkeypatch):
    seen = {}

    class FakeServer:
        def run(self, sockets=None):
            seen["run"] = True

    monkeypatch.setattr(termui, "_server", lambda **kw: seen.update(kw) or FakeServer())
    termui.serve([])
    assert seen["host"] == "127.0.0.1" and seen["port"] == termui.DEFAULT_PORT
    termui.serve(["--host", "0.0.0.0", "--port", "8099"])  # 0.0.0.0 은 직접 줄 때만
    assert seen["host"] == "0.0.0.0" and seen["port"] == 8099


# TU07 ------------------------------------------------------------------------------------------------

unix_only = pytest.mark.skipif(not hasattr(socket, "AF_UNIX") or sys.platform == "win32", reason="유닉스 소켓은 리눅스에서 본다(단말 이미지에서 실행)")


@unix_only
def test_tu07_socket_is_0660_and_stale_socket_is_replaced(tmp_path):
    path = tmp_path / "termui.sock"
    stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stale.bind(str(path))
    stale.close()  # 지우지 않고 닫은 옛 소켓
    sock = termui.bind_unix(path, os.getgid())
    try:
        st = os.stat(path)
        assert stat.S_ISSOCK(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o660 and st.st_gid == os.getgid()
    finally:
        sock.close()


@unix_only
def test_tu07b_non_socket_file_and_live_socket_are_not_removed(tmp_path):
    plain = tmp_path / "termui.sock"
    plain.write_text("x", encoding="utf-8")
    with pytest.raises(SystemExit):
        termui.bind_unix(plain, None)
    assert plain.read_text(encoding="utf-8") == "x"
    live_path = tmp_path / "live.sock"
    live = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    live.bind(str(live_path))
    live.listen(1)
    try:
        with pytest.raises(SystemExit):
            termui.bind_unix(live_path, None)
        assert live_path.exists()
    finally:
        live.close()
    with pytest.raises(SystemExit):
        termui.bind_unix(tmp_path / "missing-dir" / "termui.sock", None)


def test_tu07c_ui_gid_must_be_numeric(monkeypatch):
    monkeypatch.setenv("N2SF_UI_GID", "")
    assert termui.ui_gid() is None
    monkeypatch.setenv("N2SF_UI_GID", "1500")
    assert termui.ui_gid() == 1500
    monkeypatch.setenv("N2SF_UI_GID", "users")
    with pytest.raises(SystemExit):
        termui.ui_gid()


# TU08 ------------------------------------------------------------------------------------------------


def test_tu08_put_token_writes_only_terminal_kinds_atomically(tmp_path):
    out = tmp_path / "ui" / "token.json"
    user, exp = jwt(time.time() + 300), jwt(time.time() + 600)
    termui.write_token_file(out, user, "user")
    termui.write_token_file(out, exp, "experimenter")
    assert json.loads(out.read_text(encoding="utf-8")) == {"user": user, "experimenter": exp}
    out.write_text(json.dumps({"user": user, "admin": "관리자 토큰"}), encoding="utf-8")
    termui.write_token_file(out, user, "user")
    assert json.loads(out.read_text(encoding="utf-8")) == {"user": user}  # 관리자 칸은 남기지 않는다
    with pytest.raises(ValueError):
        termui.write_token_file(out, "not-a-jwt", "user")
    with pytest.raises(ValueError):
        termui.write_token_file(out, user, "admin")
    assert [p.name for p in out.parent.iterdir()] == ["token.json"]  # 임시 파일이 남지 않는다


# TU09 ------------------------------------------------------------------------------------------------


def test_tu09_login_checks_verifier_and_sets_strict_cookie(tu, caplog, capfd):
    client, token_file = tu
    caplog.set_level(logging.DEBUG)
    put(token_file, user=jwt(time.time() + 300))
    info = client.get("/api/info").json()
    assert info["login"] == {"mode": "test-issuer", "accounts": ["lab-user", "lab-experimenter"]}
    assert info["session"]["state"] == "none"
    wrong = sign_in(client, password="wrong-password")
    unknown = client.post("/api/login", json={"account": "lab-admin", "password": PW["lab-user"]})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json()["error"] == unknown.json()["error"] == {"code": "login_failed", "message": login.LOGIN_FAILED}  # 계정 유무를 가리지 않는다
    assert "set-cookie" not in wrong.headers
    r = sign_in(client)
    cookie = r.headers["set-cookie"]
    assert r.status_code == 200 and r.json()["session"]["account"] == "lab-user"
    assert f"{login.COOKIE}=" in cookie and "HttpOnly" in cookie and "SameSite=strict" in cookie.replace("Strict", "strict") and "Path=/api" in cookie
    assert "token" not in r.text and "eyJ" not in r.text  # 토큰은 브라우저에 가지 않는다
    assert client.get("/api/info").json()["session"]["state"] == "ok"
    assert ask(client).status_code == 200
    out = client.post("/api/logout", json={})
    assert out.status_code == 200 and out.json()["session"]["state"] == "none"
    assert ask(client).json()["error"]["code"] == "login_required"
    out, err = capfd.readouterr()
    for secret in (PW["lab-user"], "wrong-password"):
        assert secret not in caplog.text + out + err


def test_tu09b_repeated_failures_lock_login_for_a_while(tu):
    client, token_file = tu
    put(token_file, user=jwt(time.time() + 300))
    for _ in range(termui.limiter.limit):
        assert sign_in(client, password="nope").status_code == 401
    r = sign_in(client)
    assert r.status_code == 429 and r.json()["error"]["code"] == "login_locked"


@pytest.mark.parametrize("body", [{}, {"account": "lab-user"}, {"account": "", "password": "x"}, {"account": "a" * 65, "password": "x"},
                                  {"account": "lab-user", "password": "x" * 257}, ["lab-user"]])
def test_tu09c_login_input_format(tu, body):
    client, _ = tu
    r = client.post("/api/login", json=body)
    assert r.status_code == 400 and r.json()["error"]["code"] in ("bad_account", "bad_password")


def test_tu09d_verifier_is_scrypt_without_password():
    v = login.make_verifier("pw-synthetic")
    assert v["alg"] == "scrypt" and "pw-synthetic" not in json.dumps(v)
    assert login.check_verifier(v, "pw-synthetic") and not login.check_verifier(v, "pw-synthetic ")
    assert not login.check_verifier({**v, "n": 2}, "pw-synthetic")  # 약한 인자는 받지 않는다
    assert not login.check_verifier({"alg": "plain", "hash": "pw-synthetic"}, "pw-synthetic")


def test_tu09e_keycloak_mode_uses_password_and_refresh_grants(monkeypatch):
    seen: list[dict] = []
    first, second = jwt(time.time() + 20), jwt(time.time() + 600)

    def fake_call(method, url, **kw):
        seen.append({"url": url, **kw["data"]})
        grant = kw["data"]["grant_type"]
        if grant == "password" and kw["data"]["password"] != PW["lab-user"]:
            return httpx.Response(401, json={"error": "invalid_grant"})
        token = first if grant == "password" else second
        return httpx.Response(200, json={"access_token": token, "refresh_token": f"r-{len(seen)}"})

    monkeypatch.setattr(login.safe_http, "call", fake_call)
    kc = login.KeycloakLogin("http://kc.invalid/realms/n2sf/protocol/openid-connect/token")
    with pytest.raises(login.LoginError) as bad:
        kc.login("lab-user", "wrong")
    assert bad.value.code == "login_failed"
    with pytest.raises(login.LoginError):
        kc.login("lab-admin", PW["lab-user"])  # 관리자 계정은 업무 단말에 로그인하지 않는다
    sessions = login.Sessions(kc)
    sid = sessions.open(kc.login("lab-user", PW["lab-user"]))
    session = sessions.get(sid)  # 곧 만료라 갱신 토큰으로 바꾼다
    assert session is not None and session.grant.access == second
    assert [c["grant_type"] for c in seen] == ["password", "password", "refresh_token"]
    assert all(c["client_id"] == login.CLIENT_ID for c in seen) and seen[-1]["refresh_token"] == "r-2"
    assert sessions.get("other") is None


def test_tu09f_keycloak_mode_unreachable_is_502(monkeypatch):
    def down(*a, **kw):
        raise httpx.ConnectError("down")

    monkeypatch.setattr(login.safe_http, "call", down)
    with pytest.raises(login.LoginError) as exc:
        login.KeycloakLogin("http://kc.invalid/token").login("lab-user", "x")
    assert exc.value.status == 502 and exc.value.code == "idp_unreachable"


# TU10 ------------------------------------------------------------------------------------------------


def test_tu10_template_choice_and_slots(tu):
    client, token_file = tu
    ready(client, token_file)
    info = client.get("/api/info").json()
    assert [t["id"] for t in info["templates"]] == list(termui.TEMPLATES)
    summary = {t["id"]: t for t in info["templates"]}["TPL-SUMMARY-01"]
    assert summary["docs"] == "required" and {s["name"] for s in summary["slots"]} == {"length", "lang"}
    r = ask(client, docs=["D-1001"], template="TPL-SUMMARY-01", slots={"length": "3문장", "lang": "한국어로"})
    assert r.status_code == 200
    assert FakeTerminal.calls[-1]["template"] == "TPL-SUMMARY-01" and FakeTerminal.calls[-1]["slots"] == {"lang": "한국어로", "length": "3문장"}
    assert ask(client, template="auto").status_code == 200 and FakeTerminal.calls[-1]["template"] is None
    n = len(FakeTerminal.calls)
    for over, code in (({"template": "TPL-EVIL"}, "bad_template"),
                       ({"template": "TPL-SUMMARY-01", "slots": {"length": "3문장", "lang": "한국어로"}}, "template_docs"),
                       ({"template": "TPL-FREE-01", "docs": ["D-1001"]}, "template_docs"),
                       ({"template": "TPL-SUMMARY-01", "docs": ["D-1001"], "slots": {"length": "100문장", "lang": "한국어로"}}, "bad_slots"),
                       ({"template": "TPL-SUMMARY-01", "docs": ["D-1001"], "slots": {"length": "3문장"}}, "bad_slots"),
                       ({"slots": {"length": "3문장"}}, "bad_slots"),
                       ({"template": "TPL-QA-DOC-01", "docs": ["D-1001"], "slots": {"x": 1}}, "bad_slots")):
        r = ask(client, **over)
        assert r.status_code == 400 and r.json()["error"]["code"] == code, over
    assert len(FakeTerminal.calls) == n


def test_tu10b_label_view_only_known_grades():
    assert termui.label_view(None) is None and termui.label_view({"grade": "X"}) is None
    v = termui.label_view({"grade": "C", "basis": "inherit_request", "turn_ref": "a" * 64, "floor_after": "C", "extra": "무시"})
    assert v == {"grade": "C", "basis": "inherit_request", "floor_after": "C", "turn_ref": "a" * 12 + "…"}


@pytest.mark.skipif(os.getenv("N2SF_TEST_BOTH") != "1", reason="requires both pinned HF models")
def test_both_external_engines_signed_roundtrip(tu, monkeypatch):
    """Use a temporary signed policy and ASGI transports, with real login, catalog and inference."""
    from types import SimpleNamespace

    from backend.node.runtime import NodeRuntime
    from backend.node.serving.engine import PINS
    from lab.services import core_app
    from lab.services.model import additional_engines, primary
    from lab.terminal import client as terminal_client
    from testkit import fixtures
    from testkit.scenarios.test_node_hooks import RuntimeSender

    pins = {PINS[name].id: PINS[name].weights_sha256 for name in ("gpt2", "gemma3")}
    source = fixtures.policy_source

    def policy(**options):
        value = source(**options)
        for dest in value["destinations"]:
            dest["request_models"] = [dest["dest_id"]]
        return value

    monkeypatch.setattr(fixtures, "policy_source", policy)
    world = fixtures.build_world(extra_models=tuple(pins.items()))
    client, token_file = tu
    document = config.STATE_DIR / "documents" / "D-1001.txt"
    document.write_text(world.documents["D-1001"], encoding="utf-8")
    sender = RuntimeSender(world)
    sender.rt = NodeRuntime(key=world.node_keys["NODE-EXT-01"], precheck=world.node_ext, engine=primary(),
                            extra_engines=additional_engines(), swap_engine=lambda: sender.rt.engine, clock=lambda: world.clock[0])
    assert {k: m.model_hash for k, m in sender.rt.engines.items()} == pins
    monkeypatch.setattr(core_app, "runtime", SimpleNamespace(pipeline=world.pipeline.core, devices=None))
    monkeypatch.setattr(core_app, "send", sender)
    monkeypatch.setattr(termui, "Terminal", terminal_client.Terminal)
    monkeypatch.setattr(terminal_client, "load_catalog", lambda state: world.catalog)
    monkeypatch.setattr(terminal_client, "load_signing_key", lambda path: world.user_keys["user-001"])
    gateway = TestClient(core_app.app)

    def chat(headers, **kwargs):
        headers["x-n2sf-terminal-id"] = fixtures.TEST_TERMINAL_ID
        return gateway.post("/v1/chat/completions", headers=headers, **kwargs)

    monkeypatch.setattr(terminal_client.device, "chat", chat)
    assert client.post("/api/document", json={"doc_id": "D-1001"}).status_code == 401
    ready(client, token_file, user=world.token())
    assert set(client.get("/api/info").json()["external_models"]) == set(pins)
    assert client.post("/api/document", json={"doc_id": "D-1001"}).json()["text"] == world.documents["D-1001"]
    for model in ("gpt2", "gemma-3-270m-it", "gpt2"):
        started = time.monotonic()
        response = ask(client, docs=["D-1001"], external_model=model, template="TPL-SUMMARY-01",
                       slots={"length": "3문장", "lang": "한국어로"})
        assert response.status_code == 200
        result = response.json()
        assert result["action"] == "PASS", result.get("codes")
        assert result["answer"] and result["model_id"] == model and result["evidence_check"] == "일치"
        print(f"{model} verified in {time.monotonic() - started:.2f}s")
    assert client.post("/api/logout", json={}).is_success
    assert client.post("/api/document", json={"doc_id": "D-1001"}).status_code == 401
