"""업무 단말 화면 서버(lab.terminal.termui) 시험.

TU01 토큰 없음·만료·형식 오류면 게이트웨이에 보내지 않고 401 과 안내 문구를 돌려준다. 토큰 파일은 요청마다 다시 읽는다
TU02 PASS·BLOCK 응답 형식(판정·코드·사전 설명·단계·멈춘 단계·응답은 PASS 만·모델 ID·시간·가린 참조값·OHTTP 여부)
TU03 질문 원문·모델 응답이 서버 로그에 남지 않는다(성공·게이트웨이 실패 모두). 오류는 코드만
TU04 입력 상한(글자 수·자료 수·본문 크기)과 형식 오류, 모르는 자료·목적지·전송 경로
TU05 질문은 Terminal 클라이언트로만 나가고 자료 표지 등급을 그대로 신고한다(진짜 게이트웨이 경로는 로컬 실행에서 본다)
TU06 /api/info 는 단말 ID 를 가린 값으로만 보이고, 보안 헤더(CSP 등)를 붙인다. TCP 기본은 127.0.0.1
TU07 유닉스 소켓: 0660·그룹, 옛 소켓만 지우고 소켓이 아닌 파일·듣고 있는 소켓은 지우지 않는다(유닉스에서만)
TU08 put-token 은 user·experimenter 칸만 원자적으로 쓰고 관리자 토큰 칸을 두지 않는다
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
from lab.terminal import termui
from lab.terminal.client import Reply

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

    def question(self, text, docs=(), declare="O", model=config.EXT_MODEL, doc_grades=None):
        FakeTerminal.calls.append({"text": text, "docs": list(docs), "declare": declare, "model": model, "doc_grades": doc_grades,
                                   "experimenter": self.experimenter, "token": self.token})
        return {"n2sf": {"template_id": "TPL-QA-DOC-01" if docs else "TPL-FREE-01"}}

    def send(self, body, transport="ohttp"):
        FakeTerminal.calls[-1]["transport"] = transport
        if FakeTerminal.error is not None:
            raise FakeTerminal.error
        return FakeTerminal.reply


def reply_pass() -> Reply:
    return Reply(200, "PASS", [], "O", notices=[], content=f"{MARK_A} <b>굵게</b>", transport="ohttp", evidence_check="ok",
                 stages=[{"stage": s, "result": "pass", "codes": []} for s in ALL], request_ref="9" * 64, latency_ms=412.5,
                 model_id="lab-ext-1")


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
    FakeTerminal.calls, FakeTerminal.reply, FakeTerminal.error = [], reply_pass(), None
    with TestClient(termui.app, base_url="http://127.0.0.1:18090") as client:
        yield client, token_file


def put(token_file: Path, **tokens: str) -> None:
    token_file.write_text(json.dumps(tokens), encoding="utf-8")


def ask(client, **over):
    body = {"text": "교육 일정을 정리해 주세요.", "docs": [], "declare": "O", "model": "ext-ai", "transport": "ohttp", **over}
    return client.post("/api/ask", json=body)


# TU01 ------------------------------------------------------------------------------------------------


def test_tu01_missing_expired_or_bad_token_is_refused_without_sending(tu):
    client, token_file = tu
    r = ask(client)
    assert r.status_code == 401 and r.json()["error"] == {"code": "token_missing", "message": termui.TOKEN_MESSAGE}
    assert client.get("/api/info").json()["token"]["state"] == "missing"
    put(token_file, user=jwt(time.time() - 10))
    r = ask(client)
    assert r.status_code == 401 and r.json()["error"]["code"] == "token_expired"
    assert client.get("/api/info").json()["token"]["state"] == "expired"
    put(token_file, user=jwt(time.time() + 3))  # 만료 직전(여유 5초 안)도 만료로 본다
    assert ask(client).json()["error"]["code"] == "token_expired"
    token_file.write_text("{not json", encoding="utf-8")
    assert ask(client).json()["error"]["code"] == "token_invalid"
    put(token_file, user="not-a-jwt")
    assert ask(client).json()["error"]["code"] == "token_invalid"
    assert FakeTerminal.calls == []  # 어느 경우에도 게이트웨이로 보내지 않았다
    # PC 가 토큰 파일을 바꿔 넣으면 다시 띄우지 않아도 다음 요청부터 쓴다
    good = jwt(time.time() + 300)
    put(token_file, user=good)
    assert client.get("/api/info").json()["token"]["state"] == "ok"
    assert ask(client).status_code == 200
    assert FakeTerminal.calls[-1]["token"] == good and FakeTerminal.calls[-1]["experimenter"] is False


def test_tu01b_experiment_transport_uses_experimenter_token_only_when_present(tu):
    client, token_file = tu
    user, exp = jwt(time.time() + 300, kind="u"), jwt(time.time() + 300, kind="e")
    put(token_file, user=user)
    assert ask(client, transport="plain").status_code == 200
    assert FakeTerminal.calls[-1]["token"] == user and FakeTerminal.calls[-1]["experimenter"] is False  # 게이트웨이가 역할로 거른다
    put(token_file, user=user, experimenter=exp)
    assert client.get("/api/info").json()["experimenter"] is True
    assert ask(client, transport="ohttp-only").status_code == 200
    assert FakeTerminal.calls[-1]["token"] == exp and FakeTerminal.calls[-1]["experimenter"] is True
    assert ask(client).status_code == 200  # 기본 경로는 언제나 사용자 토큰
    assert FakeTerminal.calls[-1]["token"] == user


# TU02 ------------------------------------------------------------------------------------------------


def test_tu02_pass_and_block_response_shape(tu):
    client, token_file = tu
    put(token_file, user=jwt(time.time() + 300))
    r = ask(client)
    assert r.status_code == 200
    a = r.json()
    assert a["action"] == "PASS" and a["codes"] == [] and a["stopped_at"] is None
    assert a["answer"] == f"{MARK_A} <b>굵게</b>"  # 서버는 글자 그대로 돌려주고 화면이 텍스트로만 그린다
    assert a["model_id"] == "lab-ext-1" and a["ohttp"] is True and a["transport"] == "ohttp" and a["gateway_ms"] == 412.5
    assert isinstance(a["elapsed_ms"], int) and a["elapsed_ms"] >= 0
    assert a["request_ref"] == "9" * 12 + "…"
    assert [s["stage"] for s in a["stages"]] == list(ALL)
    FakeTerminal.reply = reply_block()
    b = ask(client).json()
    assert b["action"] == "BLOCK" and b["codes"] == ["I-EVD", "B-GRD"] and b["stopped_at"] == "dlp"
    assert b["answer"] is None and b["model_id"] is None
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
    put(token_file, user=jwt(time.time() + 300))
    caplog.set_level(logging.DEBUG)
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
        ({"docs": ["D-1001", "D-3001", "D-1001", "D-3001"]}, "bad_docs"),
        ({"docs": ["D-9999"]}, "unknown_doc"),
        ({"docs": ["../core/keys/store_key"]}, "unknown_doc"),
        ({"declare": "X"}, "bad_declare"),
        ({"model": "evil-ai"}, "bad_model"),
        ({"transport": "carrier-pigeon"}, "bad_transport"),
    ],
)
def test_tu04_input_limits_and_format(tu, over, code):
    client, token_file = tu
    put(token_file, user=jwt(time.time() + 300))
    r = ask(client, **over)
    assert r.status_code == 400 and r.json()["error"]["code"] == code
    assert FakeTerminal.calls == []


def test_tu04b_text_at_limit_passes_and_body_size_is_capped(tu):
    client, token_file = tu
    put(token_file, user=jwt(time.time() + 300))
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
])
def test_tu04b_rejects_untrusted_browser_requests(tu, path, headers, status):
    client, token_file = tu
    put(token_file, user=jwt(time.time() + 300))
    response = client.request("POST" if path.endswith("ask") else "GET", path,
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
    put(token_file, user=jwt(time.time() + 300))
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
    put(token_file, user=jwt(time.time() + 300))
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
    assert info["limits"] == {"text_chars": termui.MAX_TEXT, "docs": termui.MAX_DOCS} and info["model_display"] is True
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
