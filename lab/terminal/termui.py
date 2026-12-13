"""업무 단말 화면(termui). 발표장에서 사람이 그 자리에서 입력한 질문을 기존 Terminal 클라이언트로 게이트웨이에 보내고,
판정(PASS/BLOCK/HOLD)·코드와 한국어 설명·단계별 결과·모델 응답·걸린 시간을 화면에 돌려준다.

게이트웨이를 거치지 않는 길은 없다: 질문은 늘 core 의 /v1/chat/completions(TPL-FREE-01 또는 TPL-QA-DOC-01)로만 간다.
내용 판정은 게이트웨이와 dlp-svc 가 하고 이 화면은 결과를 보일 뿐이다. 게이트웨이에 닿지 못하거나 시간이 지나면
어디에도 보내지 않고 오류 코드만 돌려준다(닫히는 방향).

듣는 곳
  python -m lab.terminal.termui --uds /run/n2sf-ui/termui.sock   VM: 유닉스 소켓만(0660, 그룹 N2SF_UI_GID). PC 는 SSH 전달로 연다
  python -m lab.terminal.termui --host 127.0.0.1 --port 8090      단일 PC: TCP. 0.0.0.0 은 --host 로 직접 줄 때만 쓴다
  python -m lab.terminal.termui check (--uds PATH | --port N)      건강 확인(compose healthcheck). 화면 자산이 없어도 실패
  python -m lab.terminal.termui put-token --out PATH [--kind user] 표준 입력의 토큰 한 줄을 토큰 파일에 원자적으로 쓴다(PC·호스트 쪽)

로그인(FR-OPS-07, lab.terminal.login): 화면에서 Keycloak 계정(lab-user·lab-experimenter)과 비밀번호를 넣는다.
  Keycloak 모드(N2SF_LOGIN_URL 이 렐름 token 끝점): 그 자리에서 토큰을 받는다.
  시험 발급자 모드(기본): 관리 PC 가 넣은 토큰 파일 N2SF_TOKEN_FILE(기본 /run/n2sf-ui/token.json, {"user": "<JWT>",
  "experimenter": "<JWT>"})을 쓰고, 비밀번호는 단말 상태의 대조값(login/accounts.json)과 맞춘다. 파일은 요청마다 다시 읽는다.
토큰은 서버 메모리의 세션에만 있고 브라우저에는 세션 쿠키(HttpOnly, SameSite=Strict, Path=/api)만 간다.
단말에는 발급자 열쇠가 없다(R2-H1). 로그인하지 않았거나 토큰이 만료면 게이트웨이에 보내지 않는다.
Host 허용 목록·Origin 정확 일치(BrowserOrigin), POST 의 Content-Type: application/json 요구는 로그인·로그아웃에도 같다.
기록: 질문 원문과 모델 응답은 서버 로그·파일에 남기지 않는다. 오류는 코드와 짧은 이유만 남긴다.
화면: N2SF_UI_DIR(기본 frontend/dist, 단말 이미지는 /ui)의 termui/index.html 과 그것이 읽는 assets 만 `/` 에서 낸다.

API
  GET  /api/info   단말 ID 의 가린 값, 로그인 방식·세션 상태, 목적지, 템플릿, 시연용 자료(ID·제목·표지 등급), 토큰 파일 상태, 입력 상한
  POST /api/login  {account, password} → 세션 쿠키. 실패는 계정 유무를 가리지 않는 같은 문장(401), 연속 실패가 많으면 429
  POST /api/logout 세션을 닫는다
  POST /api/ask    {text, docs[], declare O|S|C|none, model, transport, template?, slots?} → 판정·코드·설명·단계·
                   응답(PASS 만)·반입 라벨(FR-VER-09)·시간. 로그인 세션이 있어야 한다
  GET  /healthz
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import json
import logging
import os
import socket
import stat
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

import httpx
from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from backend.common import http as safe_http
from backend.common import transfer_probe
from backend.common.attachments import MAX_REGISTERED_DOCS as MAX_DOCS
from backend.common.codes import explain
from backend.common.model_choice import configured_models
from backend.common.service import make_app
from backend.common.webui import StaticUI, default_root
from lab import config
from lab.terminal import login
from lab.terminal.client import ACTION_KO, Terminal
from lab.terminal.login import jwt_exp

log = logging.getLogger("n2sf.termui")

APP = "termui"
DEFAULT_TOKEN_FILE = "/run/n2sf-ui/token.json"
DEFAULT_PORT = 8090
MAX_TEXT = 2000  # 질문 글자 수 상한(코드 포인트)
MAX_BODY = 16 * 1024  # 요청 본문 상한(공용 BodyLimit 으로 읽기 전에 끊는다)
MAX_TOKEN_FILE = 64 * 1024
MAX_INFLIGHT = 4  # 동시에 게이트웨이로 보내는 질문 수
EXPIRY_SLACK = 5  # 만료 몇 초 전이면 만료로 본다(보내는 사이 만료 방지)
DECLARES = {"O": "O", "S": "S", "C": "C", "none": None}
TRANSPORTS = ("ohttp", "ohttp-only", "plain")
OHTTP = ("ohttp", "ohttp-only")
STOP_RESULTS = ("block", "hold", "error")
TOKEN_MESSAGE = "인증 정보가 없거나 만료되었습니다. 관리 PC에서 갱신하세요."
LOGIN_MESSAGE = "계속하려면 다시 로그인하세요."

# 시연용 자료의 표시 제목과 표지 등급(lab/datasets/registry_source.json 과 같은 값). 자료에 붙은 표지를 보이고 그대로 신고할 뿐이며,
# 등급 판정은 게이트웨이(등록부)와 dlp-svc 가 한다. 표에 없는 자료는 제목 없이 ID 와 '표지 없음'으로 보인다.
DOC_LABELS: dict[str, tuple[str, str]] = {
    "D-1001": ("보도자료: 하반기 시민 안전 교육", "O"),
    "D-1002": ("공개 통계: 시민안전 교육 참여", "O"),
    "D-2001": ("내부 검토: 교육 위탁 사업자 선정", "S"),
    "D-2002": ("민원 처리 대상자 명단(가명)", "S"),
    "D-3001": ("대외비 시험 문서(합성)", "C"),
}
DESTINATIONS = (
    {"model": config.EXT_MODEL, "label": "외부 AI(ext-ai)"},
    {"model": config.INT_MODEL, "label": "기관 내부 AI(int-ai)"},
)
# 고를 수 있는 템플릿(카탈로그 backend/catalog/data/templates.json 의 ID, 칸 값은 slot_types.json 의 열거값과 같다).
# docs: none = 자료를 붙이지 않음, required = 하나 이상. 자동(auto)은 자료가 있으면 TPL-QA-DOC-01, 없으면 TPL-FREE-01.
TEMPLATES: dict[str, dict] = {
    "TPL-FREE-01": {"title": "자유 질문", "docs": "none", "slots": {}},
    "TPL-QA-DOC-01": {"title": "자료 근거 질의응답", "docs": "required", "slots": {}},
    "TPL-SUMMARY-01": {"title": "자료 요약", "docs": "required",
                       "slots": {"length": ("3문장", "5문장", "한 문단"), "lang": ("한국어로", "영어로")}},
}
TRANSPORT_LABELS = (
    {"id": "ohttp", "label": "OHTTP(기본)"},
    {"id": "ohttp-only", "label": "경로 ② 실험(OHTTP 단독, 실험 정책·실험자 토큰)"},
    {"id": "plain", "label": "경로 ① 실험(평문, 실험 정책·실험자 토큰)"},
)

def allowed_hosts() -> tuple[str, ...]:
    extra = [item.strip() for item in os.environ.get("N2SF_UI_ALLOWED_HOSTS", "").split(",")]
    if any(":" in host for host in extra):
        log.warning("N2SF_UI_ALLOWED_HOSTS 에 호스트 이름만 쓴다. 포트가 포함된 항목은 무시한다.")
    return ("127.0.0.1", "localhost", *(host for host in extra if host and ":" not in host))


app = make_app("termui", max_body=MAX_BODY, ui_headers=True, allowed_hosts=allowed_hosts())
_slots = asyncio.Semaphore(MAX_INFLIGHT)


def ui_root() -> Path:
    env = os.environ.get("N2SF_UI_DIR")
    return Path(env) if env else default_root()


ui = StaticUI(ui_root(), (APP,))


def ui_built() -> bool:
    return ui.response(f"{APP}/index.html").status_code == 200


# 토큰 ----------------------------------------------------------------------------------------------


def token_path() -> Path:
    return Path(os.environ.get("N2SF_TOKEN_FILE") or DEFAULT_TOKEN_FILE)


@dataclass(frozen=True)
class TokenState:
    state: str  # ok | missing | expired | invalid
    token: str | None = None
    exp: int | None = None

    def view(self) -> dict:
        return {"state": self.state, "expires_at": self.exp}


def read_token(kind: str = "user", now: float | None = None) -> TokenState:
    """토큰 파일을 요청마다 다시 읽는다(PC 가 바꿔 넣으면 재기동 없이 반영). 값은 돌려주되 어디에도 기록하지 않는다."""
    path = token_path()
    try:
        with path.open("rb") as f:
            raw = f.read(MAX_TOKEN_FILE + 1)
    except FileNotFoundError:
        return TokenState("missing")
    except OSError:
        return TokenState("invalid")
    if len(raw) > MAX_TOKEN_FILE:
        return TokenState("invalid")
    try:
        data = json.loads(raw)
    except ValueError:
        return TokenState("invalid")
    value = data.get(kind) if isinstance(data, dict) else None
    if not isinstance(value, str) or not value.strip():
        return TokenState("missing")
    value = value.strip()
    exp = jwt_exp(value)
    if exp is None:
        return TokenState("invalid")
    if exp <= (time.time() if now is None else now) + EXPIRY_SLACK:
        return TokenState("expired", exp=exp)
    return TokenState("ok", value, exp)


def write_token_file(out: Path, token: str, kind: str = "user") -> None:
    """토큰 파일의 kind 칸만 바꾼다(다른 칸은 user·experimenter 만 남긴다). 같은 폴더의 임시 파일에 쓰고 바꿔 끼워
    읽는 쪽이 반쯤 쓴 파일을 보지 않게 한다. 권한은 0640. 관리자 토큰은 단말 토큰 파일에 두지 않는다."""
    if kind not in ("user", "experimenter"):
        raise ValueError("단말 토큰 파일에는 user·experimenter 만 둔다")
    if jwt_exp(token) is None:
        raise ValueError("JWT 형식(exp 포함)이 아니다")
    out.parent.mkdir(parents=True, exist_ok=True)
    data: dict[str, str] = {}
    with contextlib.suppress(OSError, ValueError):
        old = json.loads(out.read_text(encoding="utf-8"))
        if isinstance(old, dict):
            data = {k: v for k, v in old.items() if k in ("user", "experimenter") and isinstance(v, str)}
    data[kind] = token
    fd, tmp = tempfile.mkstemp(prefix=".token-", dir=out.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            json.dump(data, f)
        with contextlib.suppress(OSError):
            os.chmod(tmp, 0o640)
        os.replace(tmp, out)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


# 질문 -----------------------------------------------------------------------------------------------


class BadInput(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(code)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Question:
    text: str
    docs: tuple[str, ...]
    declare: str | None
    model: str
    transport: str
    template: str | None = None
    slots: tuple[tuple[str, str], ...] = ()
    external_model: str | None = None


def parse_question(raw: bytes, known_docs: set[str]) -> Question:
    """입력 형식·상한 확인. 오류 문장에 입력을 되풀이하지 않는다."""
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise BadInput("bad_json", "요청 내용을 읽을 수 없습니다.") from exc
    if not isinstance(data, dict):
        raise BadInput("bad_json", "요청 형식을 확인하세요.")
    text = data.get("text")
    if not isinstance(text, str) or not text.strip():
        raise BadInput("empty_text", "질문을 입력하세요.")
    if len(text) > MAX_TEXT:
        raise BadInput("too_long", f"질문은 {MAX_TEXT}자까지 입력할 수 있습니다.")
    if "\x00" in text:
        raise BadInput("bad_text", "질문에 사용할 수 없는 문자가 포함되어 있습니다.")
    docs = data.get("docs", [])
    if not isinstance(docs, list) or not all(isinstance(d, str) for d in docs):
        raise BadInput("bad_docs", "첨부 목록을 확인하세요.")
    if len(docs) > MAX_DOCS or len(set(docs)) != len(docs):
        raise BadInput("bad_docs", f"같은 자료를 중복해서 첨부할 수 없습니다. 최대 {MAX_DOCS}개까지 선택하세요.")
    if any(d not in known_docs for d in docs):
        raise BadInput("unknown_doc", "선택한 자료를 찾을 수 없습니다. 등록 목록을 다시 확인하세요.")
    declare = data.get("declare", "O")
    if declare not in DECLARES:
        raise BadInput("bad_declare", "신고 등급은 O, S, C 또는 미지정 중에서 선택하세요.")
    model = data.get("model", config.EXT_MODEL)
    if model not in (d["model"] for d in DESTINATIONS):
        raise BadInput("bad_model", "목적지를 다시 선택하세요.")
    transport = data.get("transport", "ohttp")
    if transport not in TRANSPORTS:
        raise BadInput("bad_transport", "전송 경로를 다시 선택하세요.")
    selected = data.get("external_model")
    if "external_model" in data and (model != config.EXT_MODEL or transport != "ohttp" or selected not in configured_models()):
        raise BadInput("bad_external_model", "이 경로에서 선택할 수 없는 모델입니다.")
    template = data.get("template")
    if template in (None, "auto"):
        template = None
    elif template not in TEMPLATES:
        raise BadInput("bad_template", "템플릿을 다시 선택하세요.")
    slots: dict = data.get("slots") or {}
    if not isinstance(slots, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in slots.items()):
        raise BadInput("bad_slots", "템플릿 항목을 확인하세요.")
    if template is not None:
        spec = TEMPLATES[template]
        if spec["docs"] == "none" and docs:
            raise BadInput("template_docs", "첨부를 해제하거나 다른 템플릿을 선택하세요.")
        if spec["docs"] == "required" and not docs:
            raise BadInput("template_docs", "이 템플릿에는 자료가 한 개 이상 필요합니다.")
        if set(slots) != set(spec["slots"]) or any(slots[k] not in spec["slots"][k] for k in slots):
            raise BadInput("bad_slots", "각 항목의 목록에서 값을 선택하세요.")
    elif slots:
        raise BadInput("bad_slots", "세부 항목을 지정하려면 먼저 템플릿을 선택하세요.")
    return Question(text, tuple(docs), DECLARES[declare], model, transport, template, tuple(sorted(slots.items())), selected)


def mask(value: str | None, head: int = 4) -> str | None:
    """화면 표시용 가린 값. 원값은 내지 않는다."""
    if not value:
        return None
    if len(value) <= head:
        return "*" * len(value)
    return f"{value[:head]}…"


def short_ref(ref: str | None) -> str | None:
    return f"{ref[:12]}…" if isinstance(ref, str) and len(ref) > 12 else ref


def document_paths() -> dict[str, Path]:
    """단말에 배포된 일반 파일만 사용한다. 사용자 입력으로 경로를 만들지 않는다."""
    folder = config.STATE_DIR / "documents"
    try:
        return {p.stem: p for p in sorted(folder.glob("*.txt")) if not p.is_symlink() and p.is_file()}
    except OSError:
        return {}


def terminal_documents() -> list[str]:
    return list(document_paths())


def document_info(doc_id: str) -> dict:
    title, grade = DOC_LABELS.get(doc_id, (doc_id, None))
    return {"doc_id": doc_id, "title": title, "grade": grade}


def answer_view(reply, elapsed_ms: float) -> dict:
    stages = [{"stage": str(s.get("stage")), "result": str(s.get("result")), "codes": [str(c) for c in s.get("codes") or []]} for s in reply.stages]
    stopped = next((s["stage"] for s in stages if s["result"] in STOP_RESULTS), None)
    passed = reply.action == "PASS"
    return {
        "action": reply.action,
        "action_ko": ACTION_KO.get(reply.action, "?"),
        "codes": list(reply.codes),
        "explain": [{k: e[k] for k in ("code", "stage", "action", "meaning", "control_id")} for e in explain(list(reply.codes))],
        "notices": [n for n in reply.notices if isinstance(n, str)],
        "grade": reply.grade,
        "stages": stages,
        "stopped_at": stopped,
        "answer": reply.content if passed and isinstance(reply.content, str) else None,
        "model_id": reply.model_id if passed else None,
        "elapsed_ms": round(elapsed_ms),
        "gateway_ms": reply.latency_ms,
        "request_ref": short_ref(reply.request_ref),
        "transport": reply.transport,
        "ohttp": reply.transport in OHTTP,
        "experimental": reply.experimental,
        "evidence_check": reply.evidence_check,
        "label": label_view(reply.label) if passed else None,
        "template": reply.template,
        "sdpn": sdpn_view(reply.sdpn),
        "routed_dest": reply.routed_dest,
    }


def sdpn_view(plan: object) -> dict | None:
    """SDPN 결정 요약에서 화면에 필요한 칸만(값의 형식만 확인한다)."""
    if not isinstance(plan, dict):
        return None
    trust = plan.get("trust")
    return {"decision": str(plan.get("decision") or ""), "reason_ko": str(plan.get("reason_ko") or ""),
            "route": plan.get("route") if plan.get("route") in ("ext", "int") else None,
            "code": plan.get("code") if isinstance(plan.get("code"), str) else None,
            "trust": round(float(trust), 4) if isinstance(trust, (int, float)) and not isinstance(trust, bool) else None,
            "level": plan.get("level") if plan.get("level") in ("high", "mid", "low") else None}


def label_view(label: object) -> dict | None:
    """게이트웨이가 붙인 반입 라벨(n2sf.label, FR-VER-09)에서 화면에 필요한 칸만. 형식이 아니면 None."""
    if not isinstance(label, dict) or label.get("grade") not in ("O", "S", "C"):
        return None
    return {"grade": label["grade"], "basis": str(label.get("basis") or ""), "floor_after": label.get("floor_after"),
            "turn_ref": short_ref(label.get("turn_ref"))}


class GatewayError(RuntimeError):
    pass


def send_question(q: Question, token: str, experimenter: bool) -> dict:
    """게이트웨이 한 번 호출. 실패는 코드만 남기고 GatewayError 로 닫는다(원문을 로그에 남기지 않는다)."""
    started = time.perf_counter()
    try:
        t = Terminal(experimenter=experimenter, token=token)
        body = t.question(q.text, q.docs, q.declare, q.model, doc_grades={d: g for d, (_, g) in DOC_LABELS.items()},
                          template=q.template, slots=dict(q.slots))
        if q.external_model:
            body["external_model"] = q.external_model
        tx = transfer_probe.sent(t, q, body)
        reply = t.send(body, transport=q.transport)
        transfer_probe.returned(tx, reply)
    except (httpx.HTTPError, safe_http.UnsafeResponse) as exc:
        log.warning("termui: 게이트웨이 호출 실패(%s)", type(exc).__name__)
        raise GatewayError("gateway_unreachable") from None
    except (ValueError, KeyError, TypeError, IndexError, OSError) as exc:
        log.warning("termui: 응답 처리 실패(%s)", type(exc).__name__)
        raise GatewayError("gateway_error") from None
    return answer_view(reply, (time.perf_counter() - started) * 1000)


def _err(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message}}, status_code=status)


def login_provider():
    url = os.environ.get("N2SF_LOGIN_URL", "").strip()
    if url:
        return login.KeycloakLogin(url)
    return login.AccountBook(lambda: config.STATE_DIR / login.ACCOUNTS_FILE, read_token)


sessions = login.Sessions(login_provider())
limiter = login.LoginLimiter()


def _json_only(request: Request) -> JSONResponse | None:
    types = request.headers.getlist("content-type")
    if len(types) != 1 or types[0].split(";", 1)[0].strip().lower() != "application/json":
        return _err(415, "unsupported_media_type", "요청 형식을 확인하세요. JSON만 지원합니다.")
    return None


def _session(request: Request) -> login.Session | None:
    return sessions.get(request.cookies.get(login.COOKIE))


def _set_cookie(response: JSONResponse, sid: str, max_age: int) -> None:
    response.set_cookie(login.COOKIE, sid, max_age=max(1, max_age), path=login.COOKIE_PATH, httponly=True, samesite="strict")


def _clear_cookie(response: JSONResponse) -> None:
    response.delete_cookie(login.COOKIE, path=login.COOKIE_PATH, httponly=True, samesite="strict")


def parse_login(raw: bytes) -> tuple[str, str]:
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise BadInput("bad_json", "요청 내용을 읽을 수 없습니다.") from exc
    account = data.get("account") if isinstance(data, dict) else None
    password = data.get("password") if isinstance(data, dict) else None
    if not isinstance(account, str) or not account or len(account) > login.MAX_ACCOUNT_CHARS:
        raise BadInput("bad_account", "계정을 입력하세요.")
    if not isinstance(password, str) or not password or len(password) > login.MAX_PASSWORD_CHARS:
        raise BadInput("bad_password", "비밀번호를 입력하세요.")
    return account, password


@app.get("/healthz")
async def healthz():
    return {"ok": True, "ui": ui_built(), "token": read_token().state}


@app.get("/api/info")
async def info(request: Request):
    user = read_token("user")
    session = await run_in_threadpool(_session, request)
    return {
        "terminal": mask(config.TERMINAL_ID),
        "token": user.view(),
        "login": {"mode": sessions.provider.mode, "accounts": list(login.TERMINAL_ACCOUNTS)},
        "session": session.view() if session else {"state": "none", "account": None, "expires_at": None, "experimenter": False},
        "experimenter": bool(session and session.view()["experimenter"]),
        "templates": [{"id": tid, "title": t["title"], "docs": t["docs"], "slots": [{"name": k, "values": list(v)} for k, v in t["slots"].items()]}
                      for tid, t in TEMPLATES.items()],
        "destinations": list(DESTINATIONS),
        "external_models": configured_models(),
        "documents": [document_info(d) for d in terminal_documents()],
        "declares": list(DECLARES),
        "transports": list(TRANSPORT_LABELS),
        "model_display": True,  # 게이트웨이가 반입 검증을 통과한 응답의 모델 ID 를 돌려준다(core 의 n2sf.model_id)
        "limits": {"text_chars": MAX_TEXT, "docs": MAX_DOCS},
    }


@app.post("/api/document")
async def preview_document(request: Request):
    """로그인한 단말에서만 등록 자료를 읽는다. URL, 캐시, 관제 이벤트에 본문을 남기지 않는다."""
    if (bad := _json_only(request)) is not None:
        return bad
    if await run_in_threadpool(_session, request) is None:
        return _err(401, "login_required", LOGIN_MESSAGE)
    try:
        data = await request.json()
    except (ValueError, UnicodeError):
        return _err(400, "bad_json", "자료 번호를 확인하세요.")
    doc_id = data.get("doc_id") if isinstance(data, dict) else None
    ref = document_paths().get(doc_id) if isinstance(doc_id, str) else None
    if ref is None:
        return _err(404, "unknown_doc", "등록된 자료가 없습니다.")
    try:
        text = await run_in_threadpool(ref.read_text, encoding="utf-8")
    except (OSError, UnicodeError):
        return _err(404, "unavailable", "자료를 읽을 수 없습니다.")
    return JSONResponse({**document_info(doc_id), "text": text}, headers={"Cache-Control": "no-store"})


@app.post("/api/login")
async def do_login(request: Request):
    if (bad := _json_only(request)) is not None:
        return bad
    raw = await request.body()
    try:
        account, password = parse_login(raw)
    except BadInput as exc:
        return _err(400, exc.code, exc.message)
    if limiter.blocked():
        return _err(429, "login_locked", "로그인 시도 횟수를 초과했습니다. 1분 후 다시 시도하세요.")
    try:
        grant = await run_in_threadpool(sessions.provider.login, account, password)
    except login.LoginError as exc:
        if exc.code == "login_failed":
            limiter.failed()
            log.warning("termui: 로그인 실패")
        return _err(exc.status, exc.code, exc.message)
    sid = sessions.open(grant)
    session = await run_in_threadpool(sessions.get, sid)
    if session is None:
        return _err(401, "token_expired", TOKEN_MESSAGE)
    response = JSONResponse({"session": session.view()})
    _set_cookie(response, sid, int(grant.exp - time.time()))
    return response


@app.post("/api/logout")
async def do_logout(request: Request):
    if (bad := _json_only(request)) is not None:
        return bad
    sessions.close(request.cookies.get(login.COOKIE))
    response = JSONResponse({"session": {"state": "none", "account": None, "expires_at": None, "experimenter": False}})
    _clear_cookie(response)
    return response


@app.post("/api/ask")
async def ask(request: Request):
    if (bad := _json_only(request)) is not None:
        return bad
    raw = await request.body()
    try:
        q = parse_question(raw, set(terminal_documents()))
    except BadInput as exc:
        return _err(400, exc.code, exc.message)
    session = await run_in_threadpool(_session, request)
    if session is None:
        return _err(401, "login_required", LOGIN_MESSAGE)
    if _slots.locked():
        return _err(429, "busy", "처리 중인 요청이 많습니다. 잠시 후 다시 시도하세요.")
    async with _slots:
        try:
            return await run_in_threadpool(send_question, q, session.grant.access, session.view()["experimenter"])
        except GatewayError as exc:
            return _err(502, str(exc), "게이트웨이 응답을 확인할 수 없습니다. 다시 보내기 전에 관제 기록을 확인하세요.")


@app.get("/")
async def index():
    return ui.response(f"{APP}/index.html")


@app.get("/assets/{name}")
async def asset(name: str):
    return ui.response(f"assets/{name}")


# 소켓 ------------------------------------------------------------------------------------------------


def clear_stale_socket(path: Path) -> None:
    """옛 소켓만 지운다. 소켓이 아닌 파일이면 지우지 않고, 다른 서버가 듣고 있으면 멈춘다."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(st.st_mode):
        raise SystemExit(f"{path} 는 소켓이 아니다. 지우지 않고 멈춘다")
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    probe.settimeout(1.0)
    try:
        probe.connect(str(path))
    except (ConnectionRefusedError, FileNotFoundError):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
        return
    except OSError as exc:
        raise SystemExit(f"{path} 의 상태를 알 수 없다({type(exc).__name__}). 지우지 않고 멈춘다") from None
    finally:
        probe.close()
    raise SystemExit(f"{path} 로 이미 다른 서버가 듣고 있다")


def bind_unix(path: Path, gid: int | None) -> socket.socket:
    """소켓 파일을 처음부터 0660 으로 만들고(umask), 그룹을 gid 로 맞춘다. 실패하면 소켓을 지우고 멈춘다."""
    if not path.parent.is_dir():
        raise SystemExit(f"소켓 폴더가 없다: {path.parent}")
    clear_stale_socket(path)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old = os.umask(0o117)
    try:
        sock.bind(str(path))
    finally:
        os.umask(old)
    try:
        if gid is not None:
            os.chown(path, -1, gid)
        os.chmod(path, 0o660)
    except OSError as exc:
        sock.close()
        with contextlib.suppress(OSError):
            os.unlink(path)
        raise SystemExit(f"소켓 권한·그룹을 맞추지 못했다({type(exc).__name__}). 컨테이너에 group_add 로 N2SF_UI_GID 를 준다") from None
    return sock


def ui_gid() -> int | None:
    value = os.environ.get("N2SF_UI_GID", "").strip()
    if not value:
        return None
    if not value.isdigit():
        raise SystemExit("N2SF_UI_GID 는 숫자 그룹 ID 다")
    return int(value)


def _server(**kw):
    import uvicorn

    return uvicorn.Server(uvicorn.Config(app, log_level="warning", access_log=False, server_header=False, date_header=False,
                                         proxy_headers=False, **kw))


def serve(argv: list[str]) -> None:
    ap = argparse.ArgumentParser(prog="python -m lab.terminal.termui")
    ap.add_argument("--uds", default=None, help="유닉스 소켓 경로(VM). 주면 TCP 로 듣지 않는다")
    ap.add_argument("--host", default=None, help="TCP 주소(기본 127.0.0.1). 0.0.0.0 은 직접 줄 때만")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    a = ap.parse_args(argv)
    if not ui_built():
        log.warning("termui: 화면 자산이 없다(%s). cd frontend && npm run build", ui_root())
    if not a.uds:
        _server(host=a.host or "127.0.0.1", port=a.port).run()
        return
    if a.host is not None:
        ap.error("--uds 와 --host 를 함께 줄 수 없다")
    if not hasattr(socket, "AF_UNIX"):
        ap.error("이 운영체제에서는 유닉스 소켓을 쓸 수 없다")
    path = Path(a.uds)
    sock = bind_unix(path, ui_gid())
    inode = os.stat(path).st_ino
    try:
        _server().run(sockets=[sock])
    finally:
        sock.close()
        with contextlib.suppress(OSError):
            if os.stat(path).st_ino == inode:
                os.unlink(path)


def check(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="python -m lab.terminal.termui check")
    ap.add_argument("--uds", default=None)
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    a = ap.parse_args(argv)
    transport = httpx.HTTPTransport(uds=a.uds) if a.uds else None
    base = "http://127.0.0.1" if a.uds else f"http://127.0.0.1:{a.port}"
    try:
        with httpx.Client(transport=transport, timeout=2.0) as client:
            r = safe_http.request(client, "GET", f"{base}/healthz", max_bytes=4096)
        body = r.json()
        return 0 if r.status_code == 200 and body.get("ok") is True and body.get("ui") is True else 1
    except Exception:  # 건강 확인은 종료 코드만 남긴다
        return 1


def put_token(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="python -m lab.terminal.termui put-token")
    ap.add_argument("--out", required=True)
    ap.add_argument("--kind", default="user", choices=["user", "experimenter"])
    a = ap.parse_args(argv)
    token = sys.stdin.readline().strip()
    try:
        write_token_file(Path(a.out), token, a.kind)
    except ValueError as exc:
        print(f"토큰 파일을 쓰지 않았다: {exc}", file=sys.stderr)
        return 2
    print(f"토큰({a.kind})을 {a.out} 에 썼다. 만료 {time.strftime('%H:%M:%S', time.localtime(jwt_exp(token) or 0))}")
    return 0


def main(argv: list[str] | None = None) -> None:
    args = list(sys.argv[1:] if argv is None else argv)
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s %(message)s")
    if args and args[0] == "check":
        sys.exit(check(args[1:]))
    if args and args[0] == "put-token":
        sys.exit(put_token(args[1:]))
    serve(args)


if __name__ == "__main__":
    main()
