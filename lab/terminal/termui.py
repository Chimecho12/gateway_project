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

토큰: N2SF_TOKEN_FILE(기본 /run/n2sf-ui/token.json, {"user": "<JWT>", "experimenter": "<JWT>"})을 요청마다 다시 읽는다.
단말에는 발급자 열쇠가 없다(R2-H1). 토큰이 없거나 만료면 게이트웨이에 보내지 않고 "토큰 없음·만료"를 알린다.
기록: 질문 원문과 모델 응답은 서버 로그·파일에 남기지 않는다. 오류는 코드와 짧은 이유만 남긴다.
화면: N2SF_UI_DIR(기본 frontend/dist, 단말 이미지는 /ui)의 termui/index.html 과 그것이 읽는 assets 만 `/` 에서 낸다.

API
  GET  /api/info   단말 ID 의 가린 값, 목적지, 시연용 자료(ID·제목·표지 등급), 토큰 상태, 입력 상한
  POST /api/ask    {text, docs[], declare O|S|C|none, model, transport} → 판정·코드·설명·단계·응답(PASS 만)·시간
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
from backend.common.codes import explain
from backend.common.service import make_app
from backend.common.webui import StaticUI, default_root
from lab import config
from lab.terminal.client import ACTION_KO, Terminal

log = logging.getLogger("n2sf.termui")

APP = "termui"
DEFAULT_TOKEN_FILE = "/run/n2sf-ui/token.json"
DEFAULT_PORT = 8090
MAX_TEXT = 2000  # 질문 글자 수 상한(코드 포인트)
MAX_DOCS = 3
MAX_BODY = 16 * 1024  # 요청 본문 상한(공용 BodyLimit 으로 읽기 전에 끊는다)
MAX_TOKEN_FILE = 64 * 1024
MAX_INFLIGHT = 4  # 동시에 게이트웨이로 보내는 질문 수
EXPIRY_SLACK = 5  # 만료 몇 초 전이면 만료로 본다(보내는 사이 만료 방지)
DECLARES = {"O": "O", "S": "S", "C": "C", "none": None}
TRANSPORTS = ("ohttp", "ohttp-only", "plain")
OHTTP = ("ohttp", "ohttp-only")
STOP_RESULTS = ("block", "hold", "error")
TOKEN_MESSAGE = "토큰 없음·만료, PC 에서 다시 넣으세요"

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


def jwt_exp(token: str) -> int | None:
    """표시·사전 확인용으로만 만료 시각을 읽는다. 서명은 게이트웨이가 확인한다."""
    parts = token.split(".")
    if len(parts) != 3 or not parts[1]:
        return None
    try:
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (ValueError, TypeError):
        return None
    exp = payload.get("exp") if isinstance(payload, dict) else None
    return exp if type(exp) is int else None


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


def parse_question(raw: bytes, known_docs: set[str]) -> Question:
    """입력 형식·상한 확인. 오류 문장에 입력을 되풀이하지 않는다."""
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise BadInput("bad_json", "JSON 본문이 아니다") from exc
    if not isinstance(data, dict):
        raise BadInput("bad_json", "JSON 객체가 아니다")
    text = data.get("text")
    if not isinstance(text, str) or not text.strip():
        raise BadInput("empty_text", "질문을 입력한다")
    if len(text) > MAX_TEXT:
        raise BadInput("too_long", f"질문은 {MAX_TEXT}자까지다")
    if "\x00" in text:
        raise BadInput("bad_text", "질문에 쓸 수 없는 문자가 있다")
    docs = data.get("docs", [])
    if not isinstance(docs, list) or not all(isinstance(d, str) for d in docs):
        raise BadInput("bad_docs", "자료 목록 형식이 아니다")
    if len(docs) > MAX_DOCS or len(set(docs)) != len(docs):
        raise BadInput("bad_docs", f"자료는 서로 다른 것으로 {MAX_DOCS}개까지다")
    if any(d not in known_docs for d in docs):
        raise BadInput("unknown_doc", "업무 단말에 없는 자료다")
    declare = data.get("declare", "O")
    if declare not in DECLARES:
        raise BadInput("bad_declare", "등급 선언은 O, S, C, none 중 하나다")
    model = data.get("model", config.EXT_MODEL)
    if model not in (d["model"] for d in DESTINATIONS):
        raise BadInput("bad_model", "모르는 목적지다")
    transport = data.get("transport", "ohttp")
    if transport not in TRANSPORTS:
        raise BadInput("bad_transport", "모르는 전송 경로다")
    return Question(text, tuple(docs), DECLARES[declare], model, transport)


def mask(value: str | None, head: int = 4) -> str | None:
    """화면 표시용 가린 값. 원값은 내지 않는다."""
    if not value:
        return None
    if len(value) <= head:
        return "*" * len(value)
    return f"{value[:head]}…"


def short_ref(ref: str | None) -> str | None:
    return f"{ref[:12]}…" if isinstance(ref, str) and len(ref) > 12 else ref


def terminal_documents() -> list[str]:
    """단말 상태 폴더의 자료 ID 목록만 본다(본문은 질문을 만들 때 Terminal 이 읽는다)."""
    folder = config.STATE_DIR / "documents"
    try:
        return [p.stem for p in sorted(folder.glob("*.txt"))]
    except OSError:
        return []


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
    }


class GatewayError(RuntimeError):
    pass


def send_question(q: Question, token: str, experimenter: bool) -> dict:
    """게이트웨이 한 번 호출. 실패는 코드만 남기고 GatewayError 로 닫는다(원문을 로그에 남기지 않는다)."""
    started = time.perf_counter()
    try:
        t = Terminal(experimenter=experimenter, token=token)
        body = t.question(q.text, q.docs, q.declare, q.model, doc_grades={d: g for d, (_, g) in DOC_LABELS.items()})
        reply = t.send(body, transport=q.transport)
    except (httpx.HTTPError, safe_http.UnsafeResponse) as exc:
        log.warning("termui: 게이트웨이 호출 실패(%s)", type(exc).__name__)
        raise GatewayError("gateway_unreachable") from None
    except (ValueError, KeyError, TypeError, IndexError, OSError) as exc:
        log.warning("termui: 응답 처리 실패(%s)", type(exc).__name__)
        raise GatewayError("gateway_error") from None
    return answer_view(reply, (time.perf_counter() - started) * 1000)


def _err(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message}}, status_code=status)


@app.get("/healthz")
async def healthz():
    return {"ok": True, "ui": ui_built(), "token": read_token().state}


@app.get("/api/info")
async def info():
    user = read_token("user")
    experimenter = read_token("experimenter")
    return {
        "terminal": mask(config.TERMINAL_ID),
        "token": user.view(),
        "experimenter": experimenter.state == "ok",
        "destinations": list(DESTINATIONS),
        "documents": [{"doc_id": d, "title": DOC_LABELS.get(d, (d, ""))[0], "grade": DOC_LABELS[d][1] if d in DOC_LABELS else None}
                      for d in terminal_documents()],
        "declares": list(DECLARES),
        "transports": list(TRANSPORT_LABELS),
        "model_display": True,  # 게이트웨이가 반입 검증을 통과한 응답의 모델 ID 를 돌려준다(core 의 n2sf.model_id)
        "limits": {"text_chars": MAX_TEXT, "docs": MAX_DOCS},
    }


@app.post("/api/ask")
async def ask(request: Request):
    types = request.headers.getlist("content-type")
    if len(types) != 1 or types[0].split(";", 1)[0].strip().lower() != "application/json":
        return _err(415, "unsupported_media_type", "Content-Type은 application/json이어야 한다")
    raw = await request.body()
    try:
        q = parse_question(raw, set(terminal_documents()))
    except BadInput as exc:
        return _err(400, exc.code, exc.message)
    tok = read_token("experimenter") if q.transport != "ohttp" else TokenState("missing")
    experimenter = tok.state == "ok"
    if not experimenter:
        tok = read_token("user")
    if tok.state != "ok" or tok.token is None:
        return _err(401, f"token_{tok.state}", TOKEN_MESSAGE)
    if _slots.locked():
        return _err(429, "busy", "앞 질문을 처리하는 중이다. 잠시 뒤 다시 보낸다")
    async with _slots:
        try:
            return await run_in_threadpool(send_question, q, tok.token, experimenter)
        except GatewayError as exc:
            return _err(502, str(exc), "게이트웨이에 닿지 않거나 응답을 읽지 못했다. 질문은 어디에도 보내지 않았다")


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
