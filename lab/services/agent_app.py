"""에이전트 수신(IF-API-02): 업무망에 여는 /agent/* 전용 수신.

  POST /agent/report   단말 에이전트(UEM 모사)의 상태 보고. 단말 인증서(mTLS) 필수, 본문 16KiB 이하(terminal_report 스키마).
                       서명 단말 정책에서 인증서를 폐기한 단말의 보고는 403(revoked)
  GET  /agent/policy   서명 단말 정책(FR-OPS-05 pull). 단말 인증서(mTLS) 필수. {"policy": 서명 문서, "terminal_ref": 부른 단말의 참조값}.
                       에이전트가 서명·발행 번호·유효기간을 다시 확인한다(이 수신은 서명 열쇠를 갖지 않고 파일을 전할 뿐)
  GET  /healthz        평문 수신(루프백) 건강 확인. 등록부 폴더·폐기 목록 상태만(단말 정보 없음)

관리 API(control 8087)는 관리망에만 있다. 이 수신에는 관리 쓰기 경로가 없다(코디네이터 기본값: 업무망 별도 수신).
mTLS 수신과 평문 수신은 lab.services.serve 가 한 프로세스로 띄운다:
  python -m lab.services.serve lab.services.agent_app:app --host 127.0.0.1 --port 8189 --tls-host 0.0.0.0 --tls-port 8089 --tls-dir /state/tls
상태 폴더(/state, 읽기 전용): tls/(ca.pem, server.pem·server.key, crl.pem), keys/terminal_ref.json(단말 참조값 하위 키만),
rings/policy.json(단말 정책 서명 확인 공개키), policy/terminal_policy.json(기준 판).
쓰기 폴더: N2SF_TERMINALS_DIR(단말 상태 등록부, core·control 은 읽기만), N2SF_RUNTIME_DIR(단말 정책 발행 번호 표식).
읽기 폴더: N2SF_TERMINAL_POLICY_DIR(운영 중 단말 정책, 관리 PC 도구가 씀).
"""
from __future__ import annotations

import asyncio
import base64
import json
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from backend.common.service import make_app
from backend.common.terminal_state import RegistryFolder
from backend.common.tls import DeviceAuthError, DeviceVerifier
from backend.control.terminals import MAX_REPORT_BYTES, ReportError, TerminalIntake, TerminalRefKey
from lab import config
from lab.services.runtime import terminal_policy_watcher
from lab.services.serve import client_chain

REF_KEY_FILE = "terminal_ref.json"


class AgentRuntime:
    def __init__(self, state: Path, folder: Path) -> None:
        doc = json.loads((state / "keys" / REF_KEY_FILE).read_text(encoding="utf-8"))
        self.devices = DeviceVerifier(state / "tls")
        self.folder = folder
        self.policy = terminal_policy_watcher(state)
        self.intake = TerminalIntake(RegistryFolder(folder), TerminalRefKey(str(doc["kid"]), base64.b64decode(doc["key"], validate=True)),
                                     revoked=self.revoked)

    def revoked(self, terminal_ref: str) -> bool:
        if self.policy is None:
            return False
        e = self.policy.current().entry(terminal_ref)
        return bool(e and e["cert_revoked"])


runtime: AgentRuntime | None = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global runtime
    folder = Path(config.TERMINALS_DIR)
    folder.mkdir(parents=True, exist_ok=True)
    runtime = AgentRuntime(config.STATE_DIR, folder)
    try:
        yield
    finally:
        runtime = None


app = make_app("control-agent", max_body=MAX_REPORT_BYTES, lifespan=lifespan)


def _error(status: int, code: str) -> JSONResponse:
    return JSONResponse({"ok": False, "error": code}, status_code=status)


@app.get("/healthz")
async def healthz():
    assert runtime is not None
    crl = await asyncio.to_thread(runtime.devices.crl_status)
    ok = crl["loaded"] and crl["fresh"] and runtime.folder.is_dir()
    tp = await asyncio.to_thread(runtime.policy.status) if runtime.policy is not None else None
    return JSONResponse({"ok": ok, "service": "control-agent", "crl": crl,
                         "terminal_policy": {k: tp[k] for k in ("issue", "rejected")} if tp else None}, status_code=200 if ok else 503)


@app.get("/agent/policy")
async def terminal_policy(request: Request):
    assert runtime is not None
    chain = client_chain(request.scope)
    try:
        device = await asyncio.to_thread(runtime.devices.verify_pem, chain[0] if chain else None)
    except DeviceAuthError as exc:
        return _error(401, f"client_cert:{exc.reason}")
    if runtime.policy is None:
        return _error(503, "no_terminal_policy")
    current = await asyncio.to_thread(runtime.policy.current)
    if current.signed_doc is None:
        return _error(503, "no_terminal_policy")
    return {"ok": True, "terminal_ref": runtime.intake.ref_key.ref(device.terminal_id), "policy": current.signed_doc}


@app.post("/agent/report")
async def report(request: Request):
    assert runtime is not None
    chain = client_chain(request.scope)
    try:
        device = await asyncio.to_thread(runtime.devices.verify_pem, chain[0] if chain else None)
    except DeviceAuthError as exc:  # 인증서 없음(평문 수신)·폐기·형식 오류: 본문을 읽지 않는다
        return _error(401, f"client_cert:{exc.reason}")
    body = await request.body()
    try:
        result = await asyncio.to_thread(runtime.intake.accept, device, body)
    except ReportError as exc:
        return _error(exc.status, exc.code)
    except OSError:
        return _error(503, "registry")
    return result
