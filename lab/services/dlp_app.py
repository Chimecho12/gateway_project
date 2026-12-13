"""dlp-svc: 내용 판정 서비스(경계 VM 내부망 zone_b 전용, 포트 8085).

  POST /v1/dlp/judge   판정 요청(DR-SCH-02 contract 1.1) -> 판정 응답. 형식이 틀리면 400.
  GET  /healthz        범위표 판, 빈칸 현황, 엔진 판

판정만 하고 본문을 바꾸거나 돌려주지 않는다. 일치한 원문은 응답·로그 어디에도 남기지 않는다.
게이트웨이 core 만 이 서비스를 부른다(업무망·외부망에서는 닿지 않는다).
"""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from backend.common.service import make_app

from lab import config
from lab.services.runtime import build_dlp

judge = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global judge
    judge = build_dlp(config.STATE_DIR, config.DLP_SCOPE)
    yield


app = make_app("dlp-svc", lifespan=lifespan)  # 본문 상한 512KiB, 자동 문서 끔(R2-M5, R2-L5)


@app.get("/healthz")
async def healthz():
    assert judge is not None
    return {"ok": True, **judge.health()}


@app.post("/v1/dlp/judge")
async def judge_endpoint(request: Request):
    from backend.dlp.judge import JudgeInputError

    assert judge is not None
    try:
        body = await request.json()
        return judge.judge(body)
    except (JudgeInputError, ValueError) as exc:
        return JSONResponse({"error": "bad_request", "detail": type(exc).__name__}, status_code=400)
