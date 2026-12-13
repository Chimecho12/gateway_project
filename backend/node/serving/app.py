"""OpenAI 호환 최소 서빙 API(FR-LAB-06). 노드 안 127.0.0.1 에만 묶는다.

  POST /v1/chat/completions  {"model"?, "messages": [...], "max_tokens"? (32~64, 없으면 모델 기본)} -> chat.completion
  GET  /v1/models            {"data": [{"id", "object": "model", "model_hash"}]}
  GET  /healthz
탐욕 디코딩이라 같은 입력에는 같은 출력이 나온다(EV04). 응답 id 는 입력·출력 해시로 만든다(시각 없음).
"""
from __future__ import annotations

import hashlib
import json

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from backend.common.service import make_app

from .engine import Engine, clamp_tokens, validate_messages

MAX_BODY = 64 * 1024


def create_app(engine: Engine) -> FastAPI:
    app = make_app("node-serving", max_body=MAX_BODY)  # 본문 상한, 자동 문서 끔(R2-M5, R2-L5)

    @app.get("/healthz")
    async def healthz():
        return {"ok": True, "model_id": engine.model_id, "model_hash": engine.model_hash, "kind": getattr(engine, "kind", "?")}

    @app.get("/v1/models")
    async def models():
        return {"object": "list", "data": [{"id": engine.model_id, "object": "model", "model_hash": engine.model_hash}]}

    @app.post("/v1/chat/completions")
    async def chat(request: Request):
        raw = await request.body()
        if len(raw) > MAX_BODY:
            return JSONResponse({"error": {"code": "too_large"}}, status_code=413)
        try:
            body = json.loads(raw)
            messages = validate_messages(body.get("messages"))
            n = None if body.get("max_tokens") is None else clamp_tokens(body.get("max_tokens"))  # 없으면 모델마다 기본(GPT-2 48, Gemma 3 64)
        except (ValueError, TypeError, AttributeError):
            return JSONResponse({"error": {"code": "bad_request"}}, status_code=400)
        try:
            text, meta = engine.generate_meta(messages, n)
        except ValueError:  # 대화 형식 모델(Gemma 3)은 사용자 글이 없는 메시지를 받지 않는다
            return JSONResponse({"error": {"code": "bad_request"}}, status_code=400)
        digest = hashlib.sha256(json.dumps([messages, text], ensure_ascii=False).encode("utf-8")).hexdigest()[:24]
        out = {
            "id": f"chatcmpl-{digest}",
            "object": "chat.completion",
            "model": engine.model_id,
            "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": meta.finish_reason if meta else "length"}],
        }
        if meta is not None:  # 같은 노드 안 루프백 전용. 노드 앞단(runtime)이 처리 증거 서명 전에 응답 최상위 n2sf_gen 으로 옮긴다
            out["n2sf_gen"] = meta.to_dict()
        return out

    return app
