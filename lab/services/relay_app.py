"""relay: 기관 밖 중계 사업자 모사.

받은 것을 노드로 넘기기만 한다. 실험을 위해 '자기가 본 것'을 기록하고, 공격 모드를 켤 수 있다.
  normal           그대로 전달
  tamper_request   요청을 바꿔서 전달(ohttp: 1바이트 뒤집기 / plain: 문장 끼워 넣기)
  tamper_response  응답을 바꿔서 전달
  replay           같은 요청을 두 번 보내고 두 번째 응답을 돌려줌
  drop             전달하지 않음
모드 전환과 관측 조회는 /admin(루프백 전용, lab/tools/ctl)으로만 한다(FR-OPS-06).
GET /ohttp-keys: 노드의 OHTTP 키 설정 게시값(application/ohttp-keys, 공개 값)을 그대로 넘긴다(FR-ENC-06, 모든 기관이 같은 릴레이에서
같은 게시값을 받는다). 요청 관측 기록에는 넣지 않고(캡슐이 아니다) drop 모드에서만 막는다. 변조 모드는 캡슐에만 건다.
시험 관측 기록 v1(backend.common.observation)을 N2SF_OBS_DIR 에 남긴다(FR-PTH-10, 실제 운영에서는 볼 수 없음).
릴레이 A·B(FR-LAB-08): 같은 앱을 두 번 띄운다. 관측자 이름(N2SF_OBSERVER_ID)이 relay-a·relay-b 이고 기록 파일도 따로
(<이름>.jsonl)라 각자 본 것을 남긴다. 운영 주체 라벨(N2SF_RELAY_OPERATOR, 정책 relays[].operator 와 같은 값)은 /admin/state 에만 낸다.
예전 이름 relay-lab-1 은 relay-a 의 별칭이다(backend.common.relays).
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

import httpx
from fastapi import Depends, Request, Response
from fastapi.responses import JSONResponse

from backend.common import http as safe_http
from backend.common.observation import BANNER, ObservationLog, inst_fields, inst_fields_prev, record
from backend.common.service import make_app
from lab import config
from lab.services.admin import loopback_only

MODES = {"normal", "tamper_request", "tamper_response", "replay", "drop"}
app = make_app("relay")  # 본문 상한 512KiB, 자동 문서 끔(R2-M5, R2-L5)
state = {"mode": "normal", "observed": []}
OBSERVER_ID = config.OBSERVER_ID or "relay-a"
OPERATOR = os.environ.get("N2SF_RELAY_OPERATOR", "relay-co-a" if OBSERVER_ID == "relay-a" else "")
state["observer_id"], state["operator"] = OBSERVER_ID, OPERATOR
observations = ObservationLog(Path(config.OBS_DIR) / f"{OBSERVER_ID}.jsonl" if config.OBS_DIR else None)


def _observe(request: Request, kind: str, data: bytes, preview: str | None, cert: object = None) -> None:
    state["observed"].append(
        {
            "ts": int(time.time()),
            "path": kind,
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest()[:16],
            "first_bytes_hex": data[:24].hex(),
            "readable_text_seen": preview,
        }
    )
    del state["observed"][:-50]
    observations.append(record(
        observer="relay", observer_id=OBSERVER_ID, endpoint=f"/{'relay' if kind == 'ohttp' else 'plain'}", path=kind,
        src_addr=request.client.host if request.client else None, content_type=request.headers.get("content-type"),
        data=data, plaintext_visible=preview is not None, fields=inst_fields(cert), fields_prev=inst_fields_prev(cert),
    ))


def _flip(data: bytes) -> bytes:
    out = bytearray(data)
    out[-1] ^= 0x01
    return bytes(out)


@app.get("/admin/state", dependencies=[Depends(loopback_only)])
async def admin_state():
    return state


@app.post("/admin/mode/{mode}", dependencies=[Depends(loopback_only)])
async def admin_mode(mode: str):
    if mode not in MODES:
        return JSONResponse({"error": f"모드는 {sorted(MODES)} 중 하나"}, status_code=400)
    state["mode"] = mode
    return {"mode": mode}


@app.get("/admin/observed", dependencies=[Depends(loopback_only)])
async def admin_observed():
    return {"banner": BANNER, "observer_id": OBSERVER_ID, "records": list(observations.recent)}


@app.post("/admin/clear", dependencies=[Depends(loopback_only)])
async def admin_clear():
    state["observed"].clear()
    observations.recent.clear()
    return {"cleared": True}


@app.get(config.OHTTP_KEYS_PATH)
async def ohttp_keys():
    if state["mode"] == "drop":
        return Response(status_code=504)
    try:
        async with httpx.AsyncClient(timeout=config.HTTP_TIMEOUT) as client:
            r = await safe_http.arequest(client, "GET", f"{config.NODE_URL}{config.OHTTP_KEYS_PATH}")
    except (httpx.HTTPError, safe_http.UnsafeResponse):
        return Response(status_code=502)
    return Response(content=r.content, status_code=r.status_code, media_type=r.media_type, headers={"cache-control": "no-store"})


@app.post("/relay")
async def relay(request: Request):
    data = await request.body()
    _observe(request, "ohttp", data, None)  # 캡슐은 암호문이라 읽을 수 있는 글자가 없다
    mode = state["mode"]
    if mode == "drop":
        return Response(status_code=504)
    if mode == "tamper_request":
        data = _flip(data)
    headers = {"content-type": request.headers.get("content-type", "")}
    try:
        async with httpx.AsyncClient(timeout=config.HTTP_TIMEOUT) as client:
            r = await safe_http.arequest(client, "POST", f"{config.NODE_URL}/gateway", content=data, headers=headers)
            if mode == "replay":
                r = await safe_http.arequest(client, "POST", f"{config.NODE_URL}/gateway", content=data, headers=headers)
    except (httpx.HTTPError, safe_http.UnsafeResponse):
        return Response(status_code=502)
    content = _flip(r.content) if (mode == "tamper_response" and r.status_code == 200) else r.content
    return Response(content=content, status_code=r.status_code, media_type=r.media_type)


@app.post("/plain")
async def plain(request: Request):
    data = await request.body()
    env = json.loads(data)
    user_text = env["body"]["messages"][-1]["content"]
    _observe(request, "plain", data, user_text[:80], env.get("certificate"))  # 평문 중계에서는 중계자가 내용을 그대로 읽는다
    mode = state["mode"]
    if mode == "drop":
        return Response(status_code=504)
    if mode == "tamper_request":
        env["body"]["messages"][-1]["content"] = user_text + "\n(중계자가 끼워 넣은 문장)"
    try:
        async with httpx.AsyncClient(timeout=config.HTTP_TIMEOUT) as client:
            r = await safe_http.arequest(client, "POST", f"{config.NODE_URL}/plain", json=env)
            if mode == "replay":
                r = await safe_http.arequest(client, "POST", f"{config.NODE_URL}/plain", json=env)
    except (httpx.HTTPError, safe_http.UnsafeResponse):
        return Response(status_code=502)
    payload = r.json()
    if mode == "tamper_response" and r.status_code == 200:
        payload["choices"][0]["message"]["content"] += " (중계자가 바꾼 응답)"
    return JSONResponse(payload, status_code=r.status_code)
