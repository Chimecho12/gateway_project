"""node: AI 추론 노드.

역할 ext = 기관 밖 공개 등급 AI(OHTTP 캡슐을 열어 처리), 역할 int = 기관 내부 민감 등급 AI(가정).
어느 쪽이든 추론 전에 확인서를 검증하고(사전 확인), 처리 뒤에는 처리 증거 v1 에 서명해 응답 본문에 넣는다.
외부 노드는 공용 경계 공개키 링(boundary_shared_ring.json)만 받고 외부용 확인서(분석서 4.6.2 계약 xcert_version "1")만 처리한다
(FR-CRT-06, 기관별 키는 N-SIG). 확인서의 dest_id 는 이 노드의 공용 식별자(N2SF_NODE_ID, 기본 node-01)여야 한다(FR-NOD-02, 아니면 N-DST).
확인서는 캡슐 안 BHTTP 요청 헤더 n2sf-certificate 하나로 오고 salt 는 그 안에 있다(FR-CRT-08).
OHTTP 키 설정 게시(FR-ENC-05·06): GET /ohttp-keys 가 지금 키 설정을 application/ohttp-keys 로 낸다(릴레이가 그대로 넘긴다).
키 교체는 실험자 콘솔(lab.tools.ctl node keys rotate|reset, /admin 루프백 전용)로만 한다. PC03 시나리오가 쓴다.
캡슐 안 BHTTP 끝의 0 바이트 패딩(FR-ENC-08)은 풀 때 버린다(backend.ohttp.bhttp).
기동 때 서빙 모델 가중치 파일의 SHA-256 을 계산해 증거의 model_hash 로 쓴다(FR-NOD-04).
경로 ②(OHTTP 단독) 실험은 N2SF_NODE_ACCEPT_UNCERTIFIED=1 일 때만 확인서 없는 요청을 처리한다(증거 없음).
처리 흐름과 공격 훅(R01~R04)은 backend.node.runtime 에 있고, 훅은 /admin(루프백 전용)으로만 바꾼다.
시험 관측 기록 v2(출발 주소, Content-Type, 바이트, 본문 해시, 기관 식별 필드 이름: 관측 기준 2판과 비교용 1판)를 N2SF_OBS_DIR 에 남긴다.
"""
from __future__ import annotations

import base64
import json
from pathlib import Path

from fastapi import Depends, Request, Response
from fastapi.responses import JSONResponse

from backend.common import xcert
from backend.common.grade import Grade
from backend.common.observation import BANNER, ObservationLog, inst_fields, inst_fields_prev, record
from backend.common.service import make_app
from backend.node.precheck import NodePrecheck
from backend.node.runtime import NodeRuntime
from backend.ohttp import bhttp
from backend.ohttp.capsule import MEDIA_RESPONSE, OhttpError, open_request, request_key_id
from backend.ohttp.keystore import GatewayKeys
from lab import config
from lab.services import model
from lab.services.admin import loopback_only
from lab.services.runtime import ledger
from lab.store import load_ring, load_signing_key, read_json

app = make_app("node")  # 본문 상한 512KiB, 자동 문서 끔(R2-M5, R2-L5)
_parts: dict = {}
OBSERVER_ID = config.OBSERVER_ID or f"node-{config.NODE_ROLE}"
observations = ObservationLog(Path(config.OBS_DIR) / f"{OBSERVER_ID}.jsonl" if config.OBS_DIR else None)


def parts() -> dict:
    if not _parts:
        role_ext = config.NODE_ROLE == "ext"
        key = load_signing_key(config.STATE_DIR / "evidence_signing.json")
        dest_id = config.EXT_NODE_ID if role_ext else config.INT_DEST
        ring_file = config.SHARED_BOUNDARY_RING_FILE if role_ext else "inst_cert_ring.json"
        precheck = NodePrecheck(dest_id, Grade.O if role_ext else Grade.S, load_ring(config.STATE_DIR / ring_file), external=role_ext,
                                ledger=ledger(f"node-{config.NODE_ROLE}-nonce", xcert.TIME_QUANTUM))  # 재시작에도 nonce 재사용 거부(R2-L1)
        _parts["dest_id"] = dest_id
        _parts["runtime"] = NodeRuntime(key=key, precheck=precheck, engine=model.primary(), swap_engine=model.swapped,
                                        extra_engines=model.additional_engines() if role_ext else (),
                                        accept_uncertified=config.NODE_ACCEPT_UNCERTIFIED, gen_meta=config.NODE_GEN_META)
        _parts["runtime"].determinism_check()  # NFR-DPL-02: 결정성이 깨지면 n2sf_gen 을 꺼 사후 감사를 멈춘다
        if role_ext:
            rec = read_json(config.STATE_DIR / "ohttp_private.json")
            _parts["ohttp"] = GatewayKeys(int(rec["key_id"]), base64.b64decode(rec["private"]))
    return _parts


def runtime() -> NodeRuntime:
    return parts()["runtime"]


def handle(cert: object, salt: object, body: object) -> tuple[int, dict]:
    return runtime().handle(cert, salt, body)


@app.get("/healthz")
async def healthz():
    rt = runtime()
    return {"ok": True, "role": config.NODE_ROLE, "dest_id": parts()["dest_id"], "node_kid": rt.key.key_id, "model_id": rt.engine.model_id, "model_hash": rt.engine.model_hash,
            "gen_meta": rt.gen_meta, "determinism": rt.determinism, "loaded_models": list(rt.engines)}


@app.get("/admin/state", dependencies=[Depends(loopback_only)])
async def admin_state():
    keys = parts().get("ohttp")
    return {**runtime().state(), "ohttp_keys": keys.describe() if keys is not None else None}


@app.get(config.OHTTP_KEYS_PATH)
async def ohttp_keys():
    """키 설정 게시값(RFC 9458 3.2절 application/ohttp-keys). 외부 노드만. 공개 값이라 원문·비밀키가 없다."""
    keys = parts().get("ohttp")
    if keys is None:
        return Response(status_code=404)
    return Response(content=keys.posting(), media_type=config.MEDIA_OHTTP_KEYS, headers={"cache-control": "no-store"})


@app.post("/admin/keys/{action}", dependencies=[Depends(loopback_only)])
async def admin_keys(action: str):
    """PC03: rotate = 새 key_id 로 키 설정 교체(게시값이 바뀐다), reset = provision 키로 되돌림. 공개 값만 돌려준다."""
    keys = parts().get("ohttp")
    if keys is None or action not in ("rotate", "reset"):
        return JSONResponse({"error": "외부 노드에서 rotate 또는 reset"}, status_code=400)
    return keys.rotate() if action == "rotate" else keys.reset()


@app.post("/admin/mode/{mode}", dependencies=[Depends(loopback_only)])
async def admin_mode(mode: str):
    try:
        runtime().set_mode(mode)
    except ValueError:
        return JSONResponse({"error": f"모드는 {sorted(runtime().state()['modes'])} 중 하나"}, status_code=400)
    return {"mode": mode}


@app.post("/admin/uncertified/{switch}", dependencies=[Depends(loopback_only)])
async def admin_uncertified(switch: str):
    """경로 ② 실험 때만 켠다(확인서 없는 요청 처리). 기본은 N2SF_NODE_ACCEPT_UNCERTIFIED 값."""
    if switch not in ("on", "off"):
        return JSONResponse({"error": "on 또는 off"}, status_code=400)
    runtime().accept_uncertified = switch == "on"
    return {"accept_uncertified": runtime().accept_uncertified}


@app.get("/admin/observed", dependencies=[Depends(loopback_only)])
async def admin_observed():
    return {"banner": BANNER, "observer_id": OBSERVER_ID, "records": list(observations.recent)}


@app.post("/admin/clear", dependencies=[Depends(loopback_only)])
async def admin_clear():
    observations.recent.clear()
    return {"cleared": True}


def _observe(request: Request, endpoint: str, path: str, data: bytes, cert: object, headers: list[str]) -> None:
    observations.append(record(
        observer="node", observer_id=OBSERVER_ID, endpoint=endpoint, path=path, src_addr=request.client.host if request.client else None,
        content_type=request.headers.get("content-type"), data=data, plaintext_visible=True, fields=inst_fields(cert, headers),
        fields_prev=inst_fields_prev(cert, headers),
    ))


@app.post("/plain")
async def plain(request: Request):
    data = await request.body()
    try:
        env = json.loads(data)
        _observe(request, "/plain", "plain", data, env.get("certificate"), [])
        status, payload = handle(env.get("certificate"), env.get("salt"), env.get("body"))
    except Exception:
        status, payload = 403, {"error": {"code": "N-SIG"}}
    return JSONResponse(payload, status_code=status)


@app.post("/gateway")
async def gateway(request: Request):
    p = parts()
    if "ohttp" not in p:
        return Response(status_code=404)
    data = await request.body()
    try:
        key_id = request_key_id(data)
        sk = p["ohttp"].private_for(key_id)
        if sk is None:
            raise OhttpError("모르는 key_id")
        inner, ctx = open_request(key_id, sk, data)
        req = bhttp.decode_request(inner)
        cert_header = req.header(xcert.HEADER)
        cert = xcert.decode_header(cert_header) if cert_header else None
        body = json.loads(req.content.decode("utf-8"))
        salt = req.header(xcert.LEGACY_SALT_HEADER)  # 현행 확인서(O1 실험)만. 외부 노드는 외부용 확인서만 받으므로 N-SIG
    except (OhttpError, bhttp.BhttpError, ValueError):
        _observe(request, "/gateway", "ohttp", data, None, [])
        return Response(content=b"T-REQ", status_code=400)
    _observe(request, "/gateway", "ohttp", data, cert, [name for name, _ in req.headers])
    status, payload = handle(cert, salt, body)
    out = bhttp.Response(status, [("content-type", "application/json")], json.dumps(payload, ensure_ascii=False).encode("utf-8"))
    return Response(content=ctx.seal_response(bhttp.encode_response(out)), media_type=MEDIA_RESPONSE)
