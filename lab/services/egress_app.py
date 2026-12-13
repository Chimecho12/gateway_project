"""gateway-egress: 외부로 나가는 유일한 송신부(경계 VM, CDS의 외부 노출 구성요소).

core 가 넘긴 봉투만 다룬다. 등록부·기준집·서명 키에는 접근하지 못한다.
경로(FR-ENC-09)
  ohttp       ③ OHTTP + 게이트웨이(기본): 외부용 확인서를 캡슐 안 헤더 n2sf-certificate 하나에 넣어 OHTTP 로 봉인해 릴레이로 보낸다
  ohttp-only  ② OHTTP 단독(실험 정책): 확인서 없이 봉인해 보낸다(core 가 실험 정책을 확인한 뒤에만 온다)
  plain       ① 평문 중계(비교용): 봉투를 그대로 릴레이로 보낸다(정책 transport.mode = plain_allowed 일 때만)
봉투 인증(R2-L2): core 는 봉투에 전송 시각(sent_at, 정수 초)과 nonce(envelope_nonce)를 넣고 전체를 core·egress 공유 키로
HMAC 한다. egress 는 서명, 신선도(ENVELOPE_WINDOW 초), nonce 재사용(재전송 장부)을 확인하고 하나라도 어긋나면 보내지 않는다(B-PTH).
보내기 직전에 TransportGuard(backend/gateway/egress/guard)를 부르고, 코드가 나오거나 검사가 실패하면 보내지 않는다.
경로 검사(path)는 늘 첫 검사, 식별 위생 검사(idn, B-IDN)는 늘 마지막 검사다(N2SF_GUARD_CHECKS 와 무관, 비었거나 모르는 이름이면 기동 거부):
캡슐 안 헤더 허용 목록, 외부용 확인서 스키마, FR-CRT-04 금지 필드, 공용 경계 공개키 링(rings/boundary_shared_ring.json)으로 boundary_sig 검증.
정책 묶음은 N2SF_POLICY_LIVE_DIR 의 서명된 판을 수정 시각으로 다시 읽는다(서명이 틀리면 이전 판 유지).
릴레이 응답은 backend.common.http 로 읽는다(압축 응답 거부, 크기 상한, 시간 제한).
단계 이벤트(egress_sent, egress_failed)를 pathmon 으로 보낸다(없으면 버린다).
"""
from __future__ import annotations

import base64
import hmac
import json
import time
from pathlib import Path

import httpx
from fastapi import Header
from pydantic import BaseModel, Field

from backend.common import http as safe_http
from backend.common.binding import bytes_bucket
from backend.common.canonical import canonical_json, hmac_hex, sha256_hex
from backend.common.policy import PolicyBundle, load_bundle
from backend.common.policy_live import BUNDLE_FILE, BundleWatcher, floor_path
from backend.common import xcert
from backend.common.service import make_app
from backend.gateway.egress.guard import TransportGuard, from_env, guarded_check
from backend.ohttp import bhttp
from backend.ohttp.capsule import MEDIA_REQUEST, MEDIA_RESPONSE, OhttpError, seal_request
from lab import config
from lab.services.runtime import build_telemetry, ledger, load_egress_key
from lab.store import load_ring, read_json

app = make_app("gateway-egress")
_parts: dict = {}
guard: TransportGuard = from_env()  # path 첫 검사·idn 마지막 검사 고정. 설정이 비었거나 모르는 이름이면 여기서 기동 거부
RELAY_ID = "relay-lab-1"


def parts() -> dict:
    if not _parts:
        raw = base64.b64decode(read_json(config.STATE_DIR / "ohttp_key_config.json")["key_config"])
        _parts["key_config"] = raw
        _parts["key_config_sha256"] = sha256_hex(raw)
        ring = load_ring(config.STATE_DIR / "rings" / "policy.json")
        bundle = load_bundle(read_json(config.STATE_DIR / "policy" / "policy_bundle.json"), ring)
        live = Path(config.POLICY_LIVE_DIR) / BUNDLE_FILE if config.POLICY_LIVE_DIR else None
        _parts["watch"] = BundleWatcher(live, ring, bundle, floor_path(config.RUNTIME_DIR))  # 발행 번호 롤백 거부(R2-M4)
        _parts["boundary_ring"] = load_ring(config.STATE_DIR / "rings" / config.SHARED_BOUNDARY_RING_FILE)
        _parts["core_key"] = load_egress_key(config.STATE_DIR)
        _parts["telemetry"] = build_telemetry(config.STATE_DIR, "egress")
        _parts["envelopes"] = ledger("envelope")
    return _parts


def policy() -> PolicyBundle:
    return parts()["watch"].current()


class Envelope(BaseModel):
    certificate: dict | None = None
    salt: str | None = None
    body: dict
    transport: str = "ohttp"
    dest_id: str | None = None
    certificate_profile: str = xcert.DEFAULT_PROFILE
    request_ref: str | None = Field(default=None, pattern="^[0-9a-f]{64}$")
    sent_at: int | None = None  # core 가 보낸 시각(정수 초, 서명 안)
    envelope_nonce: str | None = Field(default=None, pattern="^[0-9a-f]{32}$")


def _result(status: int, payload: dict | None, code: str | None, resp_kind: str) -> dict:
    return {"status": status, "payload": payload, "transport_code": code, "relay_id": RELAY_ID, "resp_kind": resp_kind}


def _emit(env: Envelope, result: dict, started: float, pol: PolicyBundle) -> None:
    p = parts()
    ok = result["transport_code"] is None and result["status"] == 200
    p["telemetry"].emit(
        "egress_sent" if ok else "egress_failed",
        "pass" if ok else "block",
        request_ref=env.request_ref,
        transport=env.transport if env.transport in ("plain", "ohttp-only", "ohttp") else None,
        relay_id=RELAY_ID,
        dest_id=env.dest_id,
        key_id=config.OHTTP_KEY_ID if env.transport != "plain" else None,
        key_config_sha256=p["key_config_sha256"] if env.transport != "plain" else None,
        req_bytes_bucket=bytes_bucket(len(canonical_json(env.body))),
        resp_kind=result["resp_kind"],
        latency_ms=(time.perf_counter() - started) * 1000,
        codes=[result["transport_code"]] if result["transport_code"] else [],
        policy_version=pol.policy_version,
    )


@app.get("/healthz")
async def healthz():
    p = parts()
    pol = policy()
    return {"ok": True, "key_config_bytes": len(p["key_config"]), "policy_version": pol.policy_version, "transport_mode": pol.transport.get("mode"),
            "guard": getattr(guard, "names", None), "policy_rejected": p["watch"].rejected, "telemetry": p["telemetry"].stats(),
            "envelopes": p["envelopes"].stats()}


def envelope_ok(env: Envelope, signature: str, now: float | None = None) -> bool:
    """봉투 서명·신선도·nonce 재사용(R2-L2). 처음 보는 nonce 만 장부에 남긴다."""
    p = parts()
    expected = hmac_hex(p["core_key"], canonical_json(env.model_dump(exclude_unset=True)))
    if not hmac.compare_digest(expected.encode("ascii"), signature.encode("utf-8")):
        return False
    if env.sent_at is None or env.envelope_nonce is None:
        return False
    now = time.time() if now is None else now
    if abs(now - env.sent_at) > config.ENVELOPE_WINDOW:
        return False
    return p["envelopes"].consume(env.envelope_nonce, at=env.sent_at, expires_at=env.sent_at + 2 * config.ENVELOPE_WINDOW)


@app.post("/send")
async def send(env: Envelope, signature: str = Header(default="", alias=config.EGRESS_SIGNATURE_HEADER)):
    if not envelope_ok(env, signature):
        return _result(0, None, "B-PTH", "none")
    started = time.perf_counter()
    pol = policy()
    result = await _send(env, pol)
    _emit(env, result, started, pol)
    return result


async def _send(env: Envelope, pol: PolicyBundle) -> dict:
    p = parts()
    if env.transport not in ("plain", "ohttp-only", "ohttp") or (env.transport != "ohttp-only" and env.certificate is None):
        return _result(0, None, "T-REQ", "error")
    header_names = xcert.header_names(env.certificate, env.salt) if env.transport == "ohttp" else ["content-type"]
    ctx = {"dest_id": env.dest_id, "transport": env.transport, "relay_id": RELAY_ID, "key_id": config.OHTTP_KEY_ID,
           "headers": header_names, "experiments": dict(pol.experiments), "certificate": env.certificate,
           "certificate_profile": env.certificate_profile, "salt_outside": env.salt is not None, "boundary_ring": p.get("boundary_ring")}
    code = await guarded_check(guard, ctx, p["key_config_sha256"], dict(pol.transport))
    if code is not None:
        return _result(0, None, code, "none")
    if env.transport == "ohttp-only" and (env.certificate is not None or env.salt is not None):
        return _result(0, None, "T-REQ", "error")
    try:
        async with httpx.AsyncClient(timeout=config.HTTP_TIMEOUT) as client:
            if env.transport == "plain":
                r = await safe_http.arequest(client, "POST", f"{config.RELAY_URL}/plain", json={"certificate": env.certificate, "salt": env.salt, "body": env.body})
                if r.status_code >= 500:
                    return _result(0, None, "T-NET", "error")
                return _result(r.status_code, r.json(), None, "json")

            headers = xcert.capsule_headers(env.certificate, env.salt)
            inner = bhttp.Request("POST", "https", "node.n2sf.lab", "/v1/chat/completions", headers, canonical_json(env.body))
            capsule, octx = seal_request(p["key_config"], bhttp.encode_request(inner))
            r = await safe_http.arequest(client, "POST", f"{config.RELAY_URL}/relay", content=capsule, headers={"content-type": MEDIA_REQUEST})
            if r.status_code == 400:
                return _result(0, None, "T-REQ", "error")
            if r.status_code != 200:
                return _result(0, None, "T-NET", "error")
            if (r.media_type or "").split(";")[0].strip() != MEDIA_RESPONSE:
                # 캡슐이 아닌 응답은 버린다(unencapsulated_response = discard). resp_kind=json 으로 pathmon 이 따로 센다.
                return _result(0, None, "T-RES", "json")
            try:
                resp = bhttp.decode_response(octx.open_response(r.content))
            except (OhttpError, bhttp.BhttpError):
                return _result(0, None, "T-RES", "error")
            return _result(resp.status, json.loads(resp.content.decode("utf-8")), None, "ohttp")
    except (httpx.HTTPError, ValueError, safe_http.UnsafeResponse):
        return _result(0, None, "T-NET", "error")
