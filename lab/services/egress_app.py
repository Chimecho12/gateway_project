"""gateway-egress: 외부로 나가는 유일한 송신부(경계 VM, CDS의 외부 노출 구성요소).

core 가 넘긴 봉투만 다룬다. 등록부·기준집·서명 키에는 접근하지 못한다.
경로(FR-ENC-09)
  ohttp       ③ OHTTP + 게이트웨이(기본): 외부용 확인서를 캡슐 안 헤더 n2sf-certificate 하나에 넣어 OHTTP 로 봉인해 릴레이로 보낸다
  ohttp-only  ② OHTTP 단독(실험 정책): 확인서 없이 봉인해 보낸다(core 가 실험 정책을 확인한 뒤에만 온다)
  plain       ① 평문 중계(비교용): 봉투를 그대로 릴레이로 보낸다(정책 transport.mode = plain_allowed 일 때만)
봉투 인증(R2-L2): core 는 봉투에 전송 시각(sent_at, 정수 초)과 nonce(envelope_nonce)를 넣고 전체를 core·egress 공유 키로
HMAC 한다. egress 는 서명, 신선도(ENVELOPE_WINDOW 초), nonce 재사용(재전송 장부)을 확인하고 하나라도 어긋나면 보내지 않는다(B-PTH).
보내기 직전에 TransportGuard(backend/gateway/egress/guard)를 부르고, 코드가 나오거나 검사가 실패하면 보내지 않는다.
경로 검사(path) → 키 핀 검사(key, B-KEY) → 식별 위생 검사(idn, B-IDN) 순서이고 셋 다 늘 켜진다(N2SF_GUARD_CHECKS 와 무관,
비었거나 모르는 이름이면 기동 거부). 식별 위생: 캡슐 안 헤더 허용 목록, 외부용 확인서 스키마, FR-CRT-04 금지 필드,
공용 경계 공개키 링(rings/boundary_shared_ring.json)으로 boundary_sig 검증.
키 설정(FR-ENC-05·06): 경로 ②·③ 은 보낼 때마다 릴레이를 거쳐 노드의 게시값(GET /ohttp-keys, application/ohttp-keys)을 받아
그 첫 키 설정으로 봉인한다(기관별 키 설정을 따로 두지 않는다, 조건 C2). 그 키 설정의 key_id·SHA-256 이 정책 핀과 다르면 B-KEY(PC03).
게시값을 받지 못하면 보내지 않는다(T-NET). 경로·식별 위생 검사로 막히는 요청은 게시값을 받으러 나가지 않는다.
쓴 키 설정 SHA-256 은 텔레메트리 key_config_sha256 으로 pathmon 에 가고, pathmon 이 공용 게시값 사본과 비교한다(PC08).
식별 위생(FR-ENC-04): 바깥 HTTP 요청의 User-Agent 는 모든 기관이 같은 고정값(config.FIXED_USER_AGENT)이다. 실험 판
experiments.api_key_in_capsule(PC04)이면 캡슐 안 헤더에 기관 API 키(authorization)를 넣으려 하고 식별 위생 검사가 B-IDN 으로 막는다.
패딩(FR-ENC-08): 정책 transport.padding 이 켜져 있으면 BHTTP 요청 끝에 0 바이트를 붙여 bucket_bytes 배수로 맞춘다(기본 끔).
비캡슐 응답(FR-ENC-07): 릴레이 응답이 message/ohttp-res 가 아니면 상태 번호와 상관없이 버리고 resp_kind=unencapsulated 로 센다.
판정 코드는 그대로다(400 → T-REQ, 다른 오류 → T-NET, 200 인데 캡슐 아님 → T-RES).
릴레이 선택(RelaySelector, FR-LAB-08·FR-PTH-08): 서명된 정책의 주(primary) 릴레이로만 보낸다(예비로 스스로 바꾸지 않는다. 전환은
경로 관제 제안 → 2인 승인 → 관리 PC 서명으로 바뀐 새 판으로만, GOV-POL-03). 주소는 N2SF_RELAY_URLS(relay-a=…,relay-b=…)에서
찾고, 비었으면 예전 단일 구성(N2SF_RELAY_URL)이다. 주 릴레이가 하나가 아니면 경로 검사가 B-PTH, 주소가 없으면 T-NET(보내지 않음).
키 설정 게시값도 그 릴레이를 거쳐 받는다. 텔레메트리 relay_id 는 고른 릴레이(relay-a·relay-b)다.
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
from backend.common import relays as relay_rules
from backend.common import xcert
from backend.common.service import make_app
from backend.gateway.egress.guard import TransportGuard, from_env, guarded_check, without_key
from backend.ohttp import bhttp
from backend.ohttp.capsule import MEDIA_REQUEST, MEDIA_RESPONSE, OhttpError, decode_key_configs, seal_request
from lab import config
from lab.services.runtime import build_telemetry, ledger, load_egress_key
from lab.store import load_ring, read_json

app = make_app("gateway-egress")
_parts: dict = {}
guard: TransportGuard = from_env()  # path → key → idn 고정. 설정이 비었거나 모르는 이름이면 여기서 기동 거부
RELAY_URLS = relay_rules.relay_urls(config.RELAY_URLS, config.RELAY_URL)  # 형식이 틀리면 여기서 기동 거부
# PC04 실험 판에서만 캡슐 안 헤더 목록에 넣으려는 기관 API 키 자리표시자. 비밀이 아니고 식별 위생 검사가 막아 밖으로 나가지 않는다.
API_KEY_HEADER = ("authorization", "Bearer institution-api-key")
OUTER_HEADERS = {"user-agent": config.FIXED_USER_AGENT}


def parts() -> dict:
    if not _parts:
        raw = base64.b64decode(read_json(config.STATE_DIR / "ohttp_key_config.json")["key_config"])
        _parts["key_config"] = raw  # 등록 때 받은 공용 게시값 사본(상태 화면용). 보낼 때는 릴레이에서 받은 게시값을 쓴다
        _parts["key_config_sha256"] = sha256_hex(raw)
        _parts["posting"] = {}  # 마지막으로 받은 게시값(key_id, config_sha256, ts, ok)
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


def selected_relay(pol: PolicyBundle) -> tuple[str | None, str | None]:
    """(주 릴레이 relay_id, 그 주소). 주가 하나가 아니면 (None, None), 주소가 없으면 (relay_id, None)."""
    main = pol.primary_relay
    if main is None:
        return None, None
    return main.relay_id, relay_rules.url_for(RELAY_URLS, main.relay_id)


def _result(status: int, payload: dict | None, code: str | None, resp_kind: str, key: tuple[int, str] | None = None, wire: int | None = None,
            relay_id: str | None = None) -> dict:
    out = {"status": status, "payload": payload, "transport_code": code, "relay_id": relay_id, "resp_kind": resp_kind}
    if key is not None:
        out["key_id"], out["key_config_sha256"] = key
    if wire is not None:
        out["bhttp_bytes"] = wire  # 패딩 뒤 BHTTP 길이(텔레메트리 크기 구간용, 원문 아님)
    return out


def _emit(env: Envelope, result: dict, started: float, pol: PolicyBundle) -> None:
    p = parts()
    ok = result["transport_code"] is None and result["status"] == 200
    size = result.get("bhttp_bytes") or len(canonical_json(env.body))
    p["telemetry"].emit(
        "egress_sent" if ok else "egress_failed",
        "pass" if ok else "block",
        request_ref=env.request_ref,
        transport=env.transport if env.transport in ("plain", "ohttp-only", "ohttp") else None,
        relay_id=result.get("relay_id"),
        dest_id=env.dest_id,
        key_id=result.get("key_id") if env.transport != "plain" else None,
        key_config_sha256=result.get("key_config_sha256") if env.transport != "plain" else None,
        req_bytes_bucket=bytes_bucket(size),
        resp_kind=result["resp_kind"],
        latency_ms=(time.perf_counter() - started) * 1000,
        codes=[result["transport_code"]] if result["transport_code"] else [],
        policy_version=pol.policy_version,
    )


@app.get("/healthz")
async def healthz():
    p = parts()
    pol = policy()
    rid, url = selected_relay(pol)
    return {"ok": True, "key_config_bytes": len(p["key_config"]), "relay": {"relay_id": rid, "configured": url is not None}, "policy_version": pol.policy_version, "transport_mode": pol.transport.get("mode"),
            "guard": getattr(guard, "names", None), "policy_rejected": p["watch"].rejected, "telemetry": p["telemetry"].stats(),
            "envelopes": p["envelopes"].stats(), "key_posting": p.get("posting") or None, "padding": pol.padding[0]}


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
        return _result(0, None, "B-PTH", "none")  # 봉투가 틀리면 릴레이를 고르지 않는다(이벤트 relay_id 없음)
    started = time.perf_counter()
    pol = policy()
    result = await _send(env, pol)
    _emit(env, result, started, pol)
    return result


def _media(r: safe_http.BoundedResponse) -> str:
    return (r.media_type or "").split(";")[0].strip().lower()


async def fetch_posting(client: httpx.AsyncClient, relay_url: str) -> bytes | None:
    """고른 릴레이를 거쳐 노드의 키 설정 게시값을 받아 첫 키 설정을 돌려준다(FR-ENC-06). 받지 못하거나 형식이 틀리면 None."""
    try:
        r = await safe_http.arequest(client, "GET", f"{relay_url}{config.OHTTP_KEYS_PATH}", max_bytes=4096,
                                     headers={**OUTER_HEADERS, "accept": config.MEDIA_OHTTP_KEYS})
        if r.status_code != 200 or _media(r) != config.MEDIA_OHTTP_KEYS:
            return None
        return decode_key_configs(r.content)[0]
    except (httpx.HTTPError, OhttpError, safe_http.UnsafeResponse, IndexError):
        return None


def inner_headers(env: Envelope, pol: PolicyBundle) -> list[tuple[str, str]]:
    """캡슐 안 BHTTP 요청 헤더. 실험 판 api_key_in_capsule 이면 기관 API 키 헤더가 붙는다(식별 위생 검사가 막는다, PC04)."""
    headers = xcert.capsule_headers(env.certificate, env.salt) if env.transport == "ohttp" else [("content-type", "application/json")]
    return headers + [API_KEY_HEADER] if pol.api_key_in_capsule else headers


async def _send(env: Envelope, pol: PolicyBundle) -> dict:
    p = parts()
    relay_id, relay_url = selected_relay(pol)
    if env.transport not in ("plain", "ohttp-only", "ohttp") or (env.transport != "ohttp-only" and env.certificate is None):
        return _result(0, None, "T-REQ", "error", relay_id=relay_id)
    headers = inner_headers(env, pol)
    ctx = {"dest_id": env.dest_id, "transport": env.transport, "relay_id": relay_id, "key_id": None,
           "headers": [name for name, _ in headers], "experiments": dict(pol.experiments), "certificate": env.certificate,
           "certificate_profile": env.certificate_profile, "salt_outside": env.salt is not None, "boundary_ring": p.get("boundary_ring")}
    transport = dict(pol.transport)
    # 경로·식별 위생 검사로 막히는 요청은 게시값을 받으러 나가지 않는다(키 핀 검사만 게시값이 필요하다)
    code = await guarded_check(without_key(guard), ctx, None, transport)
    if code is not None:
        return _result(0, None, code, "none", relay_id=relay_id)
    if env.transport == "ohttp-only" and (env.certificate is not None or env.salt is not None):
        return _result(0, None, "T-REQ", "error", relay_id=relay_id)
    if relay_url is None:  # 정책의 주 릴레이 주소가 이 egress 설정에 없다(보내지 않는다)
        return _result(0, None, "T-NET", "error", relay_id=relay_id)
    try:
        async with httpx.AsyncClient(timeout=config.HTTP_TIMEOUT) as client:
            key_config, key = None, None
            if env.transport != "plain":
                key_config = await fetch_posting(client, relay_url)
                p["posting"] = {"ok": key_config is not None, "ts": round(time.time(), 3), "relay_id": relay_id,
                                **({"key_id": key_config[0], "config_sha256": sha256_hex(key_config)} if key_config else {})}
                if key_config is None:
                    return _result(0, None, "T-NET", "error", relay_id=relay_id)
                key = (key_config[0], sha256_hex(key_config))
                ctx["key_id"] = key[0]
            code = await guarded_check(guard, ctx, key[1] if key else None, transport)
            if code is not None:
                return _result(0, None, code, "none", key, relay_id=relay_id)
            if env.transport == "plain":
                r = await safe_http.arequest(client, "POST", f"{relay_url}/plain", headers=OUTER_HEADERS,
                                             json={"certificate": env.certificate, "salt": env.salt, "body": env.body})
                if r.status_code >= 500:
                    return _result(0, None, "T-NET", "error", relay_id=relay_id)
                return _result(r.status_code, r.json(), None, "json", relay_id=relay_id)

            enabled, bucket = pol.padding
            inner = bhttp.encode_request(bhttp.Request("POST", "https", "node.n2sf.lab", "/v1/chat/completions", headers, canonical_json(env.body)))
            inner = bhttp.pad(inner, bucket) if enabled else inner
            wire = len(inner) if enabled else None
            if key_config is None:  # 경로 ②·③ 은 위에서 게시값을 받았다(여기 올 수 없음, 닫힘)
                return _result(0, None, "T-NET", "error", relay_id=relay_id)
            capsule, octx = seal_request(key_config, inner)
            r = await safe_http.arequest(client, "POST", f"{relay_url}/relay", content=capsule,
                                         headers={**OUTER_HEADERS, "content-type": MEDIA_REQUEST})
            if _media(r) != MEDIA_RESPONSE:
                # 캡슐이 아닌 응답은 상태 번호와 상관없이 버리고 건수만 센다(unencapsulated_response = discard, RFC 9458 5.2·5.3절).
                # 판정 코드는 예전 그대로: 400 → T-REQ, 다른 오류 → T-NET, 200 인데 캡슐 아님 → T-RES
                code = "T-RES" if r.status_code == 200 else "T-REQ" if r.status_code == 400 else "T-NET"
                return _result(0, None, code, "unencapsulated", key, wire, relay_id=relay_id)
            if r.status_code != 200:
                return _result(0, None, "T-REQ" if r.status_code == 400 else "T-NET", "error", key, wire, relay_id=relay_id)
            try:
                resp = bhttp.decode_response(octx.open_response(r.content))
            except (OhttpError, bhttp.BhttpError):
                return _result(0, None, "T-RES", "error", key, wire, relay_id=relay_id)
            return _result(resp.status, json.loads(resp.content.decode("utf-8")), None, "ohttp", key, wire, relay_id=relay_id)
    except (httpx.HTTPError, ValueError, safe_http.UnsafeResponse):
        return _result(0, None, "T-NET", "error", relay_id=relay_id)
