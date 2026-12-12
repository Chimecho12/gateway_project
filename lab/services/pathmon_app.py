"""pathmon: 경로 관제(8086, 경계 VM 내부망 전용). 판정 경로가 아니다(받는 쪽이 죽어도 요청 처리는 계속된다).

core·egress 의 텔레메트리 이벤트 v3 를 받아 집계하고 위험 규칙 PC01~PC09 를 평가한다(PC05·PC07 임계는 서명 정책 칸).
이벤트 인증(R2-M2·R2-L1): 출처별 HMAC 이 전송 시각 헤더(x-n2sf-event-sent-at)를 덮고, 신선도는 그 전송 시각으로 본다.
같은 서명은 재전송 장부(N2SF_RUNTIME_DIR 의 파일 장부, 없으면 재시작 울타리)로 한 번만 받는다.
자동 동작은 닫는 방향만 적용한다: PC02 는 상태 파일에 정지를 쓰고 core 는 다음 요청부터 B-APV 로 막는다.
재개·릴레이 전환(PC05)·핀 갱신(PC03)·보류 정책(PC07)은 제안만 만들고 적용하지 않는다(control 초안 → 2인 승인 → 관리 PC 서명).

엔드포인트(모두 원문·식별자 원값 없음)
  POST /v1/events                  이벤트 v3 받기(core·egress)
  GET  /v1/flow                    흐름도: 구간·릴레이·목적지 집계와 상태색, 구간별 '누가 무엇을 보는가'
  GET  /v1/requests                최근 요청 참조값 목록(request_ref, 마지막 판정, 코드)
  GET  /v1/requests/{request_ref}  요청 추적: 단계별 결과·코드·통제 ID·key_id·릴레이
  GET  /v1/ohttp                   OHTTP 상태: key_id, KEM·KDF·AEAD, 핀 상태, message/ohttp-req·res 건수, 비캡슐 응답 수
  GET  /v1/rules                   위험 규칙 PC01~PC09 상태
  GET  /v1/actions                 자동 동작 기록(닫는 방향만)과 정책 변경 제안(적용 여부·반영된 판)
  GET  /v1/conditions              비식별 조건판 C1~C4(FR-PTH-09): 운영 주체 분리·같은 키 설정·캡슐 식별 정보 강제·내용 식별 정보
  GET  /v1/alerts                  규칙 발화 기록(요청 참조값·코드·정책 버전, PC01 은 사용자 참조값별 창마다 한 번과 묶인 건수)
  GET  /v1/delivery                텔레메트리 전달 상태: core·egress 발행기의 사유별 버림 건수, 바로 보낸 정지 이벤트 수,
                                   core의 PC02 미완료 수와 봉인 저장소 쓰기 실패 여부, pathmon의 거부 건수와 재전송 장부 상태
  GET  /v1/live?since&epoch&limit  실시간 관제(증분 조회): 앞서 받은 seq 뒤에 바뀐 요청만, 단계별 결과·최근 1분 건수·목적지 상태
  GET  /v1/pathmon/...             위 읽기 API 의 별칭(control 중계와 같은 경로, 경로 관제 화면용)
읽기 API 는 ETag 를 붙이고 If-None-Match 가 같으면 304 로 끝낸다(backend.common.conditional, 화면이 1~3초마다 읽음).
  GET  /ui/pathctl/                경로 관제 화면(frontend/dist 정적 파일, N2SF_UI_DIR). 관리 대시보드는 내지 않는다.
  GET  /healthz
"""
from __future__ import annotations

import base64
import os
from dataclasses import asdict
from functools import lru_cache
from pathlib import Path

import httpx
from fastapi import Request
from fastapi.responses import JSONResponse

from backend.common import http as safe_http
from backend.common.canonical import sha256_hex
from backend.common.conditional import conditional_json
from backend.common.policy import SCOPE_FILE, load_bundle, scope_digest
from backend.common.policy_live import BUNDLE_FILE, BundleWatcher, floor_path, status_mark
from backend.common.service import make_app
from backend.common.telemetry import SENT_AT_HEADER, SIGNATURE_HEADER, SOURCE_HEADER, EventAuthenticator
from backend.common.webui import StaticUI
from backend.pathmon.monitor import Pathmon
from lab import config
from lab.services.runtime import ledger, load_event_keys, load_resume_ring
from lab.store import load_ring, read_json

MAX_EVENT_BYTES = 16 * 1024
app = make_app("pathmon", ui_headers=True)  # 모든 응답에 보안 헤더(R1-L4)
_parts: dict = {}
ui = StaticUI(Path(os.environ["N2SF_UI_DIR"]) if os.environ.get("N2SF_UI_DIR") else None, ("pathctl",))


@lru_cache(maxsize=1)
def event_authenticator(state: Path) -> EventAuthenticator:
    return EventAuthenticator(load_event_keys(state), ledger("telemetry"))


def monitor() -> Pathmon:
    if not _parts:
        ring = load_ring(config.STATE_DIR / "rings" / "policy.json")
        bundle = load_bundle(read_json(config.STATE_DIR / "policy" / "policy_bundle.json"), ring)
        live = Path(config.POLICY_LIVE_DIR) if config.POLICY_LIVE_DIR else None
        watch = BundleWatcher(live / BUNDLE_FILE if live else None, ring, bundle, floor_path(config.RUNTIME_DIR))
        status_path = config.policy_status_path(Path(config.CORE_STATE) if config.CORE_STATE else None)
        kc = read_json(config.STATE_DIR / "ohttp_key_config.json")
        key = {"key_id": kc.get("key_id", config.OHTTP_KEY_ID), "key_config_sha256": sha256_hex(base64.b64decode(kc["key_config"]))}
        _parts["mon"] = Pathmon(watch.current, load_resume_ring(config.STATE_DIR), status_path, key, mark=status_mark(config.RUNTIME_DIR))
    return _parts["mon"]


@app.get("/healthz")
async def healthz():
    m = monitor()
    return {"ok": True, "policy_version": m.policy().policy_version, "status_file": m.rules.status_path is not None, **m.stats(),
            "events": event_authenticator(config.STATE_DIR).stats()}


@app.post("/v1/events")
async def events(request: Request):
    source = request.headers.get(SOURCE_HEADER, "")
    signature = request.headers.get(SIGNATURE_HEADER, "")
    if source not in ("core", "egress") or len(signature) != 64:
        return JSONResponse({"accepted": False}, status_code=401)
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > MAX_EVENT_BYTES:
            return JSONResponse({"accepted": False}, status_code=413)
        raw.extend(chunk)
    event = event_authenticator(config.STATE_DIR).verify(source, signature, bytes(raw), request.headers.get(SENT_AT_HEADER, ""))
    if event is None:
        return JSONResponse({"accepted": False}, status_code=401)
    ok = monitor().ingest(event)
    return JSONResponse({"accepted": ok}, status_code=202 if ok else 400)


def _flow() -> dict:
    return monitor().flow()


def _requests(limit: int = 50) -> dict:
    agg = monitor().aggregator
    refs = list(agg.requests)[-max(1, min(limit, 500)):]
    out = [row for row in (agg.summary(ref) for ref in reversed(refs)) if row is not None]
    return {"count": len(out), "requests": out}


def _ohttp() -> dict:
    return monitor().ohttp_status()


def _rules() -> dict:
    m = monitor()
    return {"policy_version": m.policy().policy_version, "rules": m.rules.rules_view(), "destinations": m.rules.dest_status()}


def _actions() -> dict:
    m = monitor()
    return {"auto_actions": [asdict(a) for a in m.rules.actions], "proposals": m.proposals_view()}


@lru_cache(maxsize=1)
def _scope_cells() -> tuple[tuple[dict, ...], str | None]:
    """범위표의 '기관 식별자'(AGY_ID) 칸과 범위표 해시(C4). 읽지 못하면 빈 칸."""
    try:
        import yaml

        doc = yaml.safe_load(SCOPE_FILE.read_text(encoding="utf-8"))
        cells = tuple({k: c.get(k) for k in ("target", "status", "apply")} for c in doc.get("cells", []) if c.get("item") == "AGY_ID")
        return cells, scope_digest()
    except (OSError, ValueError, AttributeError, ImportError):
        return (), None


async def _egress_guard() -> list[str] | None:
    """egress 의 송신 검사 이름(C3). 닿지 않으면 None."""
    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            r = await safe_http.arequest(client, "GET", f"{config.EGRESS_URL.rstrip('/')}/healthz", max_bytes=64 * 1024)
        names = r.json().get("guard") if r.status_code == 200 else None
    except (*safe_http.ERRORS, AttributeError):
        return None
    return [str(n) for n in names] if isinstance(names, list) else None


async def _conditions() -> dict:
    m = monitor()
    cells, digest = _scope_cells()
    expected = m.policy().scope_sha256
    match = None if digest is None or expected is None else digest == expected
    return m.conditions(await _egress_guard(), list(cells), match)


def _alerts(limit: int = 100) -> dict:
    return {"alerts": list(monitor().rules.hit_log)[-max(1, min(limit, 500)):]}


def _since(value: str | None) -> int | None:
    return int(value) if value is not None and value.isdigit() and len(value) <= 12 else None


def _epoch(value: str | None) -> str | None:
    return value if value is not None and 0 < len(value) <= 16 and all(c in "0123456789abcdef" for c in value) else None


@app.get("/v1/flow")
async def flow(request: Request):
    return conditional_json(request, _flow())


@app.get("/v1/requests")
async def requests(request: Request, limit: int = 50):
    return conditional_json(request, _requests(limit))


@app.get("/v1/requests/{request_ref}")
async def trace(request_ref: str):
    steps = monitor().aggregator.trace(request_ref)
    if steps is None:
        return JSONResponse({"error": "not_found"}, status_code=404)
    return {"request_ref": request_ref, "steps": steps}


@app.get("/v1/live")
async def live(since: str | None = None, epoch: str | None = None, limit: int = 20):
    """실시간 관제(증분 조회). 화면이 1초마다 부른다. 바뀐 요청만 주므로 조건부 응답을 쓰지 않는다."""
    return monitor().live(_since(since), _epoch(epoch), limit)


@app.get("/v1/ohttp")
async def ohttp(request: Request):
    return conditional_json(request, _ohttp())


@app.get("/v1/rules")
async def rules(request: Request):
    return conditional_json(request, _rules())


@app.get("/v1/actions")
async def actions(request: Request):
    return conditional_json(request, _actions())


@app.get("/v1/alerts")
async def alerts(request: Request, limit: int = 100):
    return conditional_json(request, _alerts(limit))


@app.get("/v1/conditions")
async def conditions(request: Request):
    return conditional_json(request, await _conditions())


SOURCES = {"core": "CORE_URL", "egress": "EGRESS_URL"}


async def _emitter_stats(base: str, *, core: bool = False) -> dict | None:
    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            r = await safe_http.arequest(client, "GET", f"{base.rstrip('/')}/healthz", max_bytes=64 * 1024)
        health = r.json() if r.status_code == 200 else {}
        tel = health.get("telemetry")
    except (*safe_http.ERRORS, AttributeError):
        return None
    if not isinstance(tel, dict):
        return None
    keep = ("url_set", "queued", "dropped", "dropped_by_reason", "urgent_sent", "invalid")
    stats = {k: tel.get(k) for k in keep}
    if core:
        pc02 = health.get("pc02")
        if isinstance(pc02, dict) and type(pc02.get("pending")) is int:
            stats["pc02_pending"] = pc02["pending"]
        store = health.get("store")
        if isinstance(store, dict) and isinstance(store.get("write_failed"), bool):
            stats["store_write_failed"] = store["write_failed"]
    return stats


async def _delivery() -> dict:
    """텔레메트리 전달 상태(R2-M2). 관제는 판정 경로가 아니므로 버림은 여기서 보이고, 정지 이벤트는 바로 보낸다."""
    emitters = {source: await _emitter_stats(getattr(config, attr), core=source == "core") for source, attr in SOURCES.items()}
    return {"emitters": emitters, "receiver": event_authenticator(config.STATE_DIR).stats(), "collector": monitor().stats()}


@app.get("/v1/delivery")
async def delivery(request: Request):
    return conditional_json(request, await _delivery())


VIEWS = {"flow": _flow, "ohttp": _ohttp, "rules": _rules, "actions": _actions}


@app.get("/v1/pathmon/{view}")
async def alias_view(view: str, request: Request, limit: int = 50, since: str | None = None, epoch: str | None = None):
    """경로 관제 화면이 control 중계(/v1/pathmon/*)와 같은 경로로 읽게 하는 별칭. 읽기 전용."""
    if view == "live":
        return await live(since, epoch, limit)
    if view == "requests":
        return conditional_json(request, _requests(limit))
    if view == "alerts":
        return conditional_json(request, _alerts(limit))
    if view == "delivery":
        return conditional_json(request, await _delivery())
    if view == "conditions":
        return conditional_json(request, await _conditions())
    handler = VIEWS.get(view)
    if handler is None:
        return JSONResponse({"error": "not_found"}, status_code=404)
    return conditional_json(request, handler())


@app.get("/v1/pathmon/requests/{request_ref}")
async def alias_trace(request_ref: str):
    return await trace(request_ref)


@app.get("/ui")
async def ui_root():
    return ui.response("")


@app.get("/ui/{rel:path}")
async def ui_file(rel: str):
    return ui.response(rel)
