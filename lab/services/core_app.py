"""gateway-core: 등급 간 통제 지점(경계 VM, CDS의 내부 구성요소).

업무망에서 온 요청을 고정 단계(인증 → 단말 상태 → 형식 → 내용 판정 → 확인서 → 송신 → 반입 판정 → 전달 → 기록)로
처리한다. 통과한 요청만 '확인서 + 재조립 본문' 봉투로 송신부(gateway-egress) 또는 내부 노드에 넘기고,
돌아온 응답은 처리 증거를 보낸 확인서와 맞대어 본 뒤에만 업무망으로 들인다.

엔드포인트
  POST /v1/chat/completions        업무 단말(zone_a). 단말 인증서 mTLS 수신(8088, lab.services.serve)으로만 받는다(FR-GW-02).
                                   평문 수신(8080)으로 오면 인증서 없음으로 B-AUT. Authorization: Bearer <OIDC 토큰>,
                                   x-n2sf-transport: plain | ohttp-only | ohttp(기본), x-n2sf-terminal-id,
                                   x-n2sf-certificate-profile: external(기본, 외부용 확인서) | current(현행 확인서 O1 실험,
                                   서명된 실험 정책 current_certificate 와 실험자 역할이 모두 있을 때만, 아니면 B-IDN)
  GET  /v1/verdicts                판정 기록 목록. limit, action, code, dest_id, path_mode, since
  GET  /v1/verdicts/{request_ref}  판정 기록 단건
  GET  /v1/evidence                증적 집계(FR-LOG-07): 통제 ID 별 건수·처리별·코드별 건수·최근 사례(request_ref·시각·위치)·기록 위치.
                                   since, until, recent. 색인만 쓰고 원문·봉인 행 내용은 담지 않는다
  GET  /v1/scope-usage             범위표 기본값 칸으로 판정된 건수(FR-OPS-08): 기록 수, 기본값을 쓴 기록 수, 칸별·범위표 판별 건수.
                                   since, until. 색인만 쓴다
  GET  /v1/terminal-incidents      단말별 격리 제안 대상 판정 건수(FR-ICN-04): since, codes(쉼표). 단말은 참조값(HMAC)만. 색인만 쓴다
  GET  /v1/codes                   판정 코드 사전(DR-SCH-10)
  GET  /healthz

판정 기록·증적 읽기는 control 이 서명한 읽기 위임 주장(x-n2sf-delegation, backend.common.delegation)만 받는다(R2-L3).
응답 본문 n2sf.label 은 반입 라벨(FR-VER-09, 요청 등급 상속·하향 금지, PASS 만)이다. 기존 칸은 그대로 둔다.
관리자의 bearer 토큰은 core 로 오지 않으며 와도 쓰지 않는다.
본문 상한(R2-M5): 공용 BodyLimit(512KiB)이 Content-Length·스트림 길이를 보고 413 으로 끊는다. /v1/chat/completions 는
단말 인증서(폐기 목록 포함)와 토큰을 본문보다 먼저 검증하고, 맞지 않으면 본문을 읽지 않은 채 B-AUT 로 기록한다.
자동 문서(/docs, /redoc, /openapi.json)는 끈다(R2-L5).
"""
from __future__ import annotations

import asyncio
import secrets
import time
from contextlib import asynccontextmanager

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from backend.common import delegation
from backend.common import http as safe_http
from backend.common.canonical import canonical_json, hmac_hex
from backend.common.codes import dictionary, explain
from backend.common.oidc import AuthError
from backend.common.policy import Destination, PolicyError
from backend.common.service import make_app
from backend.common.schema import versions as schema_versions
from backend.common.tls import DeviceAuthError
from backend.gateway.core.pipeline import RECORD_VERSION, RequestMeta, SendResult
from lab import config
from lab.services.runtime import CoreRuntime, build_core
from lab.services.serve import client_chain

STATUS = {"PASS": 200, "BLOCK": 403, "HOLD": 409}
runtime: CoreRuntime | None = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global runtime
    config.AUDIT_DIR.mkdir(parents=True, exist_ok=True)
    runtime = build_core(config.STATE_DIR, config.AUDIT_DIR)
    try:
        yield
    finally:
        runtime.store.close()
        runtime = None


app = make_app("gateway-core", lifespan=lifespan)


def sign_envelope(key: bytes, envelope: dict, dest_id: str, path_mode: str, now: float | None = None) -> tuple[dict, str]:
    """core→egress 봉투(R2-L2): 전송 시각과 nonce 를 넣고 봉투 전체를 공유 키로 HMAC 한다."""
    outbound = {**envelope, "transport": path_mode, "dest_id": dest_id, "sent_at": int(time.time() if now is None else now),
                "envelope_nonce": secrets.token_hex(16)}
    return outbound, hmac_hex(key, canonical_json(outbound))


async def send(dest: Destination, envelope: dict, path_mode: str) -> SendResult:
    """송신 단계: OHTTP 목적지는 egress 로, 내부 목적지는 내부 노드로 보낸다."""
    try:
        async with httpx.AsyncClient(timeout=config.HTTP_TIMEOUT) as client:
            if dest.via_ohttp:
                assert runtime is not None
                outbound, signature = sign_envelope(runtime.egress_key, envelope, dest.dest_id, path_mode)
                r = await safe_http.arequest(client, "POST", f"{config.EGRESS_URL}/send",
                                             json=outbound, headers={config.EGRESS_SIGNATURE_HEADER: signature})
                data = r.json()
                return SendResult(int(data.get("status", 0)), data.get("payload"), data.get("transport_code"), data.get("relay_id"), data.get("resp_kind", "json"))
            r = await safe_http.arequest(client, "POST", f"{config.INTERNAL_NODE_URL}/plain", json=envelope)
            return SendResult(r.status_code, r.json(), None, None, "json")
    except (httpx.HTTPError, ValueError, safe_http.UnsafeResponse):
        return SendResult(0, None, "T-NET", None, "error")


@app.get("/healthz")
async def healthz():
    assert runtime is not None
    try:
        policy = await asyncio.to_thread(runtime.policy.current)
    except (OSError, ValueError, PolicyError):
        policy = None
    if runtime.store.write_failed:
        await asyncio.to_thread(runtime.store.recheck_write_failure)
    store = runtime.store.stats()
    pc02 = runtime.policy.suspension_stats()
    return {
        "ok": policy is not None and not store["write_failed"] and pc02["pending"] == 0,
        "policy_version": policy.policy_version if policy is not None else None,
        "scope_version": policy.scope_version if policy is not None else None,
        "registry_snapshot": runtime.registry.snapshot_hash[:16],
        "schemas": schema_versions(),
        "telemetry": runtime.telemetry.stats(),
        "store": store,
        "pc02": pc02,
        "import_nonces": runtime.pipeline.importer.nonces.stats(),
    }


@app.get("/v1/codes")
async def codes():
    return dictionary()


def require_delegation(request: Request) -> None:
    """control 의 읽기 위임 주장만 받는다(R2-L3). 없음·만료·재사용·다른 열쇠·형식 오류는 401."""
    assert runtime is not None
    if runtime.delegation is None:
        raise HTTPException(status_code=503, detail="delegation ring missing")
    try:
        path = request.scope["raw_path"]
        query = request.scope["query_string"]
        runtime.delegation.verify(request.headers.get(delegation.HEADER), path + (b"?" + query if query else b""))
    except delegation.DelegationError as exc:
        raise HTTPException(status_code=401, detail=f"delegation {exc.reason}") from exc


@app.get("/v1/verdicts", dependencies=[Depends(require_delegation)])
async def verdicts(limit: int = 50, action: str | None = None, code: str | None = None, dest_id: str | None = None, path_mode: str | None = None, since: float | None = None):
    assert runtime is not None
    records = runtime.store.query(limit=limit, action=action, code=code, dest_id=dest_id, path_mode=path_mode, since=since)
    return {"record_version": RECORD_VERSION, "count": len(records), "records": records}


@app.get("/v1/verdicts/{request_ref}", dependencies=[Depends(require_delegation)])
async def verdict(request_ref: str):
    assert runtime is not None
    record = runtime.store.get(request_ref)
    if record is None:
        return JSONResponse({"error": "not_found"}, status_code=404)
    return record


@app.get("/v1/evidence", dependencies=[Depends(require_delegation)])
async def evidence(since: float | None = None, until: float | None = None, recent: int = 5):
    assert runtime is not None
    summary = await asyncio.to_thread(runtime.store.evidence, since=since, until=until, recent=recent)
    return {"record_version": RECORD_VERSION, **summary}


@app.get("/v1/scope-usage", dependencies=[Depends(require_delegation)])
async def scope_usage(since: float | None = None, until: float | None = None):
    assert runtime is not None
    usage = await asyncio.to_thread(runtime.store.scope_usage, since=since, until=until)
    return {"record_version": RECORD_VERSION, **usage}


@app.get("/v1/terminal-incidents", dependencies=[Depends(require_delegation)])
async def terminal_incidents(since: float | None = None, codes: str = "B-RSK,D-COV,B-AUT"):
    assert runtime is not None
    picked = tuple(c for c in codes.split(",") if c in ("B-RSK", "D-COV", "B-AUT"))
    if not picked:
        raise HTTPException(status_code=400, detail="codes")
    out = await asyncio.to_thread(runtime.store.terminal_incidents, since=since, codes=picked)
    return {"record_version": RECORD_VERSION, **out}


@app.post("/v1/chat/completions")
async def chat(request: Request):
    assert runtime is not None
    started = time.perf_counter()
    device, device_error = None, None
    if runtime.devices is not None:
        chain = client_chain(request.scope)
        try:  # mTLS 로 받은 단말 인증서를 다시 본다(시험 CA 서명·용도·폐기 목록). 평문 수신이면 인증서 없음
            device = await asyncio.to_thread(runtime.devices.verify_pem, chain[0] if chain else None)
        except DeviceAuthError as exc:
            device_error = exc
    meta = RequestMeta(
        authorization=request.headers.get("authorization"),
        terminal_id=request.headers.get("x-n2sf-terminal-id"),
        transport=request.headers.get("x-n2sf-transport"),
        cert_profile=request.headers.get("x-n2sf-certificate-profile"),
        device=device,
        device_error=device_error,
    )
    try:  # 인증(단말 인증서 → 토큰)을 본문 읽기보다 먼저(R2-M5). 실패면 본문을 읽지 않고 파이프라인이 B-AUT 로 기록한다
        runtime.pipeline.authenticate(meta)
        body = await request.body()
    except AuthError:
        body = b""
    outcome = await runtime.pipeline.handle(body, meta, send)
    decision, record = outcome.decision, outcome.record
    n2sf = {
        "action": outcome.action,
        "codes": outcome.codes,
        "explain": explain(outcome.codes),
        "aggregate_grade": record["aggregate_grade"],
        "notices": decision.notices,
        "transport": record["path_mode"],
        "experimental": record["experimental"],
        "request_ref": record["request_ref"],
        "stages": [{"stage": s["stage"], "result": s["result"], "codes": s["codes"]} for s in record["stages"]],
        "evidence_check": outcome.import_result.detail if outcome.import_result else None,
        # 반입 검증을 통과한 응답만: 노드 처리 증거에 적힌 모델 ID(업무 단말 화면이 '응답한 모델'로 보인다)
        "model_id": outcome.import_result.model_id if (outcome.action == "PASS" and outcome.import_result and outcome.import_result.ok) else None,
        "policy_version": record["policy_version"],
        "scope_version": record["scope_version"],
        "turn_ref": decision.certificate.cert_hash if (outcome.action == "PASS" and decision.certificate) else None,
        "label": record["response_label"] if outcome.action == "PASS" else None,
        "latency_ms": round((time.perf_counter() - started) * 1000, 3),
    }
    body = {"n2sf": n2sf}
    if outcome.action == "PASS":
        body["choices"] = [{"index": 0, "message": {"role": "assistant", "content": outcome.content}}]
    return JSONResponse(body, status_code=STATUS[outcome.action])
