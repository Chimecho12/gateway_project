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
  GET  /v1/codes                   판정 코드 사전(DR-SCH-10). /v1/audit-codes 는 사후 감사 결과 코드 사전(별도, FR-DPC-01)
  GET  /v1/dp-audit/{samples|registry|baseline|ledger|proposals|stats|weekly}
                                   사후 표본 감사 읽기(NFR-DPS-02, IF-DP-10): 표본 상태·등록부·기준선·집계·대장·제안. 참조값·상태·해시·수치만
  GET  /healthz
사후 표본 감사(FR-DPS·DPA·DPL, backend.audit): 단말에 응답을 보낸 뒤(BackgroundTasks) 표본을 고르고 봉인·내보내기를 한다(실시간
지연에 끼지 않음, 실패는 셈만). 결과 반입·만료는 N2SF_DP_POLL_SECONDS(기본 30) 주기 작업이 한다. 판정 기록 단건 읽기는 저장된 행에
감사 첨부(audit)를 붙여 낸다(저장된 행은 그대로).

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
from starlette.background import BackgroundTask

from backend.audit.sampler import AuditMaterial
from backend.common import delegation
from backend.common.codes_audit import audit_dictionary
from backend.common import http as safe_http
from backend.common.canonical import canonical_json, hmac_hex
from backend.common.codes import dictionary, explain
from backend.common.oidc import AuthError
from backend.common.policy import Destination, PolicyError
from backend.common.service import make_app
from backend.common.schema import versions as schema_versions
from backend.common.tls import DeviceAuthError
from backend.gateway.sdpn import GovError
from backend.gateway.core.pipeline import RECORD_VERSION, RequestMeta, SendResult
from lab import config
from lab.services.runtime import CoreRuntime, build_core
from lab.services.serve import client_chain

STATUS = {"PASS": 200, "BLOCK": 403, "HOLD": 409}
runtime: CoreRuntime | None = None


def _audit():
    """사후 표본 감사 조립(열쇠가 없는 옛 상태 폴더·시험용 가짜 runtime 이면 None)."""
    return getattr(runtime, "audit", None) if runtime is not None else None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global runtime
    config.AUDIT_DIR.mkdir(parents=True, exist_ok=True)
    runtime = build_core(config.STATE_DIR, config.AUDIT_DIR)
    if (audit := _audit()) is not None and runtime.pipeline.sdpn is not None:
        audit.subscribe(runtime.pipeline.sdpn.audit_event)  # 사후 감사 진행을 관제 셈·이벤트로(요청 참조값은 SDPN 쪽에서 버림)
    ticker = asyncio.create_task(audit_loop()) if _audit() is not None else None
    try:
        yield
    finally:
        if ticker is not None:
            ticker.cancel()
            try:
                await ticker
            except asyncio.CancelledError:
                pass
        runtime.store.close()
        runtime = None


async def audit_loop() -> None:
    """사후 표본 감사 주기 작업(내보내기 재시도·결과 반입·만료). 판정 기록 저장소 잠금을 쥔 core 안에서만 돈다."""
    while True:
        await asyncio.sleep(config.DP_POLL_SECONDS)
        if (audit := _audit()) is not None:
            await asyncio.to_thread(audit.tick)


def audit_after_response(material: dict) -> None:
    """응답을 보낸 뒤 도는 표본 처리(BackgroundTask, 스레드). 실패는 감사 서비스가 셈만 한다."""
    if (audit := _audit()) is not None:
        audit.after_response(AuditMaterial(**material))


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
        "device_mtls": runtime.pipeline.device_required,  # 단말 인증서 필수 여부(끈 조립은 N2SF_LAB_ONLY=1 시험뿐)
        "schemas": schema_versions(),
        "telemetry": runtime.telemetry.stats(),
        "store": store,
        "pc02": pc02,
        "import_nonces": runtime.pipeline.importer.nonces.stats(),
        "dp_audit": audit.stats() if (audit := _audit()) is not None else None,
    }


@app.get("/v1/codes")
async def codes():
    return dictionary()


@app.get("/v1/audit-codes")
async def audit_codes():
    return audit_dictionary()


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
    attached = runtime.store.audit_of(request_ref)  # 저장된 행은 그대로, 읽을 때 최근 감사 첨부를 붙인다(FR-LOG-09)
    return {**record, "audit": attached} if attached is not None else record


DP_VIEWS = ("samples", "registry", "baseline", "ledger", "proposals", "stats", "weekly")


@app.get("/v1/dp-audit/{view}", dependencies=[Depends(require_delegation)])
async def dp_audit(view: str, limit: int = 200):
    """사후 표본 감사 읽기(control 의 감사자 역할 중계로만). 원문·토큰 열·request_id 원값은 없다."""
    assert runtime is not None
    if view not in DP_VIEWS:
        return JSONResponse({"error": "not_found"}, status_code=404)
    audit = _audit()
    if audit is None:
        return {"enabled": False, "view": view, "rows": []}
    limit = max(1, min(int(limit), 500))
    if view == "stats":
        return {"enabled": True, "view": view, "stats": audit.stats()}
    if view == "weekly":  # 주간 대장(FR-DPL-03)·선정 → 첨부 시간(NFR-DPP-04)
        return {"enabled": True, "view": view, "weekly": audit.weekly_view()}
    rows = {"samples": lambda: audit.samples_view(limit), "registry": audit.registry.summary, "baseline": audit.baseline_view,
            "ledger": lambda: audit.ledger_view(limit), "proposals": audit.proposals_view}[view]()
    return {"enabled": True, "view": view, "settings": {"rate": audit.settings.rate, "daily_cap": audit.settings.daily_cap,
                                                       "retention_days": audit.settings.retention_days, "window_n": audit.settings.window_n,
                                                       "force": audit.settings.force}, "rows": rows}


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


def _sdpn():
    return runtime.pipeline.sdpn if runtime is not None else None


@app.get("/v1/sdpn/snapshot", dependencies=[Depends(require_delegation)])
async def sdpn_snapshot(since: int = 0):
    """SDPN 관측(control 의 /sdpn/api 중계로만): 단말별 신뢰도·결정·이벤트. 원문 없음, 단말은 참조값 앞 12자."""
    assert runtime is not None
    state = _sdpn()
    if state is None:
        return {"enabled": False}
    try:
        status = (await asyncio.to_thread(runtime.policy.current)).status_of(config.EXT_DEST)
    except (OSError, ValueError, KeyError, PolicyError):
        status = None
    audit = _audit()
    # 사후 표본 감사 요약(설정·준비 상태·셈). 열쇠가 없는 옛 상태 폴더면 available False
    dp = audit.summary() if audit is not None else {"available": False}
    return {"enabled": True, **state.snapshot(max(0, int(since)), status), "dp_audit": dp}


@app.post("/v1/sdpn/gov", dependencies=[Depends(require_delegation)])
async def sdpn_gov(request: Request):
    """SDPN 관리 조치(격리·두 관리자 해제·외부 목적지 보류·재개·시연 초기화). control 이 위임 서명해 넘긴다."""
    state = _sdpn()
    if state is None:
        return JSONResponse({"error": {"code": "disabled"}}, status_code=404)
    try:
        body = await request.json()
        if not isinstance(body, dict):
            raise ValueError
        result = state.gov(
            str(body.get("action")),
            body.get("admin"),
            body.get("terminal"),
            actor_ref=body.get("actor_ref") if isinstance(body.get("actor_ref"), str) else None,
            auth_mode=str(body.get("auth_mode") or "oidc"),
        )
    except GovError as exc:
        return JSONResponse({"error": {"code": exc.code, "message": exc.message}}, status_code=409)
    except ValueError:
        return JSONResponse({"error": {"code": "bad_body"}}, status_code=400)
    return {"ok": True, "governance": result}


def _sdpn_view(plan: dict | None, record: dict) -> dict | None:
    """업무 단말 화면에 보일 SDPN 결정 요약(점수 근거는 대시보드에서)."""
    if not isinstance(plan, dict):
        return {"decision": "QUARANTINE", "reason_ko": "격리된 단말: 두 관리자 승인 전까지 모든 AI 경로 차단"} if "S-QRN" in record["codes"] else None
    keys = ("decision", "reason", "reason_ko", "route", "code", "trust", "level", "grade", "requested")
    return {k: plan.get(k) for k in keys}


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
    client_addr = request.scope.get("client")
    peer = (str(client_addr[0]), int(client_addr[1])) if isinstance(client_addr, (list, tuple)) and len(client_addr) >= 2 else None
    meta = RequestMeta(
        authorization=request.headers.get("authorization"),
        terminal_id=request.headers.get("x-n2sf-terminal-id"),
        transport=request.headers.get("x-n2sf-transport"),
        cert_profile=request.headers.get("x-n2sf-certificate-profile"),
        device=device,
        device_error=device_error,
        peer=peer,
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
        "routed_dest": record["dest_id"],
        "sdpn": _sdpn_view(decision.audit.get("sdpn"), record),
    }
    body = {"n2sf": n2sf}
    if outcome.action == "PASS":
        body["choices"] = [{"index": 0, "message": {"role": "assistant", "content": outcome.content}}]
    # 사후 표본 감사는 응답을 보낸 뒤에만(NFR-DPP-03). n2sf_gen·증거 등 감사 재료는 단말 응답에 넣지 않는다
    task = BackgroundTask(audit_after_response, outcome.audit_material) if (_audit() is not None and outcome.audit_material) else None
    return JSONResponse(body, status_code=STATUS[outcome.action], background=task)
