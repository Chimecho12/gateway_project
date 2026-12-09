"""control: 관리망 제어(8087). 묶는 주소는 N2SF_CONTROL_BIND(기본 127.0.0.1, VM 에서는 관리망 주소)로 정한다.

관리자 토큰(OIDC, core 와 같은 검증기)을 받아 정책 묶음을 보여 주고 목적지를 정지·재개한다.
정지는 바로(닫는 방향), 재개는 작성자와 다른 관리자의 승인과 재개 전용 열쇠(keys/resume_signing.json, POL-RESUME-01) 서명을
거쳐야 한다(FR-PTH-06, GOV-POL-01·03). 정책 묶음 서명 열쇠는 control 에 없다(R2-M4): 묶음은 호스트 관리자 도구만 서명한다.
판정 기록은 core 의 읽기 API 를 중계한다. 관리자 토큰은 core 로 넘기지 않는다: control 이 토큰을 검증한 뒤
control 전용 위임 열쇠(keys/delegation_signing.json, CTL-DELEG-01)로 짧은 수명의 읽기 위임 주장(관리자 sub 의 HMAC 참조값,
시각, nonce)을 서명해 x-n2sf-delegation 헤더로만 보낸다(R2-L3, backend.common.delegation).
시험 관측(실험자 전용, 실제 운영에서는 볼 수 없음)은 따로 둔다. 본문 상한은 공용 512KiB(R2-M5), 자동 문서는 끈다(R2-L5).

엔드포인트
  GET  /v1/policy                              정책 묶음 보기(현재 판, 목적지 실효 상태)
  POST /v1/destinations/{dest_id}/suspend      정지(관리자)
  POST /v1/destinations/{dest_id}/resume       재개 요청 만들기(작성자) -> 승인 대기
  GET  /v1/approvals                           재개 요청과 이력
  POST /v1/approvals/{proposal_id}/approve     승인(작성자와 다른 관리자, 재개 전용 열쇠로 서명)
  POST /v1/approvals/{proposal_id}/reject      거절
  GET  /v1/verdicts, /v1/verdicts/{ref}        core 판정 기록 중계(읽기 전용)
  GET  /v1/pathmon/{flow|requests|ohttp|rules|actions|alerts|delivery|live}, /v1/pathmon/requests/{ref}  pathmon 읽기 중계
                                               (live 는 since·epoch·limit 증분 조회. 읽기 중계는 ETag·304, backend.common.conditional)
  POST /v1/observations                        호스트 수집기가 시험 관측 기록을 올림
  GET  /v1/observations                        시험 관측(배너 포함)
  GET  /v1/experiments                         관측 시나리오·축소 실험 결과(docs/observation/*.json, 배너 포함, 읽기 전용)
  GET  /ui/admin/, /ui/pathctl/                관리 대시보드·경로 관제 화면(frontend/dist 정적 파일, N2SF_UI_DIR)
  GET  /healthz
"""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import httpx
from fastapi import Request
from fastapi.responses import JSONResponse, Response

from backend.common import delegation
from backend.common import http as safe_http
from backend.common.conditional import conditional_json
from backend.common.observation import BANNER
from backend.common.oidc import ADMIN_ROLE, AuthError, TokenVerifier
from backend.common.policy import load_bundle
from backend.common.policy_live import BUNDLE_FILE, BundleWatcher, floor_path, status_mark
from backend.common.service import MAX_BODY_BYTES, make_app
from backend.common.webui import StaticUI
from backend.control.approvals import Actor, ApprovalBook, ApprovalError, actor_ref
from backend.control.observations import ObservationStore
from lab import config
from lab.services.runtime import load_resume_ring, oidc_config
from lab.store import load_ring, load_signing_key, read_json

MAX_UPLOAD = MAX_BODY_BYTES  # 수집기는 200건씩 나눠 올린다
app = make_app("control", ui_headers=True)  # 모든 응답에 보안 헤더(R1-L4)
_parts: dict = {}
ui = StaticUI(Path(os.environ["N2SF_UI_DIR"]) if os.environ.get("N2SF_UI_DIR") else None, ("admin", "pathctl"))
EXPERIMENTS = ("o01", "o01plus", "fr_tst_05", "path_comparison")
MAX_EXPERIMENT_BYTES = 256 * 1024


def experiments_dir() -> Path:
    env = os.environ.get("N2SF_EXPERIMENTS_DIR")
    return Path(env) if env else Path(__file__).resolve().parents[2] / "docs" / "observation"


def parts() -> dict:
    if not _parts:
        state = config.STATE_DIR
        ring = load_ring(state / "rings" / "policy.json")
        bundle = load_bundle(read_json(state / "policy" / "policy_bundle.json"), ring)
        live = Path(config.POLICY_LIVE_DIR) if config.POLICY_LIVE_DIR else None
        data = Path(config.CONTROL_DATA)
        watch = BundleWatcher(live / BUNDLE_FILE if live else None, ring, bundle, floor_path(data))
        status_path = config.policy_status_path(Path(config.CORE_STATE) if config.CORE_STATE else None)
        if status_path is None:
            raise RuntimeError("N2SF_POLICY_STATUS_DIR 또는 N2SF_CORE_STATE 가 필요하다")
        resume_key = load_signing_key(state / "keys" / config.RESUME_KEY_FILE)  # 없으면 관리 API 구성 실패(닫는 방향)
        _parts.update(
            watch=watch,
            verifier=TokenVerifier(oidc_config(state, control=True)),
            actor_key=base64.b64decode(read_json(state / "keys" / "actor_hmac.json")["key"]),
            book=ApprovalBook(policy=watch.current, ring=load_resume_ring(state), status_path=status_path, signer=lambda: resume_key,
                              history_path=data / "approvals.jsonl", mark=status_mark(data)),
            observations=ObservationStore(data / "observations.jsonl"),
            delegation_key=load_signing_key(state / "keys" / delegation.KEY_FILE),
        )
    return _parts


def _actor(request: Request) -> Actor:
    p = parts()
    principal = p["verifier"].verify(request.headers.get("authorization"))
    return Actor(actor_ref(p["actor_key"], principal.sub), principal.roles)


def _admin_actor(request: Request) -> tuple[Actor | None, JSONResponse | None]:
    """관리 API 읽기·시험 관측은 관리자 역할 토큰만(관리망 한정은 망 배치가 맡는다, E07). 실패하면 응답을 돌려준다."""
    try:
        actor = _actor(request)
        if ADMIN_ROLE not in actor.roles:
            raise ApprovalError("role", "관리자 역할이 필요하다", 403)
    except (AuthError, ApprovalError) as exc:
        return None, _err(exc)
    return actor, None


def _admin(request: Request) -> JSONResponse | None:
    return _admin_actor(request)[1]


def _err(exc: Exception) -> JSONResponse:
    if isinstance(exc, AuthError):
        return JSONResponse({"error": {"code": "auth", "reason": exc.reason}}, status_code=401)
    assert isinstance(exc, ApprovalError)
    return JSONResponse({"error": {"code": exc.code, "message": exc.message}}, status_code=exc.status)


@app.get("/healthz")
async def healthz():
    p = parts()
    return {"ok": True, "policy_version": p["watch"].current().policy_version}


@app.get("/v1/policy")
async def policy(request: Request):
    if (denied := _admin(request)) is not None:
        return denied
    p = parts()
    b = p["watch"].current()
    status = p["book"].destinations()
    return {
        "policy_version": b.policy_version, "issue": b.issue, "scope_version": b.scope_version, "bundle_hash": b.bundle_hash,
        "signer_key_id": b.signer_key_id,
        "transport": {"mode": b.transport.get("mode"), "relays": b.transport.get("relays", []), "key_pins": b.transport.get("key_pins", []),
                      "padding": b.transport.get("padding"), "unencapsulated_response": b.transport.get("unencapsulated_response"),
                      "key_posting": {"on_mismatch": b.key_posting_action}},
        "experiments": b.experiments, "auto_rules": b.auto_rules,
        "destinations": [{"dest_id": d.dest_id, "xcert_dest_id": d.public_dest_id, "operator": d.operator, "grade_ceiling": str(d.grade_ceiling), "route": d.route,
                          "status": status.get(d.dest_id), "approved_node_kids": list(d.approved_node_kids),
                          "approved_models": [{"model_id": m.model_id, "file_sha256": m.file_sha256} for m in d.approved_models]}
                         for d in b.destinations.values()],
    }


@app.post("/v1/destinations/{dest_id}/suspend")
async def suspend(dest_id: str, request: Request):
    try:
        return parts()["book"].suspend(_actor(request), dest_id, "MANUAL")
    except (AuthError, ApprovalError) as exc:
        return _err(exc)


@app.post("/v1/destinations/{dest_id}/resume")
async def resume(dest_id: str, request: Request):
    try:
        raw = await request.body()
        body = await request.json() if raw else {}
        reason = body.get("reason", "") if isinstance(body, dict) else ""
        return JSONResponse(parts()["book"].request_resume(_actor(request), dest_id, str(reason)), status_code=202)
    except (AuthError, ApprovalError) as exc:
        return _err(exc)
    except ValueError:
        return JSONResponse({"error": "bad_request"}, status_code=400)


@app.get("/v1/approvals")
async def approvals(request: Request):
    if (denied := _admin(request)) is not None:
        return denied
    book = parts()["book"]
    return {"proposals": sorted(book.proposals.values(), key=lambda p: p["proposal_id"]), "history": book.history[-200:]}


@app.post("/v1/approvals/{proposal_id}/approve")
async def approve(proposal_id: int, request: Request):
    try:
        return parts()["book"].approve(proposal_id, _actor(request))
    except (AuthError, ApprovalError) as exc:
        return _err(exc)


@app.post("/v1/approvals/{proposal_id}/reject")
async def reject(proposal_id: int, request: Request):
    try:
        return parts()["book"].reject(proposal_id, _actor(request))
    except (AuthError, ApprovalError) as exc:
        return _err(exc)


async def _get(base: str, path: str, params: dict | None = None, *, headers: dict | None = None, request: Request | None = None) -> Response:
    """읽기 중계. request 를 주면 화면의 If-None-Match 와 맞대어 같으면 304(본문 없음)로 끝낸다(중계 대상에는 넘기지 않는다)."""
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            r = await safe_http.arequest(client, "GET", f"{base.rstrip('/')}{path}", params=params, headers=headers)
        data = r.json()
    except (httpx.HTTPError, ValueError, safe_http.UnsafeResponse):
        return JSONResponse({"error": "upstream_unavailable"}, status_code=502)
    if request is None:
        return JSONResponse(data, status_code=r.status_code)
    return conditional_json(request, data, r.status_code)


async def _core(actor: Actor, path: str, params: dict | None = None, request: Request | None = None) -> Response:
    target = httpx.URL(path, params=params).raw_path
    header = delegation.issue(parts()["delegation_key"], actor.ref, target)
    return await _get(config.CORE_URL, target.decode("ascii"), headers={delegation.HEADER: header}, request=request)


@app.get("/v1/verdicts")
async def verdicts(request: Request):
    actor, denied = _admin_actor(request)
    if denied is not None:
        return denied
    assert actor is not None
    allowed = {"limit", "action", "code", "dest_id", "path_mode", "since"}
    return await _core(actor, "/v1/verdicts", {k: v for k, v in request.query_params.items() if k in allowed}, request)


@app.get("/v1/verdicts/{request_ref}")
async def verdict(request_ref: str, request: Request):
    actor, denied = _admin_actor(request)
    if denied is not None:
        return denied
    assert actor is not None
    if len(request_ref) != 64 or any(c not in "0123456789abcdef" for c in request_ref):
        return JSONResponse({"error": "bad_ref"}, status_code=400)
    return await _core(actor, f"/v1/verdicts/{request_ref}")


PATHMON_VIEWS = ("flow", "requests", "ohttp", "rules", "actions", "alerts", "delivery", "live")


def _pathmon_params(view: str, query) -> dict:
    """중계할 질의 값만 형식을 확인해 넘긴다. live 만 since(순번)·epoch(16진수)를 받는다."""
    out = {}
    limit = query.get("limit")
    if limit is not None and limit.isdigit() and len(limit) <= 4:
        out["limit"] = limit
    if view == "live":
        since, epoch = query.get("since"), query.get("epoch")
        if since is not None and since.isdigit() and len(since) <= 12:
            out["since"] = since
        if epoch is not None and 0 < len(epoch) <= 16 and all(c in "0123456789abcdef" for c in epoch):
            out["epoch"] = epoch
    return out


@app.get("/v1/pathmon/{view}")
async def pathmon_view(view: str, request: Request):
    """pathmon 읽기 API 를 관리망으로 중계한다(경계 VM 내부 8086 을 바깥에 열지 않는다)."""
    if (denied := _admin(request)) is not None:
        return denied
    if view not in PATHMON_VIEWS or not config.PATHMON_URL:
        return JSONResponse({"error": "not_found"}, status_code=404)
    conditional = request if view != "live" else None  # live 는 증분 조회라 조건부 응답을 쓰지 않는다
    return await _get(config.PATHMON_URL, f"/v1/{view}", _pathmon_params(view, request.query_params), request=conditional)


@app.get("/v1/pathmon/requests/{request_ref}")
async def pathmon_trace(request_ref: str, request: Request):
    if (denied := _admin(request)) is not None:
        return denied
    if len(request_ref) != 64 or any(c not in "0123456789abcdef" for c in request_ref) or not config.PATHMON_URL:
        return JSONResponse({"error": "bad_ref"}, status_code=400)
    return await _get(config.PATHMON_URL, f"/v1/requests/{request_ref}")


@app.post("/v1/observations")
async def upload_observations(request: Request):
    if (denied := _admin(request)) is not None:
        return denied
    raw = await request.body()
    if len(raw) > MAX_UPLOAD:
        return JSONResponse({"error": "too_large"}, status_code=413)
    try:
        body = await request.json()
        records = body["records"]
        if not isinstance(records, list):
            raise ValueError
    except (ValueError, KeyError, TypeError):
        return JSONResponse({"error": "bad_request"}, status_code=400)
    accepted, rejected = parts()["observations"].add(records)
    return {"accepted": accepted, "rejected": rejected}


@app.get("/v1/observations")
async def observations(request: Request, observer: str | None = None, limit: int = 200):
    if (denied := _admin(request)) is not None:
        return denied
    return parts()["observations"].view(observer, limit)


@app.get("/v1/experiments")
async def experiments(request: Request):
    """testkit/observation 이 남긴 결과 JSON 을 그대로 보여 준다(실험자 전용, 원문 없음). 없는 결과는 빠진다."""
    if (denied := _admin(request)) is not None:
        return denied
    base = experiments_dir()
    results: dict = {}
    for name in EXPERIMENTS:
        path = base / f"{name}.json"
        try:
            if path.is_file() and path.stat().st_size <= MAX_EXPERIMENT_BYTES:
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    results[name] = data
        except (OSError, ValueError):
            continue
    return {"banner": BANNER, "resource": "test-experiments", "results": results}


@app.get("/ui")
async def ui_root():
    return ui.response("")


@app.get("/ui/{rel:path}")
async def ui_file(rel: str):
    return ui.response(rel)
