"""control: 관리망 제어(8087). 묶는 주소는 N2SF_CONTROL_BIND(기본 127.0.0.1, VM 에서는 관리망 주소)로 정한다.

관리자 토큰(OIDC, core 와 같은 검증기)을 받아 정책 묶음을 보여 주고 목적지를 정지·재개한다.
정지는 바로(닫는 방향), 재개는 작성자와 다른 관리자의 승인과 재개 전용 열쇠(keys/resume_signing.json, POL-RESUME-01) 서명을
거쳐야 한다(FR-PTH-06, GOV-POL-01·03). 정책 묶음 서명 열쇠는 control 에 없다(R2-M4): 묶음은 호스트 관리자 도구만 서명한다.
판정 기록은 core 의 읽기 API 를 중계한다. 관리자 토큰은 core 로 넘기지 않는다: control 이 토큰을 검증한 뒤
control 전용 위임 열쇠(keys/delegation_signing.json, CTL-DELEG-01)로 짧은 수명의 읽기 위임 주장(관리자 sub 의 HMAC 참조값,
시각, nonce)을 서명해 x-n2sf-delegation 헤더로만 보낸다(R2-L3, backend.common.delegation).
시험 관측(실험자 전용, 실제 운영에서는 볼 수 없음)은 따로 둔다. 본문 상한은 공용 512KiB(R2-M5), 자동 문서는 끈다(R2-L5).

조작·조회 기록(FR-LOG-08, GOV-PRV-02): 정지·재개 요청·승인·거절, 정책 판 적재(관측), 권한 없는 관리 요청, 판정 기록 조회·단건 열람,
요청 추적 열람, 증적 내보내기, 조작 기록 열람을 control 데이터 폴더의 추가 전용 HMAC 사슬(admin_audit.jsonl,
키 keys/audit_hmac.json CTL-AUDIT-01, backend.common.audit_trail)에 남긴다. 같은 관리자가 같은 조건으로 1분 안에 다시 조회하면
(화면의 주기 새로 고침) 한 번만 남긴다. 기록하지 못하면 조회·내보내기를 하지 않는다(503, 실패 시 닫힘).
관리 API 정식 경로는 /admin/*(분석서 IF-API-03, 결정 5), 옛 /v1/* 관리 경로는 같은 처리의 별칭이다.

정책 변경(결정 4, FR-OPS-03, GOV-POL-01): control 은 초안 작성·차이 보기·2인 승인(작성자 ≠ 승인자)까지만 하고, 승인서는 승인 전용
열쇠(keys/policy_approval_signing.json, POL-APPROVE-01)로만 서명한다(backend.control.policy_drafts). 정책 묶음 서명·배포는
관리 PC 도구(lab.tools.policy, n2sf.ps1)가 승인된 초안만 받아 한다. control 은 적재한 묶음의 승인서 서명·결속(초안 해시,
작성자 ≠ 승인자)을 다시 보고(rings/policy_approval.json), 맞지 않으면 이전 판을 유지하고 거부를 기록한다(NFR-AVL-03).
적재한 판은 발행 번호마다 보존한다(GOV-POL-02, 데이터 폴더 policy_archive/).

엔드포인트(정식 /admin/*, 별칭 /v1/*)
  GET  /admin/policy                           정책 묶음 보기(현재 판, 목적지 실효 상태, 승인 목록 근거, 승인서 요약, 적재 상태·마지막 거부)
  GET  /admin/policy/draft-template            초안 틀(지금 적재된 판의 초안 내용)
  GET  /admin/policy/drafts                    정책 초안 목록(상태·차이)
  POST /admin/policy/drafts                    초안 만들기: {"proposed": {...}, "reason", "origin": dashboard|tool} 또는
                                               {"from_proposal": 경로 관제 제안 번호}(지금 판에서 그 부분만 바꾼 초안:
                                               update_pin 핀, switch_relay 주 릴레이(PC05), hold_destination 목적지 정지(PC07))
  GET  /admin/policy/drafts/{draft_id}         초안 상세(요약, 내용, 승인서). 관리 PC 도구가 이것을 받아 서명한다
  POST /admin/policy/drafts/{draft_id}/approve 승인(작성자와 다른 관리자, 승인 전용 열쇠로 승인서 서명)
  POST /admin/policy/drafts/{draft_id}/reject  거절
  GET  /admin/policy/versions                  적재한 판 이력(보존 여부). issue=N 이면 그 판의 서명 묶음, at=시각 이면 그때 적용된 판
  GET  /admin/policy/scope/{scope_sha256}      보존한 범위표(scope.yaml) 내용
  GET  /admin/dlp-scope                        검사 범위표 현황(FR-OPS-08): 칸별 상태·강도·근거, 상태별 칸 수, 묶음과의 판·해시 대조,
                                               기본값 칸으로 판정된 건수(core /v1/scope-usage 위임 조회)
  POST /admin/destinations/{dest_id}/suspend   정지(관리자)
  POST /admin/destinations/{dest_id}/resume    재개 요청 만들기(작성자) -> 승인 대기
  GET  /admin/approvals                        재개 요청과 이력
  POST /admin/approvals/{proposal_id}/approve  승인(작성자와 다른 관리자, 재개 전용 열쇠로 서명)
  POST /admin/approvals/{proposal_id}/reject   거절
  GET  /admin/records, /admin/records/{ref}    core 판정 기록 중계(읽기 전용, 별칭 /v1/verdicts)
  GET  /admin/pathmon/{flow|requests|ohttp|rules|actions|alerts|delivery|live|conditions}, /admin/pathmon/requests/{ref}  pathmon 읽기 중계
                                               (live 는 since·epoch·limit 증분 조회. 읽기 중계는 ETag·304, backend.common.conditional)
  POST /admin/observations                     호스트 수집기가 시험 관측 기록을 올림
  GET  /admin/observations                     시험 관측(배너 포함)
  GET  /admin/experiments                      관측 시나리오·축소 실험 결과(docs/observation/*.json, 배너 포함, 읽기 전용)
  GET  /admin/evidence/export                  증적 내보내기(FR-LOG-07). format=json|csv, since, until, recent.
                                               통제 ID 별 건수·확인 상태·최근 사례·기록 위치, 묶음 해시(digest). 내려받기(attachment)
  GET  /admin/audit                            조작·조회 기록(최근 limit 건, kind 로 거르기)과 사슬 검증 결과
  GET  /admin/dp-audit/{samples|registry|baseline|ledger|proposals|stats|weekly}
                                               사후 표본 감사(DeepProve) 열람: 감사자 역할(n2sf-auditor)만(NFR-DPS-02, IF-DP-10).
                                               core 읽기 위임 중계, 열람은 조회 기록(dp_audit_view)에 남는다. 원문·토큰 열 없음
  POST /admin/dp-audit/proposals/{proposal_id}/decide  {"decision": "accept"|"reject", "reason"} 감사 제안 결정(관리자, FR-DPC-05).
                                               목적지 정지 제안을 수락하면 그 목적지를 정지한다(재개는 기존 2인 승인 절차). 결정·사유는 조작 기록
  GET  /admin/terminals                        단말 상태 목록(IF-API-03·FR-OPS-01): 단말 참조값, 상태(허용·미확인·시한 초과·격리)와 이유,
                                               마지막 보고 시각·경과, 규칙 해시 일치, 자체 점검, 에이전트 판. 서명 정책 terminals 칸.
                                               단말 ID 원값·인증서 지문은 내지 않는다. 열람은 조회 기록(terminal_view)에 남는다
  GET  /ui/admin/, /ui/pathctl/                관리 대시보드·경로 관제 화면(frontend/dist 정적 파일, N2SF_UI_DIR)
  GET  /healthz
단말 상태 등록부(N2SF_TERMINALS_DIR)는 업무망 에이전트 수신(lab.services.agent_app, /agent/* 만)이 쓰고 control 은 읽기만 한다.
격리·격리 해제 조작(FR-OPS-01)은 묶음 4b 에서 더한다.
"""
from __future__ import annotations

import asyncio
import base64
import csv
import io
import json
import os
import threading
import time
from pathlib import Path

import httpx
from fastapi import Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

from backend.common import delegation
from backend.common import http as safe_http
from backend.common.audit_trail import KEY_FILE as AUDIT_KEY_FILE
from backend.common.audit_trail import AuditTrail, TrailError, open_trail
from backend.common.canonical import canonical_json, sha256_hex
from backend.common.codes import CONFIRMED_CONTROLS, CONTROL_TBD, DICTIONARY_VERSION
from backend.common.conditional import conditional_json
from backend.common.observation import BANNER
from backend.common.oidc import ADMIN_ROLE, AUDITOR_ROLE, AuthError, TokenVerifier
from backend.common.policy import SCOPE_FILE, PolicyBundle, draft_content, load_bundle, scope_digest
from backend.common.policy_draft import APPROVAL_TTL_SECONDS, DraftError
from backend.common.schema import check as schema_check
from backend.common.policy_live import BUNDLE_FILE, BundleWatcher, floor_path, status_mark
from backend.common.service import MAX_BODY_BYTES, make_app
from backend.common.terminal_state import RegistryFolder, TerminalSettings, compliance, evaluate
from backend.common.webui import StaticUI
from backend.control.approvals import Actor, ApprovalBook, ApprovalError, actor_ref
from backend.control.observations import ObservationStore
from backend.control.policy_drafts import DraftBook, PolicyArchive
from backend.control.terminal_drafts import TerminalDraftBook, TerminalDraftError, suggestions
from backend.common import terminal_policy as tpol
from backend.dlp.scope import ScopeError, load_scope
from lab import config
from lab.services.runtime import load_resume_ring, oidc_config, terminal_policy_watcher
from lab.store import load_ring, load_signing_key, read_json

MAX_UPLOAD = MAX_BODY_BYTES  # 수집기는 200건씩 나눠 올린다
app = make_app("control", ui_headers=True)  # 모든 응답에 보안 헤더(R1-L4)
_parts: dict = {}
ui = StaticUI(Path(os.environ["N2SF_UI_DIR"]) if os.environ.get("N2SF_UI_DIR") else None, ("admin", "pathctl"))
EXPERIMENTS = ("o01", "o01plus", "fr_tst_05", "path_comparison")
MAX_EXPERIMENT_BYTES = 256 * 1024
AUDIT_FILE = "admin_audit.jsonl"
QUERY_DEDUP_SECONDS = 60.0
EXPORT_VERSION = "1"
_recent_queries: dict[tuple, float] = {}
_query_lock = threading.Lock()
_noted_rejection: dict = {}


def experiments_dir() -> Path:
    env = os.environ.get("N2SF_EXPERIMENTS_DIR")
    return Path(env) if env else Path(__file__).resolve().parents[2] / "docs" / "observation"


def parts() -> dict:
    if not _parts:
        state = config.STATE_DIR
        ring = load_ring(state / "rings" / "policy.json")
        approval_ring = load_ring(state / "rings" / config.APPROVAL_RING_FILE)  # 없으면 구성 실패(닫는 방향)
        approval_key = load_signing_key(state / "keys" / config.APPROVAL_KEY_FILE)
        bundle = load_bundle(read_json(state / "policy" / "policy_bundle.json"), ring, approval_ring)
        live = Path(config.POLICY_LIVE_DIR) if config.POLICY_LIVE_DIR else None
        data = Path(config.CONTROL_DATA)
        watch = BundleWatcher(live / BUNDLE_FILE if live else None, ring, bundle, floor_path(data), approval_ring=approval_ring)
        status_path = config.policy_status_path(Path(config.CORE_STATE) if config.CORE_STATE else None)
        if status_path is None:
            raise RuntimeError("N2SF_POLICY_STATUS_DIR 또는 N2SF_CORE_STATE 가 필요하다")
        resume_key = load_signing_key(state / "keys" / config.RESUME_KEY_FILE)  # 없으면 관리 API 구성 실패(닫는 방향)
        trail = open_trail(data / AUDIT_FILE, state / "keys" / AUDIT_KEY_FILE)  # 키가 없거나 사슬이 깨졌으면 구성 실패(닫는 방향)
        tpolicy = terminal_policy_watcher(state, approval_ring, data)  # 서명 단말 정책(FR-OPS-05). 없으면 빈 정책(초안은 503)
        tpolicy_now = tpolicy.current if tpolicy is not None else (lambda: tpol.EMPTY)
        _parts.update(
            watch=watch,
            verifier=TokenVerifier(oidc_config(state, control=True)),
            actor_key=base64.b64decode(read_json(state / "keys" / "actor_hmac.json")["key"]),
            trail=trail,
            book=ApprovalBook(policy=watch.current, ring=load_resume_ring(state), status_path=status_path, signer=lambda: resume_key,
                              history_path=data / "approvals.jsonl", mark=status_mark(data), trail=trail),
            observations=ObservationStore(data / "observations.jsonl"),
            delegation_key=load_signing_key(state / "keys" / delegation.KEY_FILE),
            drafts=DraftBook(policy=watch.current, directory=data / "policy_drafts", signer=lambda: approval_key, trail=trail),
            archive=PolicyArchive(data / "policy_archive", SCOPE_FILE),
            tpolicy=tpolicy_now,
            tdrafts=TerminalDraftBook(policy=tpolicy_now, directory=data / "terminal_drafts", signer=lambda: approval_key, trail=trail),
        )
    return _parts


def _actor(request: Request) -> Actor:
    p = parts()
    principal = p["verifier"].verify(request.headers.get("authorization"))
    return Actor(actor_ref(p["actor_key"], principal.sub), principal.roles)


def _trail() -> AuditTrail:
    trail = parts().get("trail")
    if trail is None:  # 조작 기록 없이 구성된 앱(시험 일부)은 기록이 필요한 조회를 하지 않는다
        raise TrailError("조작 기록이 구성되지 않았다")
    return trail


def note_policy() -> None:
    """운영 중 정책 판이 바뀌었으면(관리 PC 도구가 서명·배포) policy_loaded 한 행(초안 번호·범위표 해시 포함)을 남기고 그 판을
    보존한다(GOV-POL-02). 적재에서 거부한 묶음이 새로 있으면 policy_rejected 한 행을 남긴다(NFR-AVL-03, 이전 판 유지)."""
    try:
        p = parts()
        watch = p["watch"]
        b = watch.current()
        trail = _trail()
        rejection = watch.last_rejection
        if rejection and _noted_rejection.get("at") != rejection.get("at"):
            trail.append("policy_rejected", policy_version=b.policy_version, reject_kind=rejection.get("kind"),
                         reason=rejection.get("reason"), file_sha256=rejection.get("file_sha256"), rejected_issue=rejection.get("issue"),
                         rejected_policy_version=rejection.get("policy_version"), draft_id=rejection.get("draft_id"))
            _noted_rejection.clear()
            _noted_rejection.update(rejection)
        last = trail.rows(kinds=("policy_loaded",), limit=1)
        if last and last[0].get("bundle_hash") == b.bundle_hash:
            return
        archived = p["archive"].keep(b) if "archive" in p else None
        trail.append("policy_loaded", policy_version=b.policy_version, issue=b.issue, bundle_hash=b.bundle_hash,
                     signer_key_id=b.signer_key_id, bundle_version=b.bundle_version, draft_id=b.draft_id,
                     scope_version=b.scope_version, scope_sha256=b.scope_sha256, archive_sha256=archived)
    except (TrailError, OSError, KeyError, ValueError):
        pass  # 조작이 아닌 관측 기록. 사슬이 깨졌으면 조작·조회가 따로 막힌다


def log_query(actor: Actor, event: str, *, dedup: bool = True, **fields) -> JSONResponse | None:
    """조회·내보내기 기록(GOV-PRV-02). 기록하지 못하면 503 을 돌려준다(호출자는 조회를 하지 않는다)."""
    key = (actor.ref, event, json.dumps(fields, sort_keys=True, ensure_ascii=False))
    now = time.monotonic()
    with _query_lock:
        if dedup and now - _recent_queries.get(key, -1e9) < QUERY_DEDUP_SECONDS:
            return None
        if len(_recent_queries) > 512:
            _recent_queries.clear()
        _recent_queries[key] = now
    try:
        note_policy()
        _trail().append(event, actor_ref=actor.ref, policy_version=parts()["watch"].current().policy_version, **fields)
    except (TrailError, OSError, ValueError, KeyError):
        with _query_lock:
            _recent_queries.pop(key, None)
        return JSONResponse({"error": {"code": "audit_trail", "message": "조회 기록을 남기지 못해 조회하지 않는다"}}, status_code=503)
    return None


def _admin_actor(request: Request) -> tuple[Actor | None, JSONResponse | None]:
    """관리 API 읽기·시험 관측은 관리자 역할 토큰만(관리망 한정은 망 배치가 맡는다, E07). 실패하면 응답을 돌려준다.
    인증은 됐지만 관리자 역할이 없는 요청은 access_denied 로 기록한다(IF-UI-02 오류 처리)."""
    try:
        actor = _actor(request)
        if ADMIN_ROLE not in actor.roles:
            try:
                _trail().append("access_denied", actor_ref=actor.ref, path=request.url.path[:120], reason="role")
            except (TrailError, OSError, ValueError, KeyError):
                pass
            raise ApprovalError("role", "관리자 역할이 필요하다", 403)
    except (AuthError, ApprovalError) as exc:
        return None, _err(exc)
    return actor, None


def _admin(request: Request) -> JSONResponse | None:
    return _admin_actor(request)[1]


def _err(exc: Exception) -> JSONResponse:
    if isinstance(exc, AuthError):
        return JSONResponse({"error": {"code": "auth", "reason": exc.reason}}, status_code=401)
    if isinstance(exc, TrailError):
        return JSONResponse({"error": {"code": "audit_trail", "message": "조작 기록을 남기지 못해 처리하지 않는다"}}, status_code=503)
    assert isinstance(exc, (ApprovalError, DraftError, TerminalDraftError))
    return JSONResponse({"error": {"code": exc.code, "message": exc.message}}, status_code=exc.status)


@app.get("/healthz")
async def healthz():
    p = parts()
    return {"ok": True, "policy_version": p["watch"].current().policy_version}


def _approval_summary(approval: dict | None) -> dict | None:
    """승인서 요약(서명 값은 빼고). 기준 판(provision)은 None."""
    if not approval:
        return None
    keys = ("draft_id", "draft_hash", "base_issue", "base_policy_version", "author_ref", "approver_ref", "approved_at", "expires_at")
    return {**{k: approval.get(k) for k in keys}, "key_id": (approval.get("sig") or {}).get("key_id")}


def _policy_view(b: PolicyBundle, status: dict) -> dict:
    nodes = {d.dest_id: dict(d.node_provenance) for d in b.destinations.values()}
    return {
        "policy_version": b.policy_version, "issue": b.issue, "scope_version": b.scope_version, "bundle_hash": b.bundle_hash,
        "signer_key_id": b.signer_key_id, "bundle_version": b.bundle_version, "scope_sha256": b.scope_sha256,
        "approval": _approval_summary(b.approval),
        "transport": {"mode": b.transport.get("mode"), "relays": b.transport.get("relays", []), "key_pins": b.transport.get("key_pins", []),
                      "padding": b.transport.get("padding"), "unencapsulated_response": b.transport.get("unencapsulated_response"),
                      "key_posting": {"on_mismatch": b.key_posting_action}},
        "experiments": b.experiments, "auto_rules": b.auto_rules,
        "destinations": [{"dest_id": d.dest_id, "xcert_dest_id": d.public_dest_id, "operator": d.operator, "grade_ceiling": str(d.grade_ceiling), "route": d.route,
                          "status": status.get(d.dest_id), "approved_node_kids": list(d.approved_node_kids),
                          "approved_nodes": [{"kid": kid, "provenance": prov.to_dict() if (prov := nodes[d.dest_id].get(kid)) else None}
                                             for kid in d.approved_node_kids],
                          "approved_models": [{"model_id": m.model_id, "file_sha256": m.file_sha256, "deepprove_commitment": m.deepprove_commitment,
                                               "provenance": m.provenance.to_dict() if m.provenance else None} for m in d.approved_models]}
                         for d in b.destinations.values()],
    }


@app.get("/admin/policy")
@app.get("/v1/policy")
async def policy(request: Request):
    if (denied := _admin(request)) is not None:
        return denied
    note_policy()
    p = parts()
    b = p["watch"].current()
    return {**_policy_view(b, p["book"].destinations()), "loader": p["watch"].status()}


async def _json_object(request: Request) -> dict:
    raw = await request.body()
    body = json.loads(raw) if raw else {}
    if not isinstance(body, dict):
        raise ValueError("JSON 객체가 아님")
    return body


PROPOSAL_KINDS = ("update_pin", "switch_relay", "hold_destination")  # 초안으로 불러올 수 있는 제안(재개는 재개 승인 절차)


def _proposal_ok(prop: dict) -> bool:
    detail = prop.get("detail") or {}
    kind = prop.get("kind")
    if kind == "update_pin":
        return isinstance(prop.get("dest_id"), str) and isinstance(detail.get("key_id"), int) and _hex64(str(detail.get("config_sha256", "")))
    if kind == "switch_relay":
        return isinstance(detail.get("to_relay"), str) and 0 < len(detail["to_relay"]) <= 40
    if kind == "hold_destination":
        return isinstance(prop.get("dest_id"), str)
    return False


async def _proposal(proposal_id: int) -> dict:
    """경로 관제(pathmon)의 정책 변경 제안(핀 갱신·릴레이 전환·보류 정책)을 읽는다. 공개 값(key_id·키 설정 SHA-256, 릴레이 이름)만 담는다."""
    if not config.PATHMON_URL:
        raise DraftError("proposal", "경로 관제(pathmon) 주소가 없다", 502)
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            r = await safe_http.arequest(client, "GET", f"{config.PATHMON_URL.rstrip('/')}/v1/actions")
        data = r.json()
    except (httpx.HTTPError, ValueError, safe_http.UnsafeResponse) as exc:
        raise DraftError("proposal", "경로 관제(pathmon)에서 제안을 읽지 못했다", 502) from exc
    for prop in (data.get("proposals") or []) if isinstance(data, dict) else []:
        if isinstance(prop, dict) and prop.get("proposal_id") == proposal_id:
            detail = prop.get("detail") or {}
            if prop.get("kind") not in PROPOSAL_KINDS or not _proposal_ok(prop):
                raise DraftError("proposal", "초안으로 불러올 수 있는 제안(핀 갱신·릴레이 전환·보류 정책)이 아니다", 409)
            if prop.get("applied"):
                raise DraftError("proposal", "이미 반영된 제안이다", 409)
            prop["detail"] = detail
            return prop
    raise DraftError("proposal", "없는 경로 관제 제안", 404)


@app.get("/admin/policy/draft-template")
@app.get("/v1/policy/draft-template")
async def policy_draft_template(request: Request):
    """초안 틀: 지금 적재된 판의 초안 내용(발행 번호·승인서·서명 뺀 것). 화면 편집기가 이것에서 시작한다."""
    if (denied := _admin(request)) is not None:
        return denied
    b = parts()["watch"].current()
    return {"base_issue": b.issue, "base_policy_version": b.policy_version, "proposed": draft_content(b.signed_doc)}


@app.get("/admin/policy/drafts")
@app.get("/v1/policy/drafts")
async def policy_drafts(request: Request):
    if (denied := _admin(request)) is not None:
        return denied
    note_policy()
    p = parts()
    b = p["watch"].current()
    try:
        drafts = p["drafts"].list()
    except (TrailError, OSError) as exc:
        return _err(TrailError(str(exc)))
    return {"drafts": drafts, "base": {"issue": b.issue, "policy_version": b.policy_version}, "approval_ttl_seconds": APPROVAL_TTL_SECONDS}


@app.post("/admin/policy/drafts")
@app.post("/v1/policy/drafts")
async def create_policy_draft(request: Request):
    actor, denied = _admin_actor(request)
    if denied is not None:
        return denied
    assert actor is not None
    try:
        body = await _json_object(request)
        note_policy()
        drafts = parts()["drafts"]
        reason = str(body.get("reason") or "")[:200]
        if "from_proposal" in body:
            pid = body["from_proposal"]
            if not isinstance(pid, int) or isinstance(pid, bool) or pid < 1:
                raise ValueError("제안 번호")
            prop = await _proposal(pid)
            if prop["kind"] == "update_pin":
                view = drafts.create_pin_update(actor, prop["dest_id"], prop["detail"]["key_id"], prop["detail"]["config_sha256"],
                                                proposal_id=pid, reason=reason)
            elif prop["kind"] == "switch_relay":
                view = drafts.create_relay_switch(actor, prop["detail"]["to_relay"], proposal_id=pid, reason=reason)
            else:
                view = drafts.create_hold(actor, prop["dest_id"], proposal_id=pid, reason=reason)
        else:
            origin = body.get("origin", "dashboard")
            if origin not in ("dashboard", "tool"):
                raise ValueError("초안 출처")
            view = drafts.create(actor, body.get("proposed"), reason=reason, origin=origin)
        return JSONResponse({"draft": view}, status_code=201)
    except (DraftError, TrailError) as exc:
        return _err(exc)
    except (ValueError, TypeError, KeyError):
        return JSONResponse({"error": {"code": "bad_request", "message": "초안 요청 형식이 틀렸다"}}, status_code=400)


def _draft_id_ok(draft_id: str) -> bool:
    return 5 <= len(draft_id) <= 9 and draft_id[0] == "D" and draft_id[1:].isdigit()


@app.get("/admin/policy/drafts/{draft_id}")
@app.get("/v1/policy/drafts/{draft_id}")
async def policy_draft(draft_id: str, request: Request):
    if (denied := _admin(request)) is not None:
        return denied
    if not _draft_id_ok(draft_id):
        return JSONResponse({"error": "bad_ref"}, status_code=400)
    note_policy()
    try:
        return parts()["drafts"].get(draft_id)
    except (DraftError, TrailError) as exc:
        return _err(exc)


@app.post("/admin/policy/drafts/{draft_id}/approve")
@app.post("/v1/policy/drafts/{draft_id}/approve")
async def approve_policy_draft(draft_id: str, request: Request):
    actor, denied = _admin_actor(request)
    if denied is not None:
        return denied
    assert actor is not None
    if not _draft_id_ok(draft_id):
        return JSONResponse({"error": "bad_ref"}, status_code=400)
    note_policy()
    try:
        return {"draft": parts()["drafts"].approve(actor, draft_id)}
    except (DraftError, TrailError) as exc:
        return _err(exc)


@app.post("/admin/policy/drafts/{draft_id}/reject")
@app.post("/v1/policy/drafts/{draft_id}/reject")
async def reject_policy_draft(draft_id: str, request: Request):
    actor, denied = _admin_actor(request)
    if denied is not None:
        return denied
    assert actor is not None
    if not _draft_id_ok(draft_id):
        return JSONResponse({"error": "bad_ref"}, status_code=400)
    try:
        body = await _json_object(request)
        return {"draft": parts()["drafts"].reject(actor, draft_id, str(body.get("reason") or ""))}
    except (DraftError, TrailError) as exc:
        return _err(exc)
    except (ValueError, TypeError):
        return JSONResponse({"error": "bad_request"}, status_code=400)


def _version_rows() -> list[dict]:
    """적재 기록(policy_loaded)에서 판 이력. 같은 발행 번호는 처음 적재한 행만."""
    p = parts()
    archive: PolicyArchive = p["archive"]
    out: dict[int, dict] = {}
    for r in _trail().rows(kinds=("policy_loaded",)):
        issue = r.get("issue")
        if not isinstance(issue, int) or issue in out:
            continue
        doc = archive.read(issue)
        approval = _approval_summary((doc or {}).get("approval"))
        out[issue] = {"issue": issue, "policy_version": r.get("policy_version"), "bundle_hash": r.get("bundle_hash"),
                      "bundle_version": r.get("bundle_version") or (doc or {}).get("bundle_version"), "loaded_at": r.get("ts"),
                      "draft_id": r.get("draft_id"), "scope_version": r.get("scope_version") or (doc or {}).get("scope_version"),
                      "scope_sha256": r.get("scope_sha256"), "archived": doc is not None,
                      "scope_archived": archive.has_scope(r.get("scope_sha256")),
                      "author_ref": (approval or {}).get("author_ref"), "approver_ref": (approval or {}).get("approver_ref")}
    return sorted(out.values(), key=lambda v: v["issue"], reverse=True)


@app.get("/admin/policy/versions")
@app.get("/v1/policy/versions")
async def policy_versions(request: Request):
    """정책 판 이력(GOV-POL-02). issue=N 이면 그 판의 서명 묶음 그대로, at=시각 이면 그때 적용 중이던 판, policy_version 으로 거르기."""
    if (denied := _admin(request)) is not None:
        return denied
    note_policy()
    q = request.query_params
    try:
        rows = _version_rows()
        if q.get("issue") is not None:
            issue = int(q["issue"])
            row = next((v for v in rows if v["issue"] == issue), None)
            doc = parts()["archive"].read(issue)
            if row is None or doc is None:
                return JSONResponse({"error": "not_found"}, status_code=404)
            return {"version": row, "bundle": doc}
        if q.get("at") is not None:
            at = _float_param(q["at"])
            row = next((v for v in sorted(rows, key=lambda v: v["loaded_at"] or 0, reverse=True) if (v["loaded_at"] or 0) <= (at or 0)), None)
            return {"at": at, "version": row}
        version = q.get("policy_version")
        if version is not None:
            rows = [v for v in rows if v["policy_version"] == version[:80]]
        return {"count": len(rows), "versions": rows[:200]}
    except (TrailError, OSError) as exc:
        return _err(TrailError(str(exc)))
    except ValueError:
        return JSONResponse({"error": "bad_request"}, status_code=400)


@app.get("/admin/policy/scope/{scope_sha256}")
@app.get("/v1/policy/scope/{scope_sha256}")
async def policy_scope_archived(scope_sha256: str, request: Request):
    if (denied := _admin(request)) is not None:
        return denied
    text = parts()["archive"].scope_text(scope_sha256)
    if text is None:
        return JSONResponse({"error": "not_found"}, status_code=404)
    return {"scope_sha256": scope_sha256, "scope_yaml": text}


def _scope_titles() -> dict[str, str]:
    import yaml

    raw = yaml.safe_load(SCOPE_FILE.read_text(encoding="utf-8"))
    return {str(it["item"]): str(it.get("title", "")) for it in raw.get("items", [])}


@app.get("/admin/dlp-scope")
@app.get("/v1/dlp-scope")
async def dlp_scope(request: Request):
    """검사 범위표 현황(FR-OPS-08): 칸별 상태(filled·default·fixed·na)·강도·근거, 상태별 칸 수, 정책 묶음과의 판·해시 대조,
    기본값 칸으로 판정된 건수(core 판정 기록 색인 집계). core 에 닿지 않으면 건수 없이 표만 준다(usage_error)."""
    actor, denied = _admin_actor(request)
    if denied is not None:
        return denied
    assert actor is not None
    q = request.query_params
    try:
        since, until = _float_param(q.get("since")), _float_param(q.get("until"))
    except ValueError:
        return JSONResponse({"error": "bad_request"}, status_code=400)
    try:
        scope = load_scope(SCOPE_FILE)
        digest = scope_digest(SCOPE_FILE)
        titles = _scope_titles()
    except (ScopeError, OSError, ValueError):
        return JSONResponse({"error": {"code": "scope", "message": "범위표를 읽지 못했다"}}, status_code=500)
    b = parts()["watch"].current()
    params = {k: v for k, v in {"since": since, "until": until}.items() if v is not None}
    status, usage = await _core_data(actor, "/v1/scope-usage", params)
    usage_ok = status == 200 and usage is not None
    by_cell = (usage or {}).get("by_cell", {}) if usage_ok else {}
    cells = [{"item": c.item, "target": c.target, "status": c.status, "apply": c.apply, "threshold": c.threshold, "basis": c.basis,
              "defaults_used": int(by_cell.get(c.key, 0)) if usage_ok else None}
             for c in sorted(scope.cells.values(), key=lambda c: (list(titles).index(c.item) if c.item in titles else 99, c.target))]
    return {
        "scope_version": scope.version, "approved_by": scope.approved_by, "scope_sha256": digest,
        "bundle": {"policy_version": b.policy_version, "scope_version": b.scope_version, "scope_sha256": b.scope_sha256},
        "matches": {"version": scope.version == b.scope_version, "sha256": None if b.scope_sha256 is None else digest == b.scope_sha256},
        "counts": scope.counts(), "items": [{"item": k, "title": v} for k, v in titles.items()], "cells": cells,
        "usage": {k: usage.get(k) for k in ("records", "with_defaults", "by_cell", "by_scope_version", "since", "until")} if usage_ok and usage else None,
        "usage_error": None if usage_ok else "upstream_unavailable",
    }


@app.post("/admin/destinations/{dest_id}/suspend")
@app.post("/v1/destinations/{dest_id}/suspend")
async def suspend(dest_id: str, request: Request):
    try:
        note_policy()
        return parts()["book"].suspend(_actor(request), dest_id, "MANUAL")
    except (AuthError, ApprovalError) as exc:
        return _err(exc)


@app.post("/admin/destinations/{dest_id}/resume")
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


@app.get("/admin/approvals")
@app.get("/v1/approvals")
async def approvals(request: Request):
    if (denied := _admin(request)) is not None:
        return denied
    book = parts()["book"]
    return {"proposals": sorted(book.proposals.values(), key=lambda p: p["proposal_id"]), "history": book.history[-200:]}


@app.post("/admin/approvals/{proposal_id}/approve")
@app.post("/v1/approvals/{proposal_id}/approve")
async def approve(proposal_id: int, request: Request):
    try:
        return parts()["book"].approve(proposal_id, _actor(request))
    except (AuthError, ApprovalError) as exc:
        return _err(exc)


@app.post("/admin/approvals/{proposal_id}/reject")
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


def _hex64(value: str) -> bool:
    return len(value) == 64 and all(c in "0123456789abcdef" for c in value)


@app.get("/admin/records")
@app.get("/v1/verdicts")
async def verdicts(request: Request):
    actor, denied = _admin_actor(request)
    if denied is not None:
        return denied
    assert actor is not None
    allowed = {"limit", "action", "code", "dest_id", "path_mode", "since"}
    params = {k: v[:80] for k, v in request.query_params.items() if k in allowed}
    if (failed := log_query(actor, "verdict_query", filters=params)) is not None:
        return failed
    return await _core(actor, "/v1/verdicts", params, request)


@app.get("/admin/records/{request_ref}")
@app.get("/v1/verdicts/{request_ref}")
async def verdict(request_ref: str, request: Request):
    actor, denied = _admin_actor(request)
    if denied is not None:
        return denied
    assert actor is not None
    if not _hex64(request_ref):
        return JSONResponse({"error": "bad_ref"}, status_code=400)
    if (failed := log_query(actor, "verdict_read", request_ref=request_ref)) is not None:
        return failed
    return await _core(actor, f"/v1/verdicts/{request_ref}")


def _auditor_actor(request: Request) -> tuple[Actor | None, JSONResponse | None]:
    """사후 표본 감사 열람은 감사자 역할 토큰만(NFR-DPS-02). 역할이 없으면 access_denied 로 남긴다."""
    try:
        actor = _actor(request)
        if AUDITOR_ROLE not in actor.roles:
            try:
                _trail().append("access_denied", actor_ref=actor.ref, path=request.url.path[:120], reason="role")
            except (TrailError, OSError, ValueError, KeyError):
                pass
            raise ApprovalError("role", "감사자 역할이 필요하다", 403)
    except (AuthError, ApprovalError) as exc:
        return None, _err(exc)
    return actor, None


DP_VIEWS = ("samples", "registry", "baseline", "ledger", "proposals", "stats", "weekly")


def _with_decisions(data: dict) -> dict:
    """제안 목록에 control 조작 기록의 결정(수락·거절, 결정자 참조값, 시각)을 붙인다."""
    decided = {r.get("proposal_id"): r for r in _trail().rows(kinds=("dp_proposal_decision",))}
    rows = []
    for row in data.get("rows", []):
        d = decided.get(row.get("proposal_id"))
        rows.append({**row, "decision": d.get("decision") if d else None, "decided_by": d.get("actor_ref") if d else None,
                     "decided_at": d.get("ts") if d else None})
    return {**data, "rows": rows}


@app.get("/admin/dp-audit/{view}")
@app.get("/v1/dp-audit/{view}")
async def dp_audit_view(view: str, request: Request):
    actor, denied = _auditor_actor(request)
    if denied is not None:
        return denied
    assert actor is not None
    if view not in DP_VIEWS:
        return JSONResponse({"error": "not_found"}, status_code=404)
    if (failed := log_query(actor, "dp_audit_view", view=view)) is not None:
        return failed
    status, data = await _core_data(actor, f"/v1/dp-audit/{view}", {})
    if status != 200 or data is None:
        return JSONResponse({"error": "upstream_unavailable"}, status_code=502)
    return _with_decisions(data) if view == "proposals" else data


@app.post("/admin/dp-audit/proposals/{proposal_id}/decide")
@app.post("/v1/dp-audit/proposals/{proposal_id}/decide")
async def dp_audit_decide(proposal_id: str, request: Request):
    """감사 제안 결정(사람). 목적지 정지 제안 수락은 그 목적지를 바로 정지한다(닫는 방향). 증명자 점검 제안은 기록만."""
    actor, denied = _admin_actor(request)
    if denied is not None:
        return denied
    assert actor is not None
    try:
        body = await _json_object(request)
    except ValueError:
        return JSONResponse({"error": "bad_request"}, status_code=400)
    decision = body.get("decision")
    if decision not in ("accept", "reject") or not isinstance(proposal_id, str) or len(proposal_id) > 16:
        return JSONResponse({"error": "bad_request"}, status_code=400)
    status, data = await _core_data(actor, "/v1/dp-audit/proposals", {})
    if status != 200 or data is None:
        return JSONResponse({"error": "upstream_unavailable"}, status_code=502)
    prop = next((r for r in data.get("rows", []) if r.get("proposal_id") == proposal_id), None)
    if prop is None:
        return JSONResponse({"error": "not_found"}, status_code=404)
    if any(r.get("proposal_id") == proposal_id for r in _trail().rows(kinds=("dp_proposal_decision",))):
        return JSONResponse({"error": {"code": "state", "message": "이미 결정한 제안"}}, status_code=409)
    reason = str(body.get("reason", ""))[:120]
    try:
        _trail().append("dp_proposal_decision", actor_ref=actor.ref, proposal_id=proposal_id, decision=decision, proposal=prop.get("proposal"),
                        code=prop.get("code"), dest_id=prop.get("dest_id"), reason=reason)
    except (TrailError, OSError, ValueError, KeyError):
        return JSONResponse({"error": {"code": "audit_trail", "message": "조작 기록을 남기지 못해 처리하지 않는다"}}, status_code=503)
    out = {"proposal_id": proposal_id, "decision": decision, "suspended": None}
    if decision == "accept" and prop.get("proposal") == "suspend_destination":
        try:
            note_policy()
            out["suspended"] = parts()["book"].suspend(actor, str(prop.get("dest_id")), "MANUAL")
        except ApprovalError as exc:
            return _err(exc)
    return out


async def _core_data(actor: Actor, path: str, params: dict) -> tuple[int, dict | None]:
    target = httpx.URL(path, params=params).raw_path
    header = delegation.issue(parts()["delegation_key"], actor.ref, target)
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await safe_http.arequest(client, "GET", f"{config.CORE_URL.rstrip('/')}{target.decode('ascii')}", headers={delegation.HEADER: header})
        data = r.json()
    except (httpx.HTTPError, ValueError, safe_http.UnsafeResponse):
        return 502, None
    return r.status_code, data if isinstance(data, dict) else None


def _float_param(value: str | None) -> float | None:
    if value is None or value == "":
        return None
    number = float(value)
    if not (0 <= number < 1e11):
        raise ValueError("범위 밖 시각")
    return number


def build_export(summary: dict, policy_version: str, generated_at: float) -> dict:
    """core 증적 집계에 통제 ID 확인 상태(NFR-POL-07)를 붙여 내보내기 묶음을 만든다. digest = 묶음(digest 뺀)의 JCS SHA-256."""
    controls = []
    for c in summary.get("controls", []):
        control_id = str(c.get("control_id"))
        confirmed = control_id in CONFIRMED_CONTROLS
        scope = CONFIRMED_CONTROLS.get(control_id) or ("통제 없음(전달 허용)" if control_id == "-" else CONTROL_TBD)
        controls.append({"control_id": control_id, "confirmed": confirmed, "scope": scope, "count": int(c.get("count", 0)),
                         "by_action": dict(c.get("by_action", {})), "by_code": dict(c.get("by_code", {})),
                         "recent": [{k: r.get(k) for k in ("request_ref", "ts", "action", "codes", "location")} for r in c.get("recent", [])],
                         "location": c.get("location") or summary.get("location", {}).get("verdicts")})
    out = {"export_version": EXPORT_VERSION, "generated_at": round(generated_at, 3), "policy_version": policy_version,
           "dictionary_version": DICTIONARY_VERSION, "record_version": summary.get("record_version"),
           "period": {"since": summary.get("since"), "until": summary.get("until")}, "records": int(summary.get("records", 0)),
           "location": summary.get("location", {}), "controls": controls}
    out["digest"] = sha256_hex(canonical_json(out))
    schema_check("evidence_export", out)
    return out


CSV_COLUMNS = ("control_id", "confirmed", "scope", "count", "pass", "block", "hold", "codes", "recent_request_refs", "location")


def _cell(value: object) -> str:
    """CSV 수식 주입 막기(w2 CRT-32): =, +, -, @, 탭, CR 로 시작하는 칸은 앞에 ' 를 붙인다."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def export_csv(export: dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, quoting=csv.QUOTE_ALL, lineterminator="\n")
    w.writerow(CSV_COLUMNS)
    for c in export["controls"]:
        actions = c["by_action"]
        w.writerow([_cell(v) for v in (
            c["control_id"], "yes" if c["confirmed"] else "no", c["scope"], c["count"], actions.get("PASS", 0), actions.get("BLOCK", 0),
            actions.get("HOLD", 0), ";".join(f"{k}:{v}" for k, v in sorted(c["by_code"].items())),
            ";".join(f"{r['request_ref']}@{r['location'] or '-'}" for r in c["recent"]), c["location"])])
    w.writerow([_cell(v) for v in ("# digest", export["digest"], f"export_version {export['export_version']}", export["records"],
                                   "", "", "", "", "", export["policy_version"])])
    return buf.getvalue()


@app.get("/admin/evidence/export")
@app.get("/v1/evidence/export")
async def evidence_export(request: Request):
    actor, denied = _admin_actor(request)
    if denied is not None:
        return denied
    assert actor is not None
    q = request.query_params
    fmt = q.get("format", "json")
    try:
        since, until = _float_param(q.get("since")), _float_param(q.get("until"))
        recent = int(q.get("recent", "5"))
        if fmt not in ("json", "csv") or not 0 <= recent <= 20:
            raise ValueError
    except ValueError:
        return JSONResponse({"error": "bad_request"}, status_code=400)
    params = {k: v for k, v in {"since": since, "until": until, "recent": recent}.items() if v is not None}
    status, summary = await _core_data(actor, "/v1/evidence", params)
    if status != 200 or summary is None:
        return JSONResponse({"error": "upstream_unavailable"}, status_code=502)
    policy_version = parts()["watch"].current().policy_version
    export = build_export(summary, policy_version, time.time())
    payload = export_csv(export) if fmt == "csv" else json.dumps(export, ensure_ascii=False, indent=1)
    digest = sha256_hex(payload.encode("utf-8"))
    if (failed := log_query(actor, "evidence_export", dedup=False, format=fmt, since=since, until=until, records=export["records"],
                            export_digest=export["digest"], file_sha256=digest)) is not None:
        return failed
    name = f"n2sf-evidence-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.{fmt}"
    media = "text/csv; charset=utf-8" if fmt == "csv" else "application/json"
    return Response(payload.encode("utf-8"), media_type=media, headers={
        "content-disposition": f'attachment; filename="{name}"', "x-n2sf-export-sha256": digest, "cache-control": "no-store"})


@app.get("/admin/audit")
@app.get("/v1/audit")
async def audit_view(request: Request):
    actor, denied = _admin_actor(request)
    if denied is not None:
        return denied
    assert actor is not None
    q = request.query_params
    try:
        limit = int(q.get("limit", "100"))
        if not 1 <= limit <= 500:
            raise ValueError
    except ValueError:
        return JSONResponse({"error": "bad_request"}, status_code=400)
    kind = q.get("kind")
    if kind is not None and (len(kind) > 64 or not kind.replace("_", "").isalnum()):
        return JSONResponse({"error": "bad_request"}, status_code=400)
    if (failed := log_query(actor, "audit_view", limit=limit, filter_kind=kind)) is not None:
        return failed
    trail = _trail()
    check = await asyncio.to_thread(trail.verify)
    rows = trail.rows(kinds=(kind,) if kind else None, limit=limit)
    return conditional_json(request, {"trail": {**trail.stats(), "verify": check}, "count": len(rows), "rows": list(reversed(rows))}, 200)


TERMINALS_VIEW_VERSION = "2"  # 판 2(D5): 서명 단말 정책(격리·공지·적용 발행 번호), 격리 제안, 승인 대기 초안


def _policy_cols(e: dict | None) -> dict:
    e = e or {}
    return {"policy_state": e.get("state", "allowed"), "policy_action": e.get("action"), "policy_draft_id": e.get("draft_id"),
            "cert_revoked": bool(e.get("cert_revoked")), "notice": e.get("notice"), "sessions_not_before": e.get("sessions_not_before")}


def terminal_rows(folder: Path | None, settings: TerminalSettings, now: float, policy: tpol.TerminalPolicy | None = None) -> list[dict]:
    """등록부의 단말마다 지금 시각 기준 상태(core 와 같은 판단, 인증서 대조는 요청 때만). 인증서 지문은 내지 않는다.
    서명 단말 정책에 항목만 있고 보고가 없는 단말(격리 뒤 보고가 끊긴 단말 등)도 한 줄로 보인다."""
    policy = policy or tpol.EMPTY
    rows, seen = [], set()
    for record in RegistryFolder(folder).all():
        e = policy.entry(record["terminal_ref"])
        posture = evaluate(record, settings, now, policy_entry=e)
        seen.add(record["terminal_ref"])
        rows.append({"terminal_ref": record["terminal_ref"], "ref_kid": record["ref_kid"], "state": posture["state"],
                     "reason": posture["reason"], "compliance": compliance(posture), "received_at": record["received_at"],
                     "age_seconds": round(max(0.0, now - float(record["received_at"])), 1), "seq": record["seq"],
                     "self_check": record["self_check"], "profile_id": record["profile_id"], "rule_count": record["rule_count"],
                     "rules_match": settings.rules_sha256 is None or record["rules_sha256"] == settings.rules_sha256,
                     "agent_version": record["agent_version"], "collector": record["collector"], "os": record["os"],
                     "applied_issue": record.get("policy_issue"), "applied_profile": record.get("applied_profile"),
                     "enforcer": record.get("enforcer"), **_policy_cols(e)})
    for ref, e in policy.entries.items():
        if ref not in seen:
            posture = evaluate(None, settings, now, policy_entry=e)
            rows.append({"terminal_ref": ref, "ref_kid": None, "state": posture["state"], "reason": posture["reason"],
                         "compliance": compliance(posture), "received_at": 0.0, "age_seconds": None, "seq": None, "self_check": None,
                         "profile_id": None, "rule_count": None, "rules_match": False, "agent_version": None, "collector": None, "os": None,
                         "applied_issue": None, "applied_profile": None, "enforcer": None, **_policy_cols(e)})
    order = {"allowed": 1, "stale": 0, "unknown": 0, "isolated": 0}
    return sorted(rows, key=lambda r: (order.get(r["state"], 0), -r["received_at"]))


@app.get("/admin/terminals")
@app.get("/v1/terminals")
async def terminals(request: Request):
    actor, denied = _admin_actor(request)
    if denied is not None:
        return denied
    assert actor is not None
    if (failed := log_query(actor, "terminal_view")) is not None:
        return failed
    settings = parts()["watch"].current().terminal_settings
    tdrafts = parts()["tdrafts"]
    policy = parts()["tpolicy"]()
    now = time.time()
    folder = Path(config.TERMINALS_DIR) if config.TERMINALS_DIR else None
    try:
        tdrafts.note_loaded()
        rows = await asyncio.to_thread(terminal_rows, folder, settings, now, policy)
    except OSError:
        return JSONResponse({"error": {"code": "registry", "message": "단말 상태 등록부를 읽지 못했다"}}, status_code=503)
    except TrailError as exc:
        return _err(exc)
    for r in rows:
        r["pending_draft"] = tdrafts.pending_for(r["terminal_ref"])
    counts = {state: sum(1 for r in rows if r["state"] == state) for state in ("allowed", "unknown", "stale", "isolated")}
    window = int(policy.advisor.get("window_seconds", tpol.DEFAULT_ADVISOR["window_seconds"]))
    codes = ",".join(policy.advisor.get("codes", tpol.DEFAULT_ADVISOR["codes"]))
    status, data = await _core_data(actor, "/v1/terminal-incidents", {"since": str(round(now - window, 3)), "codes": codes})
    advice = suggestions(policy, (data or {}).get("terminals", []), tdrafts.pending_for) if status == 200 and data else []
    return {"view_version": TERMINALS_VIEW_VERSION, "now": round(now, 3), "settings": settings.view(), "counts": counts, "terminals": rows,
            "policy": policy.view() if policy.signed_doc is not None else None, "suggestions": advice,
            "suggestions_error": None if status == 200 else "core_unavailable",
            "note": "보고가 한 번도 없는 단말(에이전트 없음)은 등록부에 없으므로 이 목록에 나오지 않는다. core 는 그런 단말의 요청을 미확인(B-DEV, 차단)으로 판정한다"}


def _terminal_draft_id_ok(draft_id: str) -> bool:
    return 5 <= len(draft_id) <= 9 and draft_id[0] == "T" and draft_id[1:].isdigit()


@app.post("/admin/terminals/{terminal_ref}/actions")
@app.post("/v1/terminals/{terminal_ref}/actions")
async def terminal_action(terminal_ref: str, request: Request):
    """고정 동작 초안(FR-OPS-05): {"action": allow|isolate|release|end_session|refresh_list|notice|revoke_cert, "notice", "reason",
    "origin": dashboard|tool|advisor}. 다른 관리자의 승인과 관리 PC 서명을 거쳐야 적용된다."""
    actor, denied = _admin_actor(request)
    if denied is not None:
        return denied
    assert actor is not None
    if not _hex64(terminal_ref):
        return JSONResponse({"error": "bad_ref"}, status_code=400)
    try:
        body = await _json_object(request)
        action = body.get("action")
        if action not in tpol.ACTIONS:
            raise ValueError("동작")
        notice = body.get("notice")
        if notice is not None and not isinstance(notice, str):
            raise ValueError("공지")
        view = parts()["tdrafts"].create(actor, terminal_ref, action, notice=notice, reason=str(body.get("reason") or "")[:200],
                                         origin=str(body.get("origin") or "dashboard"))
        return JSONResponse({"draft": view}, status_code=201)
    except (TerminalDraftError, TrailError) as exc:
        return _err(exc)
    except (ValueError, TypeError):
        return JSONResponse({"error": {"code": "bad_request", "message": "단말 동작 요청 형식이 틀렸다"}}, status_code=400)


@app.get("/admin/terminal-drafts")
@app.get("/v1/terminal-drafts")
async def terminal_drafts(request: Request):
    actor, denied = _admin_actor(request)
    if denied is not None:
        return denied
    try:
        parts()["tdrafts"].note_loaded()
        drafts = parts()["tdrafts"].list()
    except TrailError as exc:
        return _err(exc)
    return conditional_json(request, {"drafts": drafts}, 200)


@app.get("/admin/terminal-drafts/{draft_id}")
@app.get("/v1/terminal-drafts/{draft_id}")
async def terminal_draft(draft_id: str, request: Request):
    if (denied := _admin(request)) is not None:
        return denied
    if not _terminal_draft_id_ok(draft_id):
        return JSONResponse({"error": "bad_ref"}, status_code=400)
    try:
        parts()["tdrafts"].note_loaded()
        return parts()["tdrafts"].get(draft_id)
    except (TerminalDraftError, TrailError) as exc:
        return _err(exc)


@app.post("/admin/terminal-drafts/{draft_id}/approve")
@app.post("/v1/terminal-drafts/{draft_id}/approve")
async def approve_terminal_draft(draft_id: str, request: Request):
    actor, denied = _admin_actor(request)
    if denied is not None:
        return denied
    assert actor is not None
    if not _terminal_draft_id_ok(draft_id):
        return JSONResponse({"error": "bad_ref"}, status_code=400)
    try:
        parts()["tdrafts"].note_loaded()
        return {"draft": parts()["tdrafts"].approve(actor, draft_id)}
    except (TerminalDraftError, TrailError) as exc:
        return _err(exc)


@app.post("/admin/terminal-drafts/{draft_id}/reject")
@app.post("/v1/terminal-drafts/{draft_id}/reject")
async def reject_terminal_draft(draft_id: str, request: Request):
    actor, denied = _admin_actor(request)
    if denied is not None:
        return denied
    assert actor is not None
    if not _terminal_draft_id_ok(draft_id):
        return JSONResponse({"error": "bad_ref"}, status_code=400)
    try:
        body = await _json_object(request)
        return {"draft": parts()["tdrafts"].reject(actor, draft_id, str(body.get("reason") or ""))}
    except (TerminalDraftError, TrailError) as exc:
        return _err(exc)
    except (ValueError, TypeError):
        return JSONResponse({"error": "bad_request"}, status_code=400)


PATHMON_VIEWS = ("flow", "requests", "ohttp", "rules", "actions", "alerts", "delivery", "live", "conditions")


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


@app.get("/admin/pathmon/{view}")
@app.get("/v1/pathmon/{view}")
async def pathmon_view(view: str, request: Request):
    """pathmon 읽기 API 를 관리망으로 중계한다(경계 VM 내부 8086 을 바깥에 열지 않는다)."""
    if (denied := _admin(request)) is not None:
        return denied
    if view not in PATHMON_VIEWS or not config.PATHMON_URL:
        return JSONResponse({"error": "not_found"}, status_code=404)
    conditional = request if view != "live" else None  # live 는 증분 조회라 조건부 응답을 쓰지 않는다
    return await _get(config.PATHMON_URL, f"/v1/{view}", _pathmon_params(view, request.query_params), request=conditional)


@app.get("/admin/pathmon/requests/{request_ref}")
@app.get("/v1/pathmon/requests/{request_ref}")
async def pathmon_trace(request_ref: str, request: Request):
    actor, denied = _admin_actor(request)
    if denied is not None:
        return denied
    assert actor is not None
    if not _hex64(request_ref) or not config.PATHMON_URL:
        return JSONResponse({"error": "bad_ref"}, status_code=400)
    if (failed := log_query(actor, "trace_read", request_ref=request_ref)) is not None:
        return failed
    return await _get(config.PATHMON_URL, f"/v1/requests/{request_ref}")


@app.post("/admin/observations")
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


@app.get("/admin/observations")
@app.get("/v1/observations")
async def observations(request: Request, observer: str | None = None, limit: int = 200):
    if (denied := _admin(request)) is not None:
        return denied
    return parts()["observations"].view(observer, limit)


@app.get("/admin/experiments")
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


# SDPN 통합 관제 콘솔(/sdpn/) -----------------------------------------------------------------
# 관리망(127.0.0.1:8087) 통합 대시보드: SDPN 실시간 라우팅·ML 계산 투명화·NetFlow 수집기·n2sf_guard·
# 기존 게이트웨이 관제(/admin/*, /admin/pathmon/*)·시스템 헬스를 한 화면으로 통합한다.
# 관리 조치(/sdpn/api/gov)는 실제 OIDC 관리자 JWT(n2sf-admin)를 검증해 actor_ref 와 함께 core 로 위임한다.
SDPN_UI = Path(__file__).resolve().parent / "sdpn_ui"
SDPN_FILES = {
    "index.html": "text/html; charset=utf-8",
    "style.css": "text/css; charset=utf-8",
    "app.js": "text/javascript; charset=utf-8",
    "assets/brand-shield.jpg": "image/jpeg",
    "assets/topology-backdrop.jpg": "image/jpeg",
}
SDPN_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                               "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self' tauri://localhost http://tauri.localhost https://tauri.localhost",
    "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-cache",
}
SDPN_ACTOR = sha256_hex(b"sdpn-console")[:32]  # 읽기 위임 주장의 주체 참조값(대시보드 몫)


async def _sdpn_core(method: str, path: str, params: dict | None = None, body: dict | None = None, *, sub_ref: str = SDPN_ACTOR) -> JSONResponse:
    target = httpx.URL(path, params=params).raw_path
    header = delegation.issue(parts()["delegation_key"], sub_ref, target)
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            r = await safe_http.arequest(client, method, f"{config.CORE_URL.rstrip('/')}{target.decode('ascii')}",
                                         headers={delegation.HEADER: header}, json=body)
        data = r.json()
    except (httpx.HTTPError, ValueError, safe_http.UnsafeResponse):
        return JSONResponse({"error": {"code": "upstream_unavailable"}}, status_code=502)
    return JSONResponse(data, status_code=r.status_code, headers={"Cache-Control": "no-store"})


async def _sdpn_core_raw(path: str, params: dict | None = None) -> tuple[int, dict | None]:
    target = httpx.URL(path, params=params).raw_path
    header = delegation.issue(parts()["delegation_key"], SDPN_ACTOR, target)
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            r = await safe_http.arequest(client, "GET", f"{config.CORE_URL.rstrip('/')}{target.decode('ascii')}",
                                         headers={delegation.HEADER: header})
        data = r.json()
    except (httpx.HTTPError, ValueError, safe_http.UnsafeResponse):
        return 502, None
    return r.status_code, data if isinstance(data, dict) else None


def _admin_principal(request: Request) -> tuple[Actor | None, str | None, JSONResponse | None]:
    """실제 OIDC 관리자 JWT 검증(n2sf-admin 역할 필수). (Actor, sub, 에러응답)."""
    try:
        p = parts()
        principal = p["verifier"].verify(request.headers.get("authorization"))
        actor = Actor(actor_ref(p["actor_key"], principal.sub), principal.roles)
        if ADMIN_ROLE not in actor.roles:
            try:
                _trail().append("access_denied", actor_ref=actor.ref, path=request.url.path[:120], reason="role")
            except (TrailError, OSError, ValueError, KeyError):
                pass
            raise ApprovalError("role", "관리자 역할(n2sf-admin)이 필요하다", 403)
        return actor, principal.sub, None
    except (AuthError, ApprovalError) as exc:
        return None, None, _err(exc)


@app.get("/sdpn/api/snapshot")
async def sdpn_snapshot(since: int = 0):
    return await _sdpn_core("GET", "/v1/sdpn/snapshot", {"since": max(0, min(int(since), 10**9))})


@app.get("/sdpn/api/stream")
async def sdpn_stream(request: Request, since: int = 0):
    """실시간 런타임 추적 애니메이션용 SSE 스트림(변경 시 즉시 푸시, 2초 하트비트)."""
    async def gen():
        last_seq = max(0, min(int(since), 10**9))
        ticks = 0
        while True:
            if await request.is_disconnected():
                break
            status, data = await _sdpn_core_raw("/v1/sdpn/snapshot", {"since": last_seq})
            if status == 200 and data is not None:
                cur_seq = int(data.get("last_seq") or 0)
                if ticks == 0 or cur_seq != last_seq or ticks % 5 == 0:
                    last_seq = cur_seq
                    yield f"event: snapshot\ndata: {json.dumps(data, ensure_ascii=False, separators=(',', ':'))}\n\n"
            elif ticks % 5 == 0:
                yield f"event: error\ndata: {json.dumps({'code': 'upstream_unavailable'})}\n\n"
            ticks += 1
            await asyncio.sleep(0.45)

    return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})


@app.get("/sdpn/api/auth-info")
async def sdpn_auth_info(request: Request):
    """OIDC 인증 구성 및 현재 Bearer 토큰 검증 상태 확인."""
    demo_path = Path(config.SDPN_DEMO_TOKENS) if config.SDPN_DEMO_TOKENS else None
    demo_avail = bool(config.lab_only() and demo_path is not None and demo_path.is_file())
    out: dict = {
        "auth_required": True,
        "admin_role": ADMIN_ROLE,
        "lab_demo_tokens_available": demo_avail,
        "authenticated": False,
    }
    if request.headers.get("authorization"):
        actor, sub, denied = _admin_principal(request)
        if denied is None and actor is not None:
            out.update(authenticated=True, sub=sub, actor_ref=actor.ref, roles=sorted(actor.roles))
    return JSONResponse(out, headers={"Cache-Control": "no-store"})


@app.get("/sdpn/api/demo-tokens")
async def sdpn_demo_tokens():
    """시험·시연 조립(N2SF_LAB_ONLY=1)에서만 사전 발급된 단기 OIDC 관리자 JWT(admin, admin-author)를 반환한다."""
    if not config.lab_only():
        return JSONResponse({"error": {"code": "forbidden", "message": "시험 조립(N2SF_LAB_ONLY=1)에서만 사용 가능하다"}}, status_code=403)
    path = Path(config.SDPN_DEMO_TOKENS) if config.SDPN_DEMO_TOKENS else None
    if path is None or not path.is_file():
        return JSONResponse({"error": {"code": "not_found", "message": "시연용 OIDC 토큰 파일이 없다"}}, status_code=404)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return JSONResponse({"error": {"code": "unavailable"}}, status_code=503)
    picked = {k: raw[k] for k in ("admin", "admin-author", "auditor") if isinstance(raw.get(k), str)}
    return JSONResponse({"tokens": picked, "auth_mode": "oidc"}, headers={"Cache-Control": "no-store"})


@app.get("/sdpn/api/system-health")
async def sdpn_system_health():
    """통합 대시보드 환경·헬스 탭용 실시간 서비스 상태 집계."""
    p = parts()
    b = p["watch"].current()
    trail_ok, trail_stats = False, {}
    try:
        tr = _trail()
        chk = await asyncio.to_thread(tr.verify)
        trail_ok = bool(chk.get("ok"))
        trail_stats = {**tr.stats(), "verify": chk}
    except (TrailError, OSError, ValueError):
        pass

    async def probe(url: str) -> tuple[bool, int, dict | None]:
        try:
            async with httpx.AsyncClient(timeout=3.0) as client:
                r = await safe_http.arequest(client, "GET", url)
            return r.status_code == 200, r.status_code, (r.json() if r.headers.get("content-type", "").startswith("application/json") else None)
        except (httpx.HTTPError, ValueError, safe_http.UnsafeResponse):
            return False, 0, None

    core_ok, core_code, core_body = await probe(f"{config.CORE_URL.rstrip('/')}/healthz")
    pathmon_ok, pathmon_code, _ = (await probe(f"{config.PATHMON_URL.rstrip('/')}/healthz")) if config.PATHMON_URL else (False, 0, None)
    snap_code, snap_body = await _sdpn_core_raw("/v1/sdpn/snapshot", {"since": 999999999})
    sdpn_ok = snap_code == 200 and bool((snap_body or {}).get("enabled"))
    return JSONResponse({
        "now": round(time.time(), 3),
        "control": {"ok": True, "policy_version": b.policy_version, "issue": b.issue, "scope_version": b.scope_version, "audit_chain_ok": trail_ok, "audit": trail_stats},
        "core": {"ok": core_ok and bool((core_body or {}).get("ok")), "status": core_code, "detail": core_body},
        "pathmon": {"ok": pathmon_ok, "status": pathmon_code, "configured": bool(config.PATHMON_URL)},
        "sdpn": {
            "ok": sdpn_ok,
            "model_kind": (snap_body or {}).get("model_kind"),
            "trained": bool((snap_body or {}).get("trained")),
            "flow_collector": (snap_body or {}).get("flow_collector"),
            "n2sf_guard": ((snap_body or {}).get("governance") or {}).get("n2sf_guard"),
        },
        "oidc": {"admin_role": ADMIN_ROLE, "enforced": True},
    }, headers={"Cache-Control": "no-store"})


@app.post("/sdpn/api/gov")
async def sdpn_gov(request: Request):
    """OIDC 관리자 JWT 검증 + HMAC 조작 기록 사슬 기록 후 core SDPN 관리 조치를 위임 호출한다."""
    actor, sub, denied = _admin_principal(request)
    if denied is not None:
        return denied
    assert actor is not None and sub is not None
    try:
        body = await request.json()
    except ValueError:
        return JSONResponse({"error": {"code": "bad_body"}}, status_code=400)
    if not isinstance(body, dict):
        return JSONResponse({"error": {"code": "bad_body"}}, status_code=400)
    action = body.get("action")
    terminal = body.get("terminal")
    if not isinstance(action, str) or len(action) > 64:
        return JSONResponse({"error": {"code": "bad_body"}}, status_code=400)
    payload: dict = {"action": action, "admin": sub, "actor_ref": actor.ref, "auth_mode": "oidc"}
    if isinstance(terminal, str) and len(terminal) <= 64:
        payload["terminal"] = terminal
    resp = await _sdpn_core("POST", "/v1/sdpn/gov", body=payload, sub_ref=actor.ref)
    if resp.status_code < 400:
        try:
            _trail().append("sdpn_gov", actor_ref=actor.ref, action=action, terminal=terminal[:12] if isinstance(terminal, str) else None)
        except (TrailError, OSError, ValueError, KeyError):
            pass
    return resp


@app.get("/sdpn")
async def sdpn_root():
    return Response(status_code=307, headers={"Location": "/sdpn/"})


@app.get("/sdpn/{name:path}")
async def sdpn_file(name: str):
    name = name or "index.html"
    media = SDPN_FILES.get(name)
    if media is None or not (SDPN_UI / name).is_file():
        return JSONResponse({"error": "not_found"}, status_code=404)
    return Response((SDPN_UI / name).read_bytes(), media_type=media, headers=SDPN_HEADERS)
