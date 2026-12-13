"""게이트웨이 core 요청 처리(PipelineOrchestrator, FR-GW-05).

단계는 고정 순서이며 건너뛸 수 없다.
  1 auth         인증: 단말 인증서(mTLS, FR-GW-02) 확인 뒤 OIDC 토큰 검증(B-AUT). 인증서가 없거나 폐기·형식 오류면 B-AUT 이고,
                 인증서 신원(CN)을 알면 그 단말 참조값을 기록에 남긴다(B-AUT 반복 단말 계수). 토큰의 단말 클레임(n2sf_tid)과
                 단말 ID 헤더는 인증서 신원과 같아야 한다(R1-L2). 인증서를 요구하지 않는 조립(device_required=False, 시험)은 헤더로 본다
  2 posture      단말 상태(FR-ICN-01): 등록부(에이전트 보고)를 요청마다 다시 읽어 허용·미확인·시한 초과·격리를 정하고, 서명 정책
                 terminals.enforce 면 허용이 아닌 단말을 B-DEV 로 막는다. 요청 시점 상태의 해시를 내부 확인서에 넣는다(FR-ICN-03)
  3 format       형식: 엄격 파싱·스키마(B-SCH), 라벨 읽기, 권위 본문 재조립, 완전 피복(D-COV), 목적지 승인(B-APV)
  4 dlp          내용 판정: dlp-svc 판정을 사전의 고정 표로 코드로 옮김(B-GRD, B-HLD, B-RSK, B-UNR 등).
                 응답이 PASS 인데 요청 등급이 세션 하한보다 낮거나 목적지 상한보다 높으면 모순 응답으로 B-ERR(계산 없이 비교만)
  5 certificate  확인서: 내부 확인서 발급(경로 ② 실험 정책이면 끔, 실험 정책 없이 ② 면 B-PTH).
                 노드에는 외부용 확인서 v2(공용 경계 키 서명, 커밋먼트)를 보낸다. 현행 확인서(O1 구성)는
                 서명된 실험 정책 current_certificate 와 실험자 역할이 모두 있을 때만 고르고, 아니면 B-IDN(FR-CRT-09)
  6 send         송신: egress 또는 내부 노드로 봉투 전달(B-TRN + T-*/N-*). 사전의 송신 코드 집합 밖 값은 B-ERR
  7 import       반입 판정: 처리 증거 6단계 대조(D-EVI, D-FNO, D-DRF, D-SWP, D-RPL). D-SWP 에서 커밋먼트를 c_salt 로 연다
  8 deliver      전달: 반입 라벨(요청 등급 상속, 하향 금지, FR-VER-09)을 붙이고 응답 원장·세션 하한·등급 이력 원장을 갱신한 뒤
                 업무망으로. 기존 반입 검사(CDS·백신) 결과는 받는 자리(InboundScanSlot)에서 받아 기록만 한다(FR-VER-10)
  9 record       기록: 판정 기록 v3 저장(키 ID ref_kid, 반입 라벨, 반입 검사 결과), 단계별 텔레메트리 발행
                 (정지를 일으키는 반입 차단 이벤트는 큐 없이 바로 보낸다)
어느 단계든 예외·시간 초과·dlp-svc 무응답이면 B-ERR 로 막는다(_error 가 예외 시 유일한 종료).
게이트웨이는 등급을 계산하거나 올리지 않는다. 등급은 dlp-svc 응답을 그대로 쓴다(FR-CHK-02).
기록·텔레메트리에는 원문·탐지 값·식별자 원값을 넣지 않는다.
"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Protocol

from backend.catalog.store import CatalogStore
from backend.common.binding import bytes_bucket, grade_of
from backend.common.canonical import canonical_json, hash_obj, hash_text
from backend.common.codes import REMOTE_ERROR_CODES, TRANSPORT_CODES, action_of, controls_for, map_dlp
from backend.common.grade import Grade
from backend.common.oidc import EXPERIMENTER_ROLE
from backend.common.policy import Destination
from backend.common.refs import InstitutionRefs
from backend.common.signing import KeyRing
from backend.common.telemetry import TelemetryEmitter
from backend.common.tls import DeviceAuthError, DeviceIdentity

from .auth import AuthError, TokenVerifier
from .certificate import CERT_PROFILES, DEFAULT_CERT_PROFILE, CertificateInput, CertificateIssuer, IssuedCertificate
from .dlp_client import DlpClient, DlpUnavailable
from .import_judge import ImportJudge, ImportResult, SentContext
from .labels.reader import LabelReader, Reading
from .labels.registry import RegistryStore
from .labels.session import LedgerEntry, LowerFloor, ResponseLedger, SessionStore
from .manifest.coverage import check_coverage
from .manifest.parser import SchemaViolation, parse_request, reason_category
from .manifest.renderer import RenderError, render_messages
from .policy_store import PolicyStore
from .posture import ALLOWED, UNKNOWN, PostureSource, UnknownPosture, posture_hash
from .records import VerdictStore
from .statement import build_statement, notices, statement_digest
from ..sdpn import SdpnState, integrity_view, scan_response

INTERNAL_MODEL = "int-ai"  # SDPN 이 내부로 전환할 때 쓰는 요청 모델 이름(정책 int-ai 목적지의 request_models)
STAGES =("auth", "posture", "format", "dlp", "certificate", "send", "import", "deliver", "record")
PATH_MODES = ("plain", "ohttp-only", "ohttp")  # ① 평문 중계, ② OHTTP 단독(실험), ③ OHTTP + 게이트웨이(기본)
DEFAULT_PATH = "ohttp"
MAX_RESPONSE_CHARS = 20000
DLP_CONTRACT = "1.1"
RECORD_VERSION = "3"
NO_SCAN = {"status": "no_result", "source": None, "result_ref": None}
LABEL_BASIS = "inherit_request"


class InboundScanSlot(Protocol):
    """기존 반입 검사(CDS·백신) 결과를 받는 자리(FR-VER-10). 게이트웨이는 결과를 판정에 쓰지 않고 기록만 한다.

    돌려줄 값: {"status": "no_result" | "clean" | "flagged", "source": 검사 장비 이름 | None, "result_ref": 결과 참조값 | None}.
    응답 원문을 저장·기록하면 안 된다. 예외·형식 오류는 '결과 없음(scanner_error)'으로 기록한다."""

    def scan(self, request_ref: str | None, response_text: str) -> dict: ...


class NoInboundScan:
    """연결된 반입 검사가 없다(기본). 늘 결과 없음."""

    def scan(self, request_ref: str | None, response_text: str) -> dict:
        return dict(NO_SCAN)


@dataclass
class RequestMeta:
    authorization: str | None = None
    terminal_id: str | None = None
    transport: str | None = None
    cert_profile: str | None = None  # x-n2sf-certificate-profile: external(기본) | current(O1 실험, 정책·역할 둘 다 필요)
    device: DeviceIdentity | None = None  # mTLS 로 확인한 단말 인증서 신원(FR-GW-02)
    device_error: DeviceAuthError | None = None  # 단말 인증서 확인 실패(없음·폐기·형식·폐기 목록)
    peer: tuple[str, int] | None = None  # 실제 연결 피어 (src_ip, src_port) — NetFlow 수집기용


@dataclass
class StageResult:
    stage: str
    result: str  # pass | block | hold | skipped | unknown | error | not_reached
    codes: list[str]
    latency_ms: float
    note: str | None = None

    def record(self) -> dict:
        return {"stage": self.stage, "result": self.result, "codes": list(self.codes), "latency_ms": round(self.latency_ms, 3), "note": self.note}


@dataclass
class RequestContext:
    request_ref: str | None = None
    user_ref: str | None = None
    terminal_ref: str | None = None
    role: str | None = None
    path_mode: str | None = None  # 경로 헤더를 확인한 뒤의 요청 경로
    request_id: str | None = None  # 처리 중에만 쓰고 기록하지 않는다
    actor_ref: str | None = None  # 관제 경보 묶음용(B-PTH 이벤트에만 싣는다). 판정 기록에는 남기지 않는다
    posture: str = UNKNOWN  # 요청 시점 단말 상태(allowed | unknown | stale | isolated)


@dataclass
class Decision:
    action: str  # PASS | BLOCK | HOLD
    codes: list[str]
    aggregate_grade: Grade | None = None
    outbound_body: dict | None = None
    certificate: IssuedCertificate | None = None
    statement: dict | None = None
    notices: list[str] = field(default_factory=list)
    audit: dict = field(default_factory=dict)
    stages: list[StageResult] = field(default_factory=list)
    ctx: RequestContext = field(default_factory=RequestContext)
    destination: Destination | None = None
    policy_version: str | None = None
    scope_version: str | None = None
    defaults_used: list[str] = field(default_factory=list)
    path_mode: str | None = None
    experimental: bool = False
    key_pin: dict | None = None
    cert_profile: str = DEFAULT_CERT_PROFILE
    response_label: dict | None = None  # 반입 라벨(전달한 응답에만)
    inbound_scan: dict = field(default_factory=lambda: dict(NO_SCAN))


@dataclass
class SendResult:
    status: int
    payload: dict | None
    transport_code: str | None = None
    relay_id: str | None = None
    resp_kind: str = "json"


Sender = Callable[[Destination, dict, str], Awaitable[SendResult]]


@dataclass
class Outcome:
    action: str
    codes: list[str]
    decision: Decision
    content: str | None
    record: dict
    import_result: ImportResult | None = None
    # 사후 표본 감사 재료(FR-DPS-01): 전달한 외부 목적지 응답만. 메모리에만 두고 기록·텔레메트리에는 넣지 않는다(repr 도 끔)
    audit_material: dict | None = field(default=None, repr=False)


class _Run:
    """단계 실행 기록. 단계마다 시작·끝을 재고, 끝나지 않은 단계는 not_reached 로 채운다."""

    def __init__(self) -> None:
        self.stages: list[StageResult] = []
        self.current: str | None = None
        self._t = 0.0

    def start(self, stage: str) -> None:
        self.current, self._t = stage, time.perf_counter()

    def done(self, result: str, codes: list[str] | None = None, note: str | None = None) -> None:
        assert self.current is not None
        self.stages.append(StageResult(self.current, result, list(codes or []), (time.perf_counter() - self._t) * 1000, note))
        self.current = None

    def fill(self) -> list[StageResult]:
        seen = {s.stage for s in self.stages}
        return self.stages + [StageResult(s, "not_reached", [], 0.0) for s in STAGES if s not in seen]


class GatewayPipeline:
    def __init__(
        self,
        *,
        catalog: CatalogStore,
        registry: RegistryStore,
        sessions: SessionStore,
        ledger: ResponseLedger,
        user_keys: KeyRing,
        policy: PolicyStore,
        dlp: DlpClient,
        issuer: CertificateIssuer,
        refs: InstitutionRefs,
        verifier: TokenVerifier,
        importer: ImportJudge,
        posture: PostureSource | None = None,
        telemetry: TelemetryEmitter | None = None,
        store: VerdictStore | None = None,
        block_on_coverage_mismatch: bool = True,
        inbound_scan: InboundScanSlot | None = None,
        device_required: bool = False,
        sdpn: SdpnState | None = None,
    ) -> None:
        self.sdpn = sdpn  # SDPN 하이브리드 라우팅(None 이면 예전처럼 요청한 목적지만)
        self.catalog = catalog
        self.registry = registry
        self.sessions = sessions
        self.ledger = ledger
        self.policy = policy
        self.dlp = dlp
        self.issuer = issuer
        self.refs = refs
        self.verifier = verifier
        self.importer = importer
        self.posture = posture or UnknownPosture()
        self.telemetry = telemetry or TelemetryEmitter(None, "core")
        self.store = store or VerdictStore(None)
        self.inbound = inbound_scan or NoInboundScan()
        self.device_required = device_required
        self.reader = LabelReader(catalog, registry, sessions, ledger, user_keys)
        self._block_on_cov = block_on_coverage_mismatch

    # 1~5단계 ------------------------------------------------------------------

    def authenticate(self, meta: RequestMeta):
        """1단계 인증(본문을 읽기 전에도 부른다, R2-M5). 단말 인증서 → 헤더 대조 → 토큰(n2sf_tid = 인증서 신원).
        실패하면 AuthError. 돌려주는 값: (Principal, 단말 ID)."""
        if meta.device_error is not None:
            raise AuthError(f"client_cert:{meta.device_error.reason}")
        if meta.device is None:
            if self.device_required:
                raise AuthError("client_cert:missing")
            terminal_id = meta.terminal_id
        else:
            terminal_id = meta.device.terminal_id
            if meta.terminal_id is not None and meta.terminal_id != terminal_id:
                raise AuthError("terminal")
        principal = self.verifier.verify_terminal(meta.authorization, terminal_id)
        if not principal.terminal:
            raise AuthError("terminal")
        return principal, terminal_id

    def evaluate(self, body: dict | bytes, meta: RequestMeta | None = None) -> Decision:
        run = _Run()
        ctx = RequestContext()
        try:
            return self._evaluate(body, meta or RequestMeta(), run, ctx)
        except Exception as exc:  # 실패 시 차단
            return self._error(run, ctx, exc)

    def _error(self, run: _Run, ctx: RequestContext, exc: BaseException) -> Decision:
        """예외 시 유일한 종료(BlockResponder): 진행 중이던 단계를 error 로 닫고 B-ERR 로 막는다."""
        if run.current is not None:
            run.done("error", ["B-ERR"], type(exc).__name__)
        return Decision("BLOCK", ["B-ERR"], audit={"error": type(exc).__name__}, stages=run.fill(), ctx=ctx)

    def _stop(self, run: _Run, ctx: RequestContext, result: str, codes: list[str], note: str | None = None, **kw) -> Decision:
        run.done(result, codes, note)
        kw.setdefault("path_mode", ctx.path_mode)
        return Decision(action_of(codes), codes, stages=run.fill(), ctx=ctx, **kw)

    def _evaluate(self, body: dict | bytes, meta: RequestMeta, run: _Run, ctx: RequestContext) -> Decision:
        # 1 인증(단말 인증서 → 토큰)
        run.start("auth")
        known = meta.device.terminal_id if meta.device else (meta.device_error.terminal_id if meta.device_error else None)
        if known:  # CA 가 서명한 인증서의 신원: B-AUT 이어도 단말 참조값을 남긴다(B-AUT 반복 단말 계수, FR-ICN-04)
            ctx.terminal_ref = self.refs.terminal_ref(known)
        try:
            principal, terminal_id = self.authenticate(meta)
        except AuthError as exc:
            return self._stop(run, ctx, "block", ["B-AUT"], exc.reason)
        ctx.user_ref, ctx.role = self.refs.user_ref(principal.sub), principal.role
        ctx.actor_ref = self.refs.actor_ref(principal.sub)
        ctx.terminal_ref = self.refs.terminal_ref(terminal_id)
        control = self.posture.control(ctx.terminal_ref)  # 서명 단말 정책의 그 단말 항목(FR-OPS-05)
        if control is not None:
            if control.get("cert_revoked"):
                return self._stop(run, ctx, "block", ["B-AUT"], "client_cert:revoked_policy")
            not_before = control.get("sessions_not_before")
            if not_before is not None and (principal.issued_at is None or principal.issued_at <= int(not_before)):
                return self._stop(run, ctx, "block", ["B-AUT"], "session_ended")
        run.done("pass", note="단말 인증서(mTLS)·토큰 결속" if meta.device else "단말 ID 헤더·토큰 결속")

        # 2 단말 상태(등록부를 다시 읽음, FR-ICN-01)
        run.start("posture")
        policy_now = self.policy.current()  # 강제 여부·시한·기준 프로필은 서명 정책 terminals 칸(판 7)
        settings = policy_now.terminal_settings
        posture = self.posture.state(ctx.terminal_ref, settings, meta.device.cert_sha256 if meta.device else None)
        ctx.posture = posture["state"] if posture.get("state") in ("allowed", "unknown", "stale", "isolated") else UNKNOWN
        device_posture_hash = posture_hash(posture)
        note = f"단말 상태 {ctx.posture}({posture.get('reason')})"
        if ctx.posture != ALLOWED:
            if settings.enforce or posture.get("reason") in ("policy_isolated", "policy_revoked"):  # 관리자 격리는 강제 설정과 상관없이
                return self._stop(run, ctx, "block", ["B-DEV"], note, policy_version=policy_now.policy_version)
            run.done("unknown", note=note + ", 강제 끔(서명 정책 terminals.enforce)")
        else:
            run.done("pass", note=note)

        # 3 형식
        run.start("format")
        if self.sdpn is not None and self.sdpn.is_quarantined(ctx.terminal_ref):  # SDPN 격리 단말: 본문을 보지 않고 모든 AI 경로 차단
            return self._stop(run, ctx, "block", ["S-QRN"], "SDPN 격리 단말(두 관리자 승인 전까지 AI 경로 없음)",
                              policy_version=policy_now.policy_version)
        path_mode = meta.transport or DEFAULT_PATH
        if path_mode not in PATH_MODES:
            return self._stop(run, ctx, "block", ["B-SCH"], "경로 헤더 값 오류", audit={"reason": "경로 헤더 값 오류"})
        ctx.path_mode = path_mode
        cert_profile = meta.cert_profile or DEFAULT_CERT_PROFILE
        if cert_profile not in CERT_PROFILES:
            return self._stop(run, ctx, "block", ["B-SCH"], "확인서 구성 헤더 값 오류", audit={"reason": "확인서 구성 헤더 값 오류"})
        try:
            req = parse_request(body)
        except SchemaViolation as exc:
            return self._stop(run, ctx, "block", ["B-SCH"], reason_category(exc.reason), audit={"reason": reason_category(exc.reason)})
        manifest = req.manifest
        ctx.request_id = manifest["request_id"]
        ctx.request_ref = self.refs.request_ref(ctx.request_id)
        reading = self.reader.read(manifest)
        audit: dict = {"manifest_hash": req.manifest_hash, "session_floor": str(reading.session_floor), "unresolved": reading.unresolved}
        if reading.schema_errors:
            audit["reason"] = reading.schema_errors[0]
            return self._stop(run, ctx, "block", ["B-SCH"], reading.schema_errors[0], audit=audit)
        outbound: dict | None = None
        if not reading.unresolved:  # 라벨을 못 읽은 구성요소가 있으면 재조립하지 않고 dlp-svc 판단(UNLABELED)을 받는다
            try:
                rendered = render_messages(reading.template, reading.parts(), manifest.get("render_options", {}).get("mark_portions", True))
            except RenderError:
                audit["reason"] = "렌더링 오류"
                return self._stop(run, ctx, "block", ["B-SCH"], "렌더링 오류", audit=audit)
            coverage = check_coverage(req.client_messages, rendered)
            audit["coverage"] = {"covered": coverage.covered, "first_diff_index": coverage.first_diff_index}
            if not coverage.covered and self._block_on_cov:
                return self._stop(run, ctx, "block", ["D-COV"], audit=audit)
            outbound = {"model": req.model, "messages": rendered, **req.params}
        dest, policy, refuse = self.policy.resolve(req.model)
        requested_dest, ext_down = dest, False
        if "external_model" in req.params and (path_mode != DEFAULT_PATH or not dest or not dest.via_ohttp):
            return self._stop(run, ctx, "block", ["B-SCH"], "외부 AI 기본 경로에서만 모델을 선택할 수 있습니다.", audit=audit)
        if refuse and self.sdpn is not None and dest is not None and dest.via_ohttp:
            # 외부 목적지가 정지(PC02 등)면 SDPN 이 내부 AI 로 업무를 잇는다(Restrict, S-RST). 내부도 못 쓰면 그대로 B-APV
            alt, _, alt_refuse = self.policy.resolve(INTERNAL_MODEL)
            if alt is not None and not alt_refuse:
                dest, refuse, ext_down = alt, None, True
                if outbound is not None:
                    outbound["model"] = INTERNAL_MODEL
                    outbound.pop("external_model", None)
        audit["destination"] = dest.dest_id if dest else None
        if refuse:
            return self._stop(run, ctx, "block", [refuse], "승인 목록 밖 또는 정지된 목적지", audit=audit, destination=dest, policy_version=policy.policy_version)
        assert dest is not None
        run.done("pass")

        # 4 내용 판정(dlp-svc) + SDPN 동적 할당(N2SF 등급 + 단말 신뢰도 → 외부·내부·Restrict·격리)
        run.start("dlp")
        got = self._judge(run, ctx, policy, dest, reading, manifest, outbound, audit, path_mode)
        if isinstance(got, Decision):
            return got
        dlp, dlp_codes, statement, aggregate, common = got
        sdpn_codes: list[str] = []
        sdpn_note = None
        if self.sdpn is not None and ctx.terminal_ref:
            int_dest, _, int_refuse = self.policy.resolve(INTERNAL_MODEL)
            int_ok = int_dest is not None and not int_refuse
            plan = self.sdpn.plan(ctx.terminal_ref, request_ref=ctx.request_ref, grade=str(aggregate),
                                  requested="ext" if (requested_dest is not None and requested_dest.via_ohttp) else "int",
                                  dlp_verdict=dlp["verdict"], dlp_reasons=list(dlp["reasons"]), ext_available=not ext_down, int_available=int_ok)
            audit["sdpn"] = plan.view()
            sdpn_note = f"SDPN {plan.decision}: {audit['sdpn']['reason_ko']} (TS {plan.trust:.2f})"
            if plan.decision == "QUARANTINE":
                return self._stop(run, ctx, "block", ["S-QRN"], sdpn_note, **common)
            if plan.route == "int" and dest.via_ohttp and int_ok:  # 외부 요청을 내부 AI 로(S-INT·S-RST): 내부 목적지 기준으로 다시 판정
                assert int_dest is not None
                dest = int_dest
                audit["destination"] = dest.dest_id
                if outbound is not None:
                    outbound["model"] = INTERNAL_MODEL
                    outbound.pop("external_model", None)
                got = self._judge(run, ctx, policy, dest, reading, manifest, outbound, audit, path_mode)
                if isinstance(got, Decision):
                    return got
                dlp, dlp_codes, statement, aggregate, common = got
            if plan.code in ("S-INT", "S-RST"):
                sdpn_codes = [plan.code]
        if dlp["verdict"] != "PASS":
            shown = [] if "UNLABELED" in dlp["reasons"] else notices(statement, only_above=dest.grade_ceiling)
            return self._stop(run, ctx, dlp["verdict"].lower(), dlp_codes, ",".join(dlp["reasons"]) + (f"; {sdpn_note}" if sdpn_note else ""),
                              notices=shown, **common)
        dlp_codes = dlp_codes + sdpn_codes
        run.done("pass", dlp_codes, sdpn_note)
        codes = list(dlp_codes)

        # 5 확인서
        run.start("certificate")
        assert outbound is not None and reading.template is not None
        selected = outbound.get("external_model")
        if selected and not any(m.model_id == selected for m in dest.approved_models):
            return self._stop(run, ctx, "block", codes + ["B-APV"], "선택한 모델이 승인 목록에 없습니다.", **common)
        common["key_pin"] = policy.key_pin(dest.dest_id) if dest.via_ohttp else None
        if not dest.via_ohttp:
            common["path_mode"] = "internal"
        elif path_mode != DEFAULT_PATH and EXPERIMENTER_ROLE not in principal.roles:
            return self._stop(run, ctx, "block", codes + ["B-PTH"], "실험자 역할 필요", **common)
        elif path_mode == "plain" and policy.transport.get("mode") != "plain_allowed":
            return self._stop(run, ctx, "block", codes + ["B-PTH"], "정책이 OHTTP 를 요구하는데 경로 ①", **common)
        elif cert_profile == "current" and (refused := self._current_certificate_refusal(principal.roles, policy.current_certificate_allowed, path_mode)):
            return self._stop(run, ctx, "block", codes + ["B-IDN"], refused, **common)
        elif path_mode == "ohttp-only":
            if not policy.ohttp_only_allowed:
                return self._stop(run, ctx, "block", codes + ["B-PTH"], "실험 정책 없이 경로 ②", **common)
            run.done("skipped", note="실험 정책: 경로 ② OHTTP 단독(확인서·처리 증거 끔)")
            return Decision("PASS", codes + ["PASS"], outbound_body=outbound, stages=run.fill(), ctx=ctx, experimental=True, **common)
        floor_after = aggregate  # 세션 하한은 dlp-svc 요청 등급을 그대로 쓴다(게이트웨이는 등급을 계산하지 않는다)
        session_id = manifest["session"]["session_id"]
        issued = self.issuer.issue(
            CertificateInput(
                request_id=ctx.request_id,
                request_ref=ctx.request_ref,
                user_ref=ctx.user_ref,
                terminal_ref=ctx.terminal_ref,
                destination=dest,
                aggregate_grade=aggregate,
                labels=[
                    {k: c[k] for k in ("cid", "kind", "grade", "claimed", "basis_kind", "basis_hash", "rule_ids")}
                    for c in statement["components"]
                ],
                dlp={
                    "engines": dlp["engines"],
                    "contract_version": dlp["contract_version"],
                    "verdict": "PASS",
                    "reason": dlp["reason"],
                    "defaults_used": dlp["defaults_used"],
                    "findings_digest": dlp["findings_digest"],
                    "statement_digest": statement_digest(statement),
                },
                device_posture_hash=device_posture_hash,
                scope_version=policy.scope_version,
                policy_version=policy.policy_version,
                session={
                    "session_key": self.sessions.session_key(session_id),
                    "prev_cert_hash": self.sessions.last_cert(session_id),
                    "floor_before": str(reading.session_floor),
                    "floor_after": str(floor_after),
                },
                template={"template_id": reading.template.template_id, "version": reading.template.version, "entry_hash": reading.template.entry_hash},
                manifest_hash=req.manifest_hash,
                outbound_body=outbound,
                registry_snapshot=self.registry.snapshot_hash,
                catalog_hash=self.catalog.catalog_hash,
            )
        )
        # 평문 경로(transport.mode = plain_allowed)와 현행 확인서(current_certificate)는 실험 정책으로만 열리며,
        # 그 사실을 판정 기록 단계 메모와 experimental 에 남긴다(FR-ENC-10, FR-CRT-09). 화면은 experimental 로 실험 정책 배너를 띄운다.
        profile = cert_profile if dest.via_ohttp else DEFAULT_CERT_PROFILE
        notes = []
        if dest.via_ohttp and path_mode == "plain":
            notes.append("실험 정책 plain_allowed: 경로 ① 평문 중계 허용")
        if profile == "current":
            notes.append("실험 정책 current_certificate: 노드에 현행 확인서(기관 키 서명·세션 연쇄, O1 구성)")
        run.done("pass", note="; ".join(notes) or None)
        return Decision("PASS", codes + ["PASS"], outbound_body=outbound, certificate=issued, stages=run.fill(), ctx=ctx,
                        experimental=dest.via_ohttp and (path_mode == "plain" or profile == "current"), cert_profile=profile, **common)

    def _judge(self, run: _Run, ctx: RequestContext, policy, dest: Destination, reading: Reading, manifest: dict,
               outbound: dict | None, audit: dict, path_mode: str):
        """dlp-svc 한 번(목적지 기준). 실패면 Decision(차단), 아니면 (dlp, 코드, 진술, 등급, common). PASS 가 아니어도 돌려준다
        (SDPN 이 등급 상한 초과만인 S 를 내부로 다시 판정할 수 있게. 막는 결정은 호출자가 한다)."""
        dlp_request = {
            "contract_version": DLP_CONTRACT,
            "request_ref": ctx.request_ref,
            "scope_version": policy.scope_version,
            "destination": {"dest_id": dest.dest_id, "grade_ceiling": str(dest.grade_ceiling)},
            "session_floor": str(reading.session_floor),
            "claimed_grade": manifest["claimed_grade"],
            "components": [c.to_dlp() for c in reading.components],
        }
        before = hash_obj(outbound) if outbound is not None else None  # 본문 해시 대조(FR-CHK-04)
        common: dict = {"destination": dest, "policy_version": policy.policy_version, "scope_version": policy.scope_version, "path_mode": path_mode}
        try:
            dlp = self.dlp.judge(dlp_request)
        except DlpUnavailable as exc:
            audit["dlp"] = {"error": exc.reason}
            return self._stop(run, ctx, "error", ["B-ERR"], f"dlp-svc {exc.reason}", audit=audit, **common)
        after = hash_obj(outbound) if outbound is not None else None
        try:
            dlp_codes = map_dlp(dlp["verdict"], dlp["reasons"], [c["flags"] for c in dlp["components"]])
        except ValueError:
            return self._stop(run, ctx, "error", ["B-ERR"], "dlp 응답이 사전과 맞지 않음", audit=audit, **common)
        if before != after or (dlp["verdict"] == "PASS" and outbound is None):
            return self._stop(run, ctx, "error", ["B-ERR"], "본문 해시 불일치 또는 미확보 구성요소 통과", audit=audit, **common)
        statement = build_statement(reading, dlp)
        self._audit_dlp(audit, dlp, statement)
        aggregate = Grade.parse(dlp["aggregate_grade"])
        if aggregate < reading.session_floor:  # dlp-svc 요청 등급은 세션 하한을 포함해야 한다(R1). 어긋나면 계산하지 않고 막는다
            return self._stop(run, ctx, "error", ["B-ERR"], "dlp 요청 등급이 세션 하한보다 낮음", audit=audit, **common)
        if dlp["verdict"] == "PASS" and aggregate > dest.grade_ceiling:  # 모순 응답(R2-M3): 등급은 계산하지 않고 정책 상한과 비교만
            return self._stop(run, ctx, "error", ["B-ERR"], "dlp 모순 응답: PASS 인데 요청 등급이 목적지 상한 초과", audit=audit, **common)
        common.update(aggregate_grade=aggregate, statement=statement, defaults_used=list(dlp["defaults_used"]), audit=audit)
        return dlp, dlp_codes, statement, aggregate, common

    @staticmethod
    def _current_certificate_refusal(roles, policy_allows: bool, path_mode: str) -> str | None:
        """현행 확인서 구성(FR-CRT-09)을 열 수 없는 이유. 경로 ①·② 와 같은 이중 조건(서명된 실험 정책 + 실험자 역할)에 경로 ③ 만."""
        if EXPERIMENTER_ROLE not in roles:
            return "실험자 역할 필요(현행 확인서)"
        if not policy_allows:
            return "실험 정책 없이 현행 확인서"
        if path_mode != DEFAULT_PATH:
            return "현행 확인서 실험은 경로 ③ 에서만"
        return None

    @staticmethod
    def _audit_dlp(audit: dict, dlp: dict, statement: dict) -> None:
        audit["aggregate_grade"] = dlp["aggregate_grade"]
        audit["components"] = [
            {k: c[k] for k in ("cid", "kind", "grade", "basis_kind", "basis_hash", "rule_ids")} for c in statement["components"]
        ]
        audit["label_mismatches"] = [c["cid"] for c in dlp["components"] if "LABEL_BELOW" in c["flags"]]
        audit["upgrades"] = dlp["upgrades"]
        audit["evidence"] = {
            "engine_id": dlp["engines"]["engine_id"],
            "decisive_rules": sorted({f["rule_id"] for f in dlp["findings"] if f["strength"] == "decisive"}),
            "advisory_rules": sorted({f["rule_id"] for f in dlp["findings"] if f["strength"] == "advisory"}),
            "risk_rules": sorted({f["rule_id"] for f in dlp["findings"] if f["strength"] == "block"}),
            "statement_digest": statement_digest(statement),
        }
        audit["dlp"] = {
            "verdict": dlp["verdict"],
            "reason": dlp["reason"],
            "reasons": dlp["reasons"],
            "findings_digest": dlp["findings_digest"],
            "engines": dlp["engines"],
            "latency_ms": dlp["latency_ms"],
            "contract_version": dlp["contract_version"],
        }

    # 6~9단계 ------------------------------------------------------------------

    async def handle(self, body: dict | bytes, meta: RequestMeta, sender: Sender) -> Outcome:
        decision = await asyncio.to_thread(self.evaluate, body, meta)
        passed = list(decision.codes)
        codes = list(passed)
        content: str | None = None
        stages = [s for s in decision.stages if s.result != "not_reached"]
        import_result: ImportResult | None = None
        evidence_hash: str | None = None
        resp_kind, relay_id = "none", None
        sent_cert_out: dict | None = None
        payload_out: dict | None = None
        stage = "send"
        try:
            if decision.action == "PASS":
                dest = decision.destination
                assert dest is not None and decision.outbound_body is not None
                issued = decision.certificate
                # 6 송신
                t = time.perf_counter()
                sent_cert = None
                salt = None
                if issued is not None:
                    external = dest.via_ohttp and decision.cert_profile == DEFAULT_CERT_PROFILE
                    await asyncio.to_thread(self.store.store_certificate, issued.cert, issued.c_salt_hex, pending=external)
                    decision.audit["cert_hash"] = issued.cert_hash
                    sent_cert = self.issuer.node_certificate(issued, decision.cert_profile) if dest.via_ohttp else issued.cert
                    # 외부용 확인서는 salt 를 안에 담는다(FR-CRT-08). 따로 넘기는 salt 는 내부 확인서·현행 확인서뿐이다.
                    salt = None if sent_cert is not issued.cert else issued.salt_hex
                envelope = {"certificate": sent_cert, "salt": salt, "body": decision.outbound_body}
                if dest.via_ohttp:
                    envelope["certificate_profile"] = decision.cert_profile
                if decision.ctx is not None and decision.ctx.request_ref:
                    envelope["request_ref"] = decision.ctx.request_ref  # egress 텔레메트리의 요청 상관(기관 HMAC 참조값, 바깥으로 나가지 않음)
                policy = await asyncio.to_thread(self.policy.current)
                active = policy.status_of(dest.dest_id) == "active"
                result = (await sender(dest, envelope, decision.path_mode or DEFAULT_PATH)
                          if active and not self.store.write_failed else SendResult(0, None, "B-ERR"))
                resp_kind, relay_id = result.resp_kind, result.relay_id
                payload = result.payload or {}
                if not active:
                    codes = ["B-APV"]
                elif result.transport_code:  # 송신 검사 코드(B-PTH 등)는 그대로, 전송 구간 코드는 B-TRN 과 함께. 사전 집합 밖이면 B-ERR
                    tc = result.transport_code
                    codes = ["B-ERR"] if tc not in TRANSPORT_CODES else [tc] if tc.startswith("B-") else ["B-TRN", tc]
                elif result.status != 200:
                    error = payload.get("error") if isinstance(payload, dict) and isinstance(payload.get("error"), dict) else {}
                    remote = str(error.get("code", "T-NET"))
                    codes = ["B-TRN", remote] if remote in REMOTE_ERROR_CODES else ["B-ERR"]
                ok = codes == passed
                stages.append(StageResult("send", "pass" if ok else "block", [] if ok else codes, (time.perf_counter() - t) * 1000))
                # 7 반입 판정
                if ok:
                    stage = "import"
                    if sent_cert is None:
                        stages.append(StageResult("import", "skipped", [], 0.0, "실험 정책: 처리 증거 대조 끔"))
                    else:
                        assert issued is not None
                        sent = SentContext.from_certificate(
                            sent_cert, read_opening=lambda: self.store.commitment_opening(issued.cert_hash), internal_dest_id=dest.dest_id,
                            expected_model=decision.outbound_body.get("external_model"),
                        )
                        import_result = await asyncio.to_thread(self.importer.judge, sent, dest, payload)
                        evidence_hash = import_result.evidence_hash
                        sent_cert_out, payload_out = sent_cert, payload
                        decision.audit["import"] = import_result.record()
                        if not import_result.ok:
                            codes = [import_result.code]
                            await asyncio.to_thread(self.policy.suspend_on_import, dest.dest_id, import_result.code)
                        stages.append(StageResult("import", "pass" if import_result.ok else "block", [] if import_result.ok else codes, import_result.latency_ms, None if import_result.ok else import_result.detail))
                # 8 전달
                if codes == passed:
                    stage = "deliver"
                    t = time.perf_counter()
                    try:
                        text = payload["choices"][0]["message"]["content"]
                    except (KeyError, IndexError, TypeError):
                        text = None
                    note = None
                    if isinstance(text, str):
                        decision.audit["resp_bytes"] = len(text.encode("utf-8"))
                    # 외부 응답 내용 위협(R-THR): 증거 대조를 통과했어도 공격 행위가 섞였으면 전달하지 않고 단말 신뢰도에 반영
                    threats = scan_response(text) if (self.sdpn is not None and dest.via_ohttp and isinstance(text, str)) else []
                    if threats:
                        codes = ["R-THR"]
                        decision.audit["response_threat"] = threats
                        note = "외부 응답 위협 탐지: " + ", ".join(sorted({t["rule_id"] for t in threats}))
                    elif issued is None:
                        if not isinstance(text, str) or len(text) > MAX_RESPONSE_CHARS:
                            codes = ["R-LIM"]
                        note = "실험 경로: 응답 원장 미기록"
                    else:
                        commit_codes, _ = await asyncio.to_thread(self.commit_response, decision, text)
                        if commit_codes != ["PASS"]:
                            codes = commit_codes
                    delivered = codes == passed
                    if delivered:
                        decision.inbound_scan = await asyncio.to_thread(self._inbound_scan, decision.ctx.request_ref, text)
                    content = text if delivered else None
                    stages.append(StageResult("deliver", "pass" if delivered else "block", [] if delivered else codes, (time.perf_counter() - t) * 1000, note))
        except Exception as exc:  # 송신·반입·전달 중 예외도 실패 시 차단
            codes, content = ["B-ERR"], None
            stages.append(StageResult(stage, "error", ["B-ERR"], 0.0, type(exc).__name__))
        finally:
            if decision.certificate is not None:
                self.store.release_opening(decision.certificate.cert_hash)
        action = action_of(codes)
        material = None
        if (action == "PASS" and import_result is not None and import_result.ok and isinstance(sent_cert_out, dict)
                and decision.destination is not None and decision.destination.via_ohttp and decision.ctx is not None):
            material = {"request_ref": decision.ctx.request_ref, "dest_id": decision.destination.dest_id, "sent_certificate": sent_cert_out,
                        "outbound_body": decision.outbound_body, "node_payload": payload_out, "evidence_hash": import_result.evidence_hash or "",
                        "model_id": import_result.model_id or "", "model_hash": import_result.model_hash or ""}
        # 기록·텔레메트리는 스레드에서: 정지를 일으키는 이벤트의 바로 보내기(짧은 시간 제한·재시도)가 이벤트 루프를 막지 않게 한다
        record = await asyncio.to_thread(self._record, decision, action, codes, stages, evidence_hash, resp_kind, relay_id, meta.peer)
        if material is not None:
            material["policy_version"] = record.get("policy_version") or ""
        return Outcome(action, codes, decision, content if action == "PASS" else None, record, import_result, material)

    def _record(
        self,
        decision: Decision,
        action: str,
        codes: list[str],
        stages: list[StageResult],
        evidence_hash: str | None,
        resp_kind: str,
        relay_id: str | None,
        peer: tuple[str, int] | None = None,
    ) -> dict:
        t = time.perf_counter()
        seen = {s.stage for s in stages}
        filled = stages + [StageResult(s, "not_reached", [], 0.0) for s in STAGES if s not in seen and s != "record"]
        record = self.build_record(decision, action, codes, filled, evidence_hash)
        record["stages"].append(StageResult("record", "pass", [], (time.perf_counter() - t) * 1000).record())
        self.store.append(record)
        self._emit(decision, record, resp_kind, relay_id)
        if self.sdpn is not None:  # 결과(반입 실패·응답 위협·실제 단계·NetFlow 포함)를 같은 단말 신뢰도에 쌓는다
            try:
                total_ms = sum(float(s.get("latency_ms") or 0.0) for s in record["stages"])
                self.sdpn.observe(
                    record["terminal_ref"],
                    request_ref=record["request_ref"],
                    plan=decision.audit.get("sdpn"),
                    action=action,
                    codes=list(codes),
                    grade=record["aggregate_grade"],
                    dest_id=record["dest_id"],
                    path_mode=record["path_mode"],
                    req_bytes=len(canonical_json(decision.outbound_body)) if decision.outbound_body else 0,
                    resp_bytes=int(decision.audit.get("resp_bytes") or 0),
                    threats=decision.audit.get("response_threat"),
                    stages=record["stages"],
                    latency_ms=total_ms,
                    peer=peer,
                    # 응답 무결성 층(확인서·전송·노드 사전 확인·처리 증거 6단계). 판정 기록 형식은 그대로 두고 관제에만 싣는다
                    integrity=integrity_view(record, via_ohttp=bool(decision.destination and decision.destination.via_ohttp)),
                )
            except Exception:  # 관측 실패는 판정을 바꾸지 않는다
                pass
        return record

    def _inbound_scan(self, request_ref: str | None, text: object) -> dict:
        """반입 검사 결과를 받아 형식만 확인한다. 실패하면 결과 없음(scanner_error). 판정·처리는 바꾸지 않는다(FR-VER-10)."""
        if not isinstance(text, str):
            return dict(NO_SCAN)
        try:
            got = self.inbound.scan(request_ref, text)
            status = got.get("status") if isinstance(got, dict) else None
            source, ref = (got.get("source"), got.get("result_ref")) if isinstance(got, dict) else (None, None)
            if (status in ("no_result", "clean", "flagged") and (source is None or (isinstance(source, str) and len(source) <= 64))
                    and (ref is None or (isinstance(ref, str) and 16 <= len(ref) <= 64 and all(c in "0123456789abcdef" for c in ref)))):
                return {"status": status, "source": source, "result_ref": ref}
        except Exception:  # 반입 검사 장애는 결과 없음으로 기록(판정 경로에 영향 없음)
            pass
        return {**NO_SCAN, "detail": "scanner_error"}

    def build_record(self, decision: Decision, action: str, codes: list[str], stages: list[StageResult], evidence_hash: str | None = None) -> dict:
        ctx = decision.ctx
        label = decision.response_label if action == "PASS" else None
        detail_keys = ("manifest_hash", "session_floor", "components", "label_mismatches", "upgrades", "unresolved", "coverage", "evidence", "dlp", "import", "error",
                       "reason", "sdpn", "response_threat")
        return {
            "record_version": RECORD_VERSION,
            "ts": round(time.time(), 3),
            "request_ref": ctx.request_ref,
            "user_ref": ctx.user_ref,
            "terminal_ref": ctx.terminal_ref,
            "role": ctx.role,
            "path_mode": decision.path_mode,
            "experimental": decision.experimental,
            "posture": ctx.posture,
            "stages": [s.record() for s in stages if s.stage != "record"],
            "action": action,
            "codes": list(codes),
            "controls": controls_for(codes),
            "aggregate_grade": str(decision.aggregate_grade) if decision.aggregate_grade else None,
            "dest_id": decision.destination.dest_id if decision.destination else None,
            "policy_version": decision.policy_version,
            "scope_version": decision.scope_version,
            "defaults_used": list(decision.defaults_used),
            "cert_hash": decision.audit.get("cert_hash"),
            "evidence_hash": evidence_hash,
            "detail": {k: decision.audit[k] for k in detail_keys if k in decision.audit},
            "ref_kid": self.refs.kid,
            "response_label": label,
            "inbound_scan": dict(decision.inbound_scan) if action == "PASS" else {**NO_SCAN, "detail": "not_delivered"},
        }

    def _emit(self, decision: Decision, record: dict, resp_kind: str, relay_id: str | None) -> None:
        pin = decision.key_pin or {}
        size = bytes_bucket(len(canonical_json(decision.outbound_body))) if decision.outbound_body else None
        for s in record["stages"]:
            if s["result"] == "not_reached":
                continue
            self.telemetry.emit(
                s["stage"],
                s["result"],
                request_ref=record["request_ref"],
                terminal_ref=record["terminal_ref"],
                actor_ref=decision.ctx.actor_ref if "B-PTH" in s["codes"] else None,  # PC01 경보 묶음(R2-L6)
                transport=record["path_mode"],
                relay_id=relay_id if s["stage"] == "send" else None,
                dest_id=record["dest_id"],
                key_id=pin.get("key_id"),
                key_config_sha256=pin.get("config_sha256"),
                req_bytes_bucket=size,
                resp_kind=resp_kind if s["stage"] in ("send", "import", "deliver") else None,
                latency_ms=s["latency_ms"],
                codes=s["codes"],
                policy_version=record["policy_version"],
            )

    # 반입 원장 -----------------------------------------------------------------

    def commit_response(self, decision: Decision, response_text: object) -> tuple[list[str], LedgerEntry | None]:
        """응답 등급은 요청 등급을 상속하고(하향 금지, N2SF-ORG1-1), 원장과 세션 하한을 갱신한다(N2SF-ORG1-2).

        반입 라벨(LabelInheritor, FR-VER-09)은 확인서의 요청 등급을 그대로 쓴다(계산하지 않는다). 등급 이력 원장에는 원문 없이
        라벨 등급·세션 하한 전후·턴 참조값만 봉인해 남긴다. 원장에 쓰지 못하면 전달하지 않는다(B-ERR)."""
        if decision.action != "PASS" or decision.certificate is None or decision.outbound_body is None:
            return ["B-ERR"], None
        if not isinstance(response_text, str) or len(response_text) > MAX_RESPONSE_CHARS:
            return ["R-LIM"], None
        cert = decision.certificate.cert
        grade = grade_of(cert)
        session_key = cert["session"]["session_key"]
        history = {"turn_ref": decision.certificate.cert_hash, "session_ref": session_key, "request_ref": decision.ctx.request_ref,
                   "grade": str(grade), "floor_before": str(cert["session"]["floor_before"]), "floor_after": str(grade),
                   "policy_version": decision.policy_version, "ref_kid": self.refs.kid}
        entry = LedgerEntry(
            turn_ref=decision.certificate.cert_hash,
            session_key=cert["session"]["session_key"],
            rendered_user=decision.outbound_body["messages"][-1]["content"],
            response_text=response_text,
            response_sha256=hash_text(response_text),
            grade=grade,
        )
        try:
            self.sessions.advance_by_key(session_key, grade, decision.certificate.cert_hash)
        except LowerFloor:  # 같은 세션의 다른 요청이 그 사이 하한을 올림: 하한을 내리지 않고 전달하지 않는다
            self._grade_history({**history, "event": "downgrade_refused", "floor_after": str(self.sessions.floor_by_key(session_key))})
            return ["B-ERR"], None
        if not self._grade_history({**history, "event": "label"}):
            return ["B-ERR"], None
        self.ledger.add(entry)
        decision.response_label = {"grade": str(grade), "basis": LABEL_BASIS, "turn_ref": decision.certificate.cert_hash,
                                   "floor_before": history["floor_before"], "floor_after": str(grade)}
        return ["PASS"], entry

    def _grade_history(self, row: dict) -> bool:
        try:
            self.store.append_grade({"ts": round(time.time(), 3), **row})
            return True
        except Exception:  # 봉인 저장소 장애: 기록하지 못한 응답은 전달하지 않는다
            return False
