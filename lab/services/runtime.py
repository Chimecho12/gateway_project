"""영역별 상태 폴더에서 서비스 구성요소를 조립한다.

서명이나 해시가 하나라도 맞지 않으면 예외가 나고 서비스는 기동하지 않는다(실패 시 차단).
core 는 backend.gateway 만, dlp-svc 는 backend.dlp 만 조립한다(서로의 모듈을 가져오지 않는다).
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
from pathlib import Path

from backend.audit.service import AuditService
from backend.catalog.store import CatalogStore
from backend.common import xcert
from backend.common.delegation import RING_FILE as DELEGATION_RING_FILE
from backend.common.delegation import DelegationVerifier
from backend.common.policy import load_bundle
from backend.common.policy_live import BUNDLE_FILE, BundleWatcher, floor_path, status_mark
from backend.common.refs import KEY_FILE as REFS_KEY_FILE
from backend.common.refs import load_refs
from backend.common.replay import ReplayLedger, ledger_for
from backend.common.sealed import StoreKey
from backend.common.signing import KeyRing
from backend.common.telemetry import TelemetryEmitter
from backend.common import terminal_policy as tpol
from backend.common.tls import DeviceVerifier
from backend.gateway.core.auth import OidcConfig, TokenVerifier
from backend.gateway.core.certificate import CertificateIssuer
from backend.gateway.core.dlp_client import DlpHttpClient
from backend.gateway.core.import_judge import ImportJudge, NonceLedger
from backend.gateway.core.labels.registry import RegistryStore
from backend.gateway.core.labels.session import ResponseLedger, SessionStore
from backend.gateway.core.pipeline import GatewayPipeline
from backend.gateway.core.policy_store import PolicyStore
from backend.gateway.core.posture import RegistryPosture
from backend.gateway.core.records import RECHECK_SECONDS, VerdictStore
from backend.gateway.sdpn import FlowCollector, N2sfGuardBridge, SdpnState
from lab import config
from lab.store import load_ring, load_signing_key, read_json


@dataclass
class CoreRuntime:
    pipeline: GatewayPipeline
    policy: PolicyStore
    registry: RegistryStore
    store: VerdictStore
    telemetry: TelemetryEmitter
    egress_key: bytes
    delegation: DelegationVerifier | None = None
    devices: DeviceVerifier | None = None  # 단말 인증서 확인(mTLS, FR-GW-02). 인증서를 요구하지 않는 조립이면 None
    audit: AuditService | None = None  # 사후 표본 감사(DeepProve, 열쇠가 없는 옛 상태 폴더면 None)


def load_catalog(state: Path) -> CatalogStore:
    doc = read_json(state / "catalog.json")
    return CatalogStore.from_signed(doc["templates"], doc["slot_types"], load_ring(state / "rings" / "catalog_admin.json"))


def load_documents(state: Path) -> dict[str, str]:
    return {p.stem: p.read_text(encoding="utf-8") for p in sorted((state / "documents").glob("*.txt"))}


def load_event_keys(state: Path) -> dict[str, bytes]:
    return {source: base64.b64decode(key, validate=True) for source, key in read_json(state / "keys" / "telemetry.json").items()}


def load_egress_key(state: Path) -> bytes:
    key = base64.b64decode(read_json(state / "keys" / "core_to_egress.json")["key"], validate=True)
    if len(key) < 32:
        raise ValueError("core·egress 전송 인증 키가 필요하다")
    return key


def ledger(name: str, fence_slack: int = 0) -> ReplayLedger:
    """서비스 재전송 장부(R2-L1): N2SF_RUNTIME_DIR 이 있으면 파일 장부, 없으면 재시작 울타리."""
    return ledger_for(config.RUNTIME_DIR or None, name, fence_slack=fence_slack)


def load_store_key(state: Path) -> StoreKey:
    """판정 기록·확인서 보관 저장 시 암호화 열쇠(core 상태 폴더에만). 없으면 기동하지 않는다."""
    return StoreKey.from_record(read_json(state / "keys" / config.STORE_KEY_FILE))


def build_telemetry(state: Path, source: str) -> TelemetryEmitter:
    key = load_event_keys(state)[source] if config.PATHMON_URL else None
    return TelemetryEmitter(config.PATHMON_URL, source, key=key)


def _csv(value: str) -> tuple[str, ...]:
    return tuple(v.strip() for v in value.split(",") if v.strip())


def oidc_config(state: Path, *, control: bool = False) -> OidcConfig:
    """환경 변수가 있으면 그것(실제 Keycloak), 없으면 provision 이 쓴 시험 발급자 값."""
    local = read_json(state / "oidc" / "config.json")
    jwks_url = config.OIDC_JWKS_URL or None
    return OidcConfig(
        issuer=config.OIDC_ISSUER or local["issuer"],
        audience=config.OIDC_AUDIENCE or local["audience"],
        algorithms=_csv(config.OIDC_ALGORITHMS) or tuple(local["algorithms"]),
        allowed_roles=_csv(config.OIDC_ALLOWED_ROLES) or tuple(local["allowed_roles"]),
        jwks_url=jwks_url,
        jwks=None if jwks_url else read_json(state / "oidc" / "jwks.json"),
        jwks_pins=_csv(config.OIDC_JWKS_PINS),
        jwks_allow_http=config.OIDC_JWKS_HTTP,
        authorized_parties=_csv(config.CONTROL_OIDC_AZP if control else config.OIDC_AZP),
    )


def load_resume_ring(state: Path) -> KeyRing:
    """목적지 재개 항목 검증 링(재개 전용 열쇠 POL-RESUME-01 공개키). 정책 묶음 서명 열쇠는 들어 있지 않다(R2-M4)."""
    ring = load_ring(state / "rings" / config.RESUME_RING_FILE)
    if ring.get("POL-ADMIN-01") is not None:
        raise ValueError("재개 검증 링에 정책 묶음 서명 열쇠가 있다")
    return ring


def terminal_policy_watcher(state: Path, approval_ring: KeyRing | None = None,
                            floor_dir: Path | None = None) -> tpol.TerminalPolicyWatcher | None:
    """서명 단말 정책 감시자(core·control·에이전트 수신, FR-OPS-05). 검증 공개키는 상태 폴더 rings/policy.json(관리 PC 정책 서명
    열쇠의 공개 부분). 기준 판은 상태 폴더 policy/terminal_policy.json(provision), 운영 중 판은 N2SF_TERMINAL_POLICY_DIR.
    받은 가장 큰 발행 번호는 N2SF_RUNTIME_DIR 에 남긴다(재기동 뒤 롤백 거부). 공개키가 없으면 None(단말 정책 없음)."""
    ring_path = state / "rings" / "policy.json"
    if not ring_path.exists():
        return None
    ring = load_ring(ring_path)
    base = state / "policy" / tpol.POLICY_FILE
    fallback = None
    if base.exists():
        try:
            fallback = tpol.load_policy(read_json(base), ring, approval_ring)
        except tpol.TerminalPolicyError:
            fallback = None
    live = Path(config.TERMINAL_POLICY_DIR) / tpol.POLICY_FILE if config.TERMINAL_POLICY_DIR else None
    if floor_dir is None and config.RUNTIME_DIR:
        floor_dir = Path(config.RUNTIME_DIR)
    floor = floor_dir / tpol.FLOOR_FILE if floor_dir is not None else None
    return tpol.TerminalPolicyWatcher(live, ring, fallback, floor, approval_ring)


def _build_sdpn() -> SdpnState | None:
    if not config.SDPN_ENABLED:
        return None
    collector = FlowCollector(host="0.0.0.0" if config.SDPN_FLOW_PORT > 0 else "127.0.0.1", port=config.SDPN_FLOW_PORT, start_udp=False)
    if config.SDPN_FLOW_PORT > 0:
        try:
            collector.start()
        except OSError:
            pass
    fw_bridge = N2sfGuardBridge(
        override_dir=Path(config.SDPN_FW_DIR) if config.SDPN_FW_DIR else None,
        fw_status_dir=Path(config.SDPN_FW_STATUS_DIR) if config.SDPN_FW_STATUS_DIR else None,
    )
    return SdpnState(
        Path(config.RUNTIME_DIR) / "sdpn-state.json" if config.RUNTIME_DIR else None,
        flow_collector=collector,
        fw_bridge=fw_bridge,
    )


def build_core(state: Path, audit_dir: Path | None = None) -> CoreRuntime:
    if not config.DEVICE_MTLS and not config.lab_only():
        # 단말 인증서 요구를 끄면 헤더만으로 단말 신원이 선다(FR-GW-02). 서명 정책 밖의 환경 값이므로 시험 조립 명시가 없으면 기동하지 않는다
        raise RuntimeError(f"N2SF_DEVICE_MTLS=0 은 시험 조립({config.LAB_ONLY_ENV}=1)에서만 기동한다")
    refs = load_refs(state / "keys" / REFS_KEY_FILE)  # 키 ID(HMAC-01 등)와 함께 읽는다(GOV-PRV-01)
    catalog = load_catalog(state)
    registry = RegistryStore.build(read_json(state / "registry.json"), load_documents(state), load_ring(state / "rings" / "classifier.json"))
    policy_ring = load_ring(state / "rings" / "policy.json")
    bundle = load_bundle(read_json(state / "policy" / "policy_bundle.json"), policy_ring)
    live = Path(config.POLICY_LIVE_DIR) if config.POLICY_LIVE_DIR else None
    status_path = config.policy_status_path(state)
    watch = BundleWatcher(live / BUNDLE_FILE, policy_ring, bundle, floor_path(config.RUNTIME_DIR)) if live else None
    failures = Path(config.RUNTIME_DIR) / "pc02-pending.json" if config.RUNTIME_DIR else None
    policy = PolicyStore(bundle, load_resume_ring(state), status_path, watch, mark=status_mark(config.RUNTIME_DIR),
                         failure_path=failures)
    telemetry = build_telemetry(state, "core")
    ring_path = state / "rings" / DELEGATION_RING_FILE
    delegation = DelegationVerifier(load_ring(ring_path), ledger("delegation")) if ring_path.exists() else None
    egress_key = load_egress_key(state)
    interval = config.STORE_RECHECK_SECONDS
    store = VerdictStore(audit_dir if audit_dir is not None else config.AUDIT_DIR, load_store_key(state),
                         recheck_seconds=RECHECK_SECONDS if interval is None else float(interval),
                         lock_wait_seconds=float(config.STORE_LOCK_WAIT_SECONDS))
    try:
        pipeline = GatewayPipeline(
            catalog=catalog,
            registry=registry,
            sessions=SessionStore(refs.key("session")),
            ledger=ResponseLedger(),
            user_keys=load_ring(state / "rings" / "users.json"),
            policy=policy,
            dlp=DlpHttpClient(config.DLP_URL, config.DLP_TIMEOUT_MS),
            issuer=CertificateIssuer(load_signing_key(state / "keys" / "inst_cert_signing.json"), refs,
                                     boundary_key=load_signing_key(state / "keys" / config.SHARED_BOUNDARY_KEY_FILE)),
            refs=refs,
            verifier=TokenVerifier(oidc_config(state)),
            importer=ImportJudge(load_ring(state / "rings" / "nodes.json"), NonceLedger(ledger=ledger("import-nonce", xcert.TIME_QUANTUM))),
            telemetry=telemetry,
            store=store,
            posture=RegistryPosture(Path(config.TERMINALS_DIR) if config.TERMINALS_DIR else None,
                                    terminal_policy=terminal_policy_watcher(state)),
            device_required=config.DEVICE_MTLS,
            sdpn=_build_sdpn(),
        )
        devices = DeviceVerifier(config.tls_dir()) if config.DEVICE_MTLS else None
        audit = AuditService.build(state, audit_dir if audit_dir is not None else config.AUDIT_DIR, store, pipeline.importer.node_keys)
    except BaseException:
        store.close()
        raise
    return CoreRuntime(pipeline, policy, registry, store, telemetry, egress_key, delegation, devices, audit)


def build_dlp(state: Path, scope_path: str = ""):
    """dlp-svc 판정기 조립. backend.dlp 는 이 함수와 dlp_app 에서만 가져온다."""
    from backend.dlp.engines.baseline.baseline import load_baseline
    from backend.dlp.engines.baseline.engine import EvidenceEngine
    from backend.dlp.engines.baseline.fingerprint import SentenceIndex
    from backend.dlp.engines.presidio import adapter as presidio
    from backend.dlp.engines.risk.engine import InspectionEngine
    from backend.dlp.engines.risk.rules import risky_prompt_inspector
    from backend.dlp.judge import DlpJudge
    from backend.dlp.scope import DEFAULT_PATH, load_scope

    keys = {label: base64.b64decode(v) for label, v in read_json(state / "keys" / "dlp_hmac.json").items()}
    baseline = load_baseline(read_json(state / "baseline.json"), load_ring(state / "rings" / "baseline_admin.json"))
    return DlpJudge(
        baseline=baseline,
        fingerprint=SentenceIndex.from_record(read_json(state / "fingerprint.json"), keys["sentence-index"]),
        evidence=EvidenceEngine(baseline, key=keys["evidence"]),
        risk=InspectionEngine([risky_prompt_inspector()], key=keys["inspection"]),
        scope=load_scope(Path(scope_path) if scope_path else DEFAULT_PATH),
        findings_key=keys["dlp-findings"],
        presidio=presidio.PresidioEngine(keys["dlp-findings"]) if presidio.available() else None,
    )
