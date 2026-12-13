"""시험 환경 조립.

카탈로그 관리자·분류자·기준집 관리자·기관 확인서·정책·노드 증거·사용자 키와 시험 발급자 키를 만들고,
합성 자료로 등급 등록부를 채우고, O 확정 코퍼스로 등급 근거 기준집을 컴파일한다.
게이트웨이 core 와 dlp-svc 판정기를 같은 프로세스에서 엮는다(dlp 는 InProcessDlpClient 로 넘긴다).
자료는 모두 합성이며 실제 기관 문서가 아니다.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from backend.catalog.store import CatalogStore
from backend.common.canonical import derive_key, sha256_hex
from backend.common.grade import Grade
from backend.common.oidc import EXPERIMENTER_ROLE
from backend.common.policy import PolicyBundle, load_bundle, scope_digest, sign_bundle
from backend.common.refs import InstitutionRefs
from backend.common.relays import DEFAULT_THRESHOLDS
from backend.common.sealed import StoreKey
from backend.common.signing import KeyRing, SigningKey, sign_object
from backend.common.terminal_state import profile_digest
from backend.common.text import normalize_content
from backend.dlp.engines.baseline.baseline import Baseline, compile_baseline, load_baseline, load_source
from backend.dlp.engines.baseline.engine import EvidenceEngine
from backend.dlp.engines.baseline.fingerprint import SentenceIndex
from backend.dlp.engines.risk.engine import InspectionEngine
from backend.dlp.engines.risk.rules import risky_prompt_inspector
from backend.dlp.judge import DlpJudge
from backend.dlp.scope import load_scope
from backend.gateway.core.auth import OidcConfig, TokenVerifier
from backend.gateway.core.certificate import CertificateIssuer
from backend.gateway.core.dlp_client import DlpClient, InProcessDlpClient
from backend.gateway.core.import_judge import ImportJudge, NonceLedger
from backend.gateway.core.labels.registry import RegistryStore
from backend.gateway.core.labels.session import ResponseLedger, SessionStore
from backend.gateway.core.pipeline import Decision, GatewayPipeline, RequestMeta
from backend.gateway.core.policy_store import PolicyStore
from backend.gateway.core.posture import PostureSource, StaticPosture
from backend.gateway.core.records import VerdictStore
from backend.node.precheck import NodePrecheck
from backend.node.weights import weights_sha256
from lab.config import SHARED_BOUNDARY_KID
from lab.tools import issuer as test_issuer

ROOT = Path(__file__).resolve().parents[1]
MOCK_MODEL_ID = "mock-llm-1"
MOCK_MODEL_HASH = weights_sha256(ROOT / "lab" / "models" / "mock-llm-1.weights.json")
TEST_KEY_CONFIG_SHA256 = sha256_hex(b"test-ohttp-key-config")
TEST_TERMINAL_ID = "TERM-T-001"
SCOPE_VERSION = load_scope().version

COMMON_PHRASE = "본 문서는 시민안전과에서 작성하였으며 관련 법령에 따라 관리된다."

DOCUMENTS: dict[str, dict] = {
    "D-1001": {
        "grade": "O",
        "basis": {"law": "공표된 공공데이터(기본지침 제2조 공개등급 가목)", "detail": "보도자료"},
        "content": (
            "○○시는 2026년 하반기 시민 안전 교육을 12개 동 주민센터에서 진행한다고 밝혔다. "
            "교육은 화재 대피, 심폐소생술, 지진 대응으로 구성되며 누구나 무료로 참여할 수 있다.\n"
            + COMMON_PHRASE
        ),
    },
    "D-1002": {
        "grade": "O",
        "basis": {"law": "공표된 공공데이터(기본지침 제2조 공개등급 가목)", "detail": "연간 공개 통계"},
        "content": (
            "2025년 시민안전과 교육 참여 인원은 4,120명이며 전년보다 8% 늘었다. 연령대별로는 40대 참여가 가장 많았다. "
            "교육 만족도 평가 점수는 5점 만점에 4.5점이었다."
        ),
    },
    "D-2001": {
        "grade": "S",
        "basis": {"law": "정보공개법 제9조제1항제5호", "detail": "입찰계약·내부검토 과정"},
        "content": (
            "2027년도 시민안전 교육 위탁 사업자 선정을 위한 내부 검토 의견이다. "
            "평가위원회는 가 업체의 제안 단가가 예정가격 대비 낮아 부실 수행 우려가 있다고 보았다. "
            "최종 선정 전까지 평가 점수와 위원 의견은 외부에 공개하지 않는다.\n"
            + COMMON_PHRASE
        ),
    },
    "D-2002": {
        "grade": "S",
        "basis": {"law": "정보공개법 제9조제1항제6호", "detail": "개인에 관한 사항(가명 처리 전 명단)"},
        "content": "민원 처리 대상자 명단: 가명인 김가나 1980년생 ○○구 ○○로 거주, 가명인 이다라 1975년생 ○○구 거주.",
    },
    "D-3001": {
        "grade": "C",
        "basis": {"law": "보안업무규정 시행규칙 제16조제3항", "detail": "대외비"},
        "content": "대외비 시험 문서: 비상대비 자원 배치 계획 초안. 실제 내용 없음, 시험용 합성 문서이다.",
    },
}

# O 확정 코퍼스에 더하는 공표 자료 예시(합성). 승격 시험의 '오탐 0건' 기준이 여기서 나온다.
PUBLIC_TEXTS: list[str] = [
    "시민안전 교육 문의: 시민안전과 담당 safety.team@example.go.kr, 대표전화 02-120",
    "대외비 문서 관리 지침이 개정되어 보안 담당관 교육을 실시한다.",
    "공개 구분: 공개",
    "문서번호 시민안전과-1234 (2026. 11. 2.) / 공개",
    "사업자 관리번호 1234567890123 기준으로 정산한다.",
    "장비 모델 M12345678 교체 일정 안내",
    "주민등록번호는 앞 6자리만 적어 주십시오.",
    "회의 일시 2026-11-29 14:00, 장소 본관 3층 대회의실",
]


class TestPipeline:
    """시험용 감싸개: meta 를 주지 않으면 유효한 시험 토큰(n2sf-user)과 단말 ID 를 붙여 core 에 넘긴다."""

    __test__ = False

    def __init__(self, core: GatewayPipeline, token) -> None:
        self.core = core
        self._token = token

    def meta(self, transport: str | None = None, **token_kw) -> RequestMeta:
        return RequestMeta(authorization=f"Bearer {self._token(**token_kw)}", terminal_id=TEST_TERMINAL_ID, transport=transport)

    def experimental_meta(self, transport: str) -> RequestMeta:
        return self.meta(transport, roles=("n2sf-user", EXPERIMENTER_ROLE))

    def evaluate(self, body: dict | bytes, meta: RequestMeta | None = None) -> Decision:
        return self.core.evaluate(body, meta or self.meta())

    async def handle(self, body: dict | bytes, sender, meta: RequestMeta | None = None):
        return await self.core.handle(body, meta or self.meta(), sender)

    def commit_response(self, decision: Decision, response_text: object):
        return self.core.commit_response(decision, response_text)


@dataclass
class World:
    catalog: CatalogStore
    registry: RegistryStore
    index: SentenceIndex
    baseline: Baseline
    baseline_doc: dict
    sessions: SessionStore
    ledger: ResponseLedger
    policy: PolicyStore
    pipeline: TestPipeline
    gateway_ring: KeyRing
    baseline_ring: KeyRing
    user_keys: dict[str, SigningKey]
    documents: dict[str, str]
    node_ext: NodePrecheck
    clock: list[float]
    dlp: DlpJudge | None = None
    node_keys: dict[str, SigningKey] = field(default_factory=dict)
    policy_key: SigningKey | None = None
    resume_key: SigningKey | None = None  # 재개 전용 열쇠(POL-RESUME-01, R2-M4)
    issuer_jwk: dict = field(default_factory=dict)
    refs: InstitutionRefs | None = None
    store: VerdictStore | None = None
    node_int: NodePrecheck | None = None
    boundary_ring: KeyRing | None = None

    def token(self, sub: str = "user-001", roles: tuple[str, ...] = ("n2sf-user",), ttl: int = 300, **kw) -> str:
        extra = {"n2sf_tid": TEST_TERMINAL_ID, **kw.pop("extra", {})}
        return test_issuer.mint(self.issuer_jwk, sub, roles, ttl=ttl, extra=extra, **kw)


XCERT_DEST_ID = "node-01"  # 외부 노드 공용 식별자(외부용 확인서 dest_id, 분석서 4.6.2)


BASELINE_PROVENANCE = {"registered_by": "provision", "approved_by": "provision", "approved_in": "provision"}


def _prov(source: str) -> dict:
    return {"source": source, **BASELINE_PROVENANCE}


def policy_source(*, ohttp_only: bool = False, model_hash: str = MOCK_MODEL_HASH, mode: str = "plain_allowed", current_certificate: bool = False,
                  api_key_in_capsule: bool = False, extra_models: tuple[tuple[str, str], ...] = ()) -> dict:
    """시험 정책 묶음 원본(판 7 기준 판: 승인 노드·모델 근거는 provision, 승인서 없음, 단말 상태 강제 켬).
    extra_models: 더 승인할 (model_id, 가중치 해시)(사후 표본 감사 시험의 감사용 모의 모델)."""
    def model() -> list[dict]:
        return [{"model_id": MOCK_MODEL_ID, "file_sha256": model_hash, "deepprove_commitment": None, "provenance": _prov("시험 모의 모델")}] + [
            {"model_id": mid, "file_sha256": sha, "deepprove_commitment": None, "provenance": _prov("시험 감사용 모의 모델")} for mid, sha in extra_models]

    return {
        "typ": "n2sf-policy-bundle",
        "bundle_version": "8",
        "issue": 1,
        "policy_version": "p-2026-12-04-test-1",
        "scope_version": SCOPE_VERSION,
        "scope_sha256": scope_digest(),
        "terminals": {"enforce": True, "heartbeat_ttl_seconds": 60, "report_interval_seconds": 10,
                      "profile": {"profile_id": "TP-LAB-1", "rules_sha256": profile_digest()}},
        "transport": {
            "mode": mode,
            "relays": [{"relay_id": "relay-test-1", "operator": "중계 사업자(시험)", "role": "primary"},
                       {"relay_id": "relay-test-2", "operator": "중계 사업자 B(시험)", "role": "backup"}],
            "key_pins": [{"dest_id": "ext-ai", "key_id": 1, "config_sha256": TEST_KEY_CONFIG_SHA256}],
            "padding": {"enabled": False, "bucket_bytes": 1024},
            "unencapsulated_response": "discard",
            "key_posting": {"on_mismatch": "warn"},
        },
        "destinations": [
            {
                "dest_id": "ext-ai", "xcert_dest_id": XCERT_DEST_ID, "operator": "외부 상용 AI 모사(시험)", "grade_ceiling": "O", "status": "active", "route": "ohttp",
                "request_models": ["ext-gpt2"], "approved_node_kids": ["NODE-EXT-01"], "approved_models": model(),
                "node_provenance": {"NODE-EXT-01": _prov("시험 외부 노드 증거 키")},
            },
            {
                "dest_id": "int-ai", "operator": "기관 내부 S등급 AI(가정)", "grade_ceiling": "S", "status": "active", "route": "internal",
                "request_models": ["int-llm"], "approved_node_kids": ["NODE-INT-01"], "approved_models": model(),
                "node_provenance": {"NODE-INT-01": _prov("시험 내부 노드 증거 키")},
            },
        ],
        "risk_thresholds": json.loads(json.dumps(DEFAULT_THRESHOLDS)),
        "auto_rules": {"suspend_on": ["D-FNO", "D-DRF"]},
        "experiments": {"ohttp_only": ohttp_only, "current_certificate": current_certificate, "api_key_in_capsule": api_key_in_capsule},
    }


def sign_catalog(admin: SigningKey) -> tuple[list[dict], list[dict]]:
    templates, slot_types = CatalogStore.load_sources()
    return [sign_object(admin, t) for t in templates], [sign_object(admin, s) for s in slot_types]


def sign_registry(classifier: SigningKey, docs: dict[str, dict]) -> list[dict]:
    entries = []
    for doc_id, d in docs.items():
        entries.append(
            sign_object(
                classifier,
                {
                    "doc_id": doc_id,
                    "version": 1,
                    "content_sha256": RegistryStore.content_hash(d["content"]),
                    "grade": d["grade"],
                    "basis": d["basis"],
                    "classifier_id": classifier.key_id,
                    "classified_at": "2026-11-29T00:00:00+09:00",
                },
            )
        )
    return entries


def open_corpus(docs: dict[str, dict]) -> list[str]:
    return [d["content"] for d in docs.values() if d["grade"] == "O"] + PUBLIC_TEXTS


def build_world(
    extra_documents: dict[str, dict] | None = None,
    *,
    ohttp_only: bool = False,
    current_certificate: bool = False,
    dlp: DlpClient | None = None,
    audit_dir: Path | None = None,
    posture: PostureSource | None = None,
    status_path: Path | None = None,
    telemetry=None,
    extra_models: tuple[tuple[str, str], ...] = (),
) -> World:
    """extra_documents는 등록부에만 넣고 O 확정 코퍼스에는 넣지 않는다(오분류 자료 시험용)."""
    admin = SigningKey.generate("CAT-ADMIN-01")
    classifier = SigningKey.generate("CLS-001")
    baseline_admin = SigningKey.generate("GEB-ADMIN-01")
    inst_cert = SigningKey.generate("INST-CERT-01")
    boundary = SigningKey.generate(SHARED_BOUNDARY_KID)  # 공용 경계 키(FR-CRT-06)
    policy_key = SigningKey.generate("POL-ADMIN-01")
    resume_key = SigningKey.generate("POL-RESUME-01")
    node_keys = {kid: SigningKey.generate(kid) for kid in ("NODE-EXT-01", "NODE-INT-01")}
    users = {uid: SigningKey.generate(uid) for uid in ("user-001", "user-002")}
    hmac_master = os.urandom(32)
    issuer_jwk, issuer_jwks = test_issuer.generate()
    clock = [1_800_000_000.0]

    def now() -> float:
        return clock[0]

    templates, slot_types = sign_catalog(admin)
    catalog = CatalogStore.from_signed(templates, slot_types, KeyRing([admin.verify_key()]))

    all_docs = {**DOCUMENTS, **(extra_documents or {})}
    contents = {doc_id: d["content"] for doc_id, d in all_docs.items()}
    registry = RegistryStore.build(sign_registry(classifier, all_docs), contents, KeyRing([classifier.verify_key()]))

    # dlp-svc 판정기(기관 HMAC 에서 나눈 하위 키만 받는다)
    index = SentenceIndex.build(
        ((doc_id, Grade.parse(d["grade"]), normalize_content(d["content"])) for doc_id, d in all_docs.items()),
        derive_key(hmac_master, "sentence-index"),
    )
    baseline_ring = KeyRing([baseline_admin.verify_key()])
    baseline_doc = compile_baseline(load_source(), open_corpus(DOCUMENTS), "GEB-2026-11-29", baseline_admin)
    baseline = load_baseline(baseline_doc, baseline_ring)
    judge = DlpJudge(
        baseline=baseline,
        fingerprint=index,
        evidence=EvidenceEngine(baseline, key=derive_key(hmac_master, "evidence")),
        risk=InspectionEngine([risky_prompt_inspector()], key=derive_key(hmac_master, "inspection")),
        scope=load_scope(),
        findings_key=derive_key(hmac_master, "dlp-findings"),
    )

    # 게이트웨이 core
    refs = InstitutionRefs(hmac_master)
    sessions = SessionStore(refs.key("session"))
    ledger = ResponseLedger()
    user_ring = KeyRing([k.verify_key() for k in users.values()])
    policy_ring = KeyRing([policy_key.verify_key()])
    bundle: PolicyBundle = load_bundle(sign_bundle(policy_key, policy_source(ohttp_only=ohttp_only, current_certificate=current_certificate, extra_models=extra_models)), policy_ring)
    policy = PolicyStore(bundle, KeyRing([resume_key.verify_key()]), status_path)  # 상태 재개는 재개 전용 링으로만
    store = VerdictStore(audit_dir, StoreKey.generate() if audit_dir is not None else None)  # 디스크는 저장 시 암호화(R1-M13)
    verifier = TokenVerifier(OidcConfig(issuer=test_issuer.ISSUER, audience=test_issuer.AUDIENCE, algorithms=(test_issuer.ALGORITHM,), jwks=issuer_jwks))
    core = GatewayPipeline(
        catalog=catalog,
        registry=registry,
        sessions=sessions,
        ledger=ledger,
        user_keys=user_ring,
        policy=policy,
        dlp=dlp or InProcessDlpClient(judge.judge),
        issuer=CertificateIssuer(inst_cert, refs, boundary_key=boundary, ttl_seconds=120, clock=now),
        refs=refs,
        verifier=verifier,
        importer=ImportJudge(KeyRing([k.verify_key() for k in node_keys.values()]), NonceLedger(now), now),
        telemetry=telemetry,
        store=store,
        posture=posture or StaticPosture(),  # 단말 상태 단계 시험(D4)은 RegistryPosture 를 넘긴다. 기본은 허용
    )
    gateway_ring = KeyRing([inst_cert.verify_key()])
    boundary_ring = KeyRing([boundary.verify_key()])
    world = World(
        catalog, registry, index, baseline, baseline_doc, sessions, ledger, policy, None,  # type: ignore[arg-type]
        gateway_ring, baseline_ring, users, contents,
        NodePrecheck(XCERT_DEST_ID, Grade.O, boundary_ring, clock=now, external=True), clock,
        dlp=judge, node_keys=node_keys, policy_key=policy_key, resume_key=resume_key, issuer_jwk=issuer_jwk, refs=refs, store=store,
        node_int=NodePrecheck("int-ai", Grade.S, gateway_ring, clock=now),
        boundary_ring=boundary_ring,
    )
    world.pipeline = TestPipeline(core, world.token)
    return world


def in_process_control(monkeypatch, state: Path, live: Path | None, data: Path):
    """provision 한 state 위에 control 관리 API 를 프로세스 안에서 띄운다(정책 초안·2인 승인 시험).
    돌려주는 client 는 httpx.Client(TestClient)라 관리 PC 도구(lab.tools.policy.ControlClient)에 그대로 넣는다."""
    from fastapi.testclient import TestClient

    from lab import config
    from lab.services import control_app

    monkeypatch.setattr(config, "STATE_DIR", state / "control")
    monkeypatch.setattr(config, "CORE_STATE", str(state / "core"))
    monkeypatch.setattr(config, "POLICY_LIVE_DIR", str(live) if live else "")
    monkeypatch.setattr(config, "CONTROL_DATA", str(data))
    monkeypatch.setattr(control_app, "_parts", {})
    monkeypatch.setattr(control_app, "_recent_queries", {})
    monkeypatch.setattr(control_app, "_noted_rejection", {})
    return TestClient(control_app.app)


def policy_client(state: Path, client) -> "object":
    """시험 발급자 열쇠로 관리자 A(작성자)·B(승인자) 토큰을 만들어 control 클라이언트를 돌려준다."""
    from lab.tools import policy as policy_tool

    return policy_tool.ControlClient("http://testserver", *policy_tool.admin_tokens(state), client=client)
