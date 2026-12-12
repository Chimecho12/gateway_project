"""정책 묶음(DR-SCH-08) 서명·검증·적재와 목적지 상태 갱신 경계.

정책 묶음(승인 목록의 정본)은 정책 서명 키로 서명된 파일이다. 운영 중 바뀌는 목적지 상태는
별도 상태 파일(policy_status.json)에 차례로 덧붙인다.
  - 정지(suspended): 닫는 방향이라 서명 없이 덧붙일 수 있다(pathmon 자동 정지, FR-PTH-06).
  - 재개(active)   : 정책 서명 키의 서명이 있어야 효력이 있다(관리자 승인, FR-PTH-07).
core 는 요청마다 상태 파일의 수정 시각을 보고 바뀌었으면 다시 읽는다.

용도 영역(R1-L6): 정책 서명 키가 서명하는 두 객체에 서명 대상 안의 typ 필드를 둔다. 묶음은 "n2sf-policy-bundle"
(묶음 판 3), 상태 항목은 "n2sf-policy-status"(상태 판 2). 다른 typ 이거나 typ 이 없는 객체는 서명이 맞아도 받지 않는다.
재생·롤백 방지(R2-M4, R1-M4):
  - 묶음 판 4 는 서명 대상 안에 단조 증가 발행 번호 issue 를 둔다. 운영 중 묶음 감시(policy_live.BundleWatcher)는
    지금까지 받은 가장 큰 번호보다 낮은 묶음, 같은 번호인데 내용이 다른 묶음을 받지 않는다. 운영 중 파일을 지워
    기동 때 묶음(더 낮은 번호)으로 되돌리는 것도 롤백으로 보고 받지 않는다.
  - 상태 파일 판 3 은 항목마다 seq(1부터 빈틈 없이)와 prev(직전 항목의 정규 JSON SHA-256, 첫 항목은 GENESIS)를 둔다.
    재개 서명은 seq·prev 까지 덮으므로 예전 재개 항목을 다시 붙이면 사슬이 끊긴다. 사슬이 끊기면 모든 목적지를
    정지로 본다(닫는 방향). 잘라내기(truncation)는 읽는 쪽이 본 마지막 위치를 기억하는 StatusMark 가 잡는다.
재개 서명 열쇠 분리(R2-M4, R1-M5): 재개 항목은 정책 묶음 서명 열쇠(POL-ADMIN-01)가 아니라 재개 전용 열쇠
(POL-RESUME-01, control 만 가짐)로 서명한다. effective_status 에는 재개 검증 링만 넘긴다. 묶음 서명 열쇠는 호스트의
관리자 도구(lab.tools.policy)만 갖고 어느 컨테이너에도 붙이지 않는다.
묶음 판 5(D1): 목적지 xcert_dest_id(외부용 확인서 dest_id, 분석서 4.6.2 의 노드 공용 식별자), transport.key_posting
(공용 게시값과 키 설정이 다를 때 PC08 동작: warn | suspend), experiments.api_key_in_capsule(PC04 시나리오·H 구성 대조용 실험 판:
egress 가 캡슐 안에 기관 API 키 헤더를 넣어 보내려 하고 식별 위생 검사가 B-IDN 으로 막는다)를 더했다. 서명은 늘 판 5 로 하고,
판 4 묶음도 읽는다(없는 칸은 기본값: xcert_dest_id = dest_id, key_posting = warn, api_key_in_capsule = false).
묶음 판 6(D3, 결정 4): 정책 묶음은 초안 → 2인 승인 → 서명 → 배포 순서로만 바뀐다(FR-OPS-03, GOV-POL-01).
  - approval: control 이 작성자와 다른 관리자의 승인을 받아 승인 전용 열쇠(POL-APPROVE-01)로 서명한 승인서(policy_approval 스키마).
    draft_hash 는 이 묶음에서 issue·approval·sig 를 뺀 내용(draft_content)의 해시와 같아야 하고 author_ref ≠ approver_ref 여야
    한다(INV-POL-01). 서명은 관리 PC 도구가 승인서를 확인한 뒤에만 한다. 적재하는 쪽(core·egress·pathmon·control)은 승인서가
    있으면 이 두 조건을 다시 보고, 승인 검증 링을 가진 control 은 승인서 서명까지 본다. 승인서가 없는 판 6 묶음은 기준 판
    (provision 이 만든 기동 때 판, VM 묶음을 만들 때 쓰는 첫 운영 판)뿐이다.
  - provenance: 승인 모델마다, node_provenance: 승인 노드 키마다 출처·등록자·승인자·승인 초안(GOV-REF-01). 서명된 판 6 묶음은
    비운 칸 없이 모두 채워야 한다(초안에서 비운 칸은 control 이 작성자·승인자로 채운다).
  - scope_sha256: 검사 범위표 내용 해시(GOV-POL-01·02). 원본의 "provision" 자리는 provision·관리 PC 도구가 채운다.
묶음 판 8(D6): 릴레이 A·B(transport.relays 역할 primary·backup, 분석서 4.6.5)와 위험 규칙 임계 risk_thresholds(PC05·PC07,
  시작값)를 더했다. 서명하는 판 8 은 주 릴레이 하나·예비 하나 이하·예전 이름(relay-lab-1) 없음(backend.common.relays.validate_relays)과
  risk_thresholds 칸이 있어야 한다. 판 4~7 은 읽고 릴레이 역할 ohttp_relay 는 주, relay-lab-1 은 relay-a, 임계는 시작값으로 본다.
판 이관: 묶음 판 2·3 은 받지 않는다(provision·lab.tools.policy 로 다시 서명). 상태 파일 판 1·2 는 사슬이 없으므로
정지 항목만 효력이 있고 재개 항목은 효력이 없다(닫는 방향). 그런 파일에 새 항목을 쓰면 정지 항목만 새 사슬(판 3)로 옮긴다.
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path

from .canonical import hash_obj
from .grade import Grade
from . import relays as relay_rules
from .schema import check as schema_check
from .filelock import atomic_write
from .signing import KeyRing, SigningKey, sign_object, strip_signature, verify_object
from .terminal_state import TerminalSettings, profile_digest

STATUS_VERSION = "3"
LEGACY_STATUS_VERSIONS = ("1", "2")
BUNDLE_VERSION = "8"
READABLE_BUNDLE_VERSIONS = ("4", "5", "6", "7", "8")
APPROVAL_BOUND_VERSIONS = ("6", "7", "8")  # 근거·승인서 규칙(판 6 부터)
KEY_POSTING_ACTIONS = ("warn", "suspend")
BUNDLE_TYP = "n2sf-policy-bundle"
STATUS_TYP = "n2sf-policy-status"
GENESIS = "0" * 64  # 상태 사슬 첫 항목의 prev
RESUME_KEY_ID = "POL-RESUME-01"  # 재개 서명 전용 열쇠(control). 정책 묶음 서명 열쇠와 다르다
APPROVAL_TYP = "n2sf-policy-approval"
APPROVAL_VERSION = "1"
APPROVAL_KEY_ID = "POL-APPROVE-01"  # 정책 초안 승인서 서명 전용 열쇠(control). 묶음 서명 열쇠는 관리 PC 에만
DRAFT_STRIP = ("issue", "approval", "sig")  # 초안 내용(draft_content) = 묶음에서 이 칸을 뺀 것
PROVENANCE_FIELDS = ("source", "registered_by", "approved_by", "approved_in")
SCOPE_FILE = Path(__file__).resolve().parents[2] / "config" / "dlp_scope" / "scope.yaml"


class PolicyError(Exception):
    """정책 묶음 서명·형식 오류. core 는 기동하지 않는다."""


@dataclass(frozen=True)
class Provenance:
    """승인 목록 근거(GOV-REF-01). 등록자·승인자는 관리자 HMAC 참조값 또는 provision."""
    source: str
    registered_by: str
    approved_by: str
    approved_in: str

    @classmethod
    def parse(cls, doc: dict | None) -> "Provenance | None":
        return None if not doc else cls(*(str(doc[k]) for k in PROVENANCE_FIELDS))

    def to_dict(self) -> dict:
        return {k: getattr(self, k) for k in PROVENANCE_FIELDS}


@dataclass(frozen=True)
class ApprovedModel:
    model_id: str
    file_sha256: str
    deepprove_commitment: str | None
    provenance: Provenance | None = None  # 판 6


@dataclass(frozen=True)
class Destination:
    dest_id: str
    operator: str
    grade_ceiling: Grade
    status: str
    route: str  # ohttp | internal
    request_models: tuple[str, ...]
    approved_node_kids: tuple[str, ...]
    approved_models: tuple[ApprovedModel, ...]
    xcert_dest_id: str | None = None  # 외부용 확인서 dest_id(노드 공용 식별자). 없으면 dest_id
    node_provenance: tuple[tuple[str, Provenance], ...] = ()  # 판 6: 승인 노드 키마다 근거

    @property
    def via_ohttp(self) -> bool:
        return self.route == "ohttp"

    @property
    def public_dest_id(self) -> str:
        """외부용 확인서에 적는 목적지(FR-CRT-07: 모든 기관이 같은 값). 기관 안 목적지 이름(dest_id)과 다를 수 있다."""
        return self.xcert_dest_id or self.dest_id

    def node_ok(self, node_kid: str) -> bool:
        return node_kid in self.approved_node_kids

    def model_ok(self, model_id: str, model_hash: str) -> bool:
        return any(m.model_id == model_id and m.file_sha256 == model_hash for m in self.approved_models)


@dataclass(frozen=True)
class PolicyBundle:
    policy_version: str
    scope_version: str
    destinations: dict[str, Destination]
    transport: dict
    auto_rules: dict
    experiments: dict
    bundle_hash: str
    signer_key_id: str
    issue: int = 0  # 단조 증가 발행 번호(묶음 판 4)
    status_overrides: dict[str, str] = field(default_factory=dict)
    bundle_version: str = BUNDLE_VERSION
    scope_sha256: str | None = None  # 판 6
    approval: dict | None = None  # 판 6: 2인 승인서(기준 판이면 None)
    terminals: dict | None = None  # 판 7: 단말 상태 칸(없으면 기본값, backend.common.terminal_state.TerminalSettings)
    risk_thresholds: dict | None = None  # 판 8: PC05·PC07 임계(없으면 시작값, backend.common.relays.DEFAULT_THRESHOLDS)
    signed_doc: dict = field(default_factory=dict, compare=False, repr=False)  # 서명된 묶음 원본(control 의 차이·보관용)

    @property
    def draft_id(self) -> str | None:
        return (self.approval or {}).get("draft_id")

    def destination_for(self, model: str) -> Destination | None:
        return next((d for d in self.destinations.values() if model in d.request_models), None)

    def status_of(self, dest_id: str) -> str:
        return self.status_overrides.get(dest_id, self.destinations[dest_id].status)

    def key_pin(self, dest_id: str) -> dict | None:
        return next((p for p in self.transport["key_pins"] if p["dest_id"] == dest_id), None)

    @property
    def ohttp_only_allowed(self) -> bool:
        return bool(self.experiments.get("ohttp_only"))

    @property
    def current_certificate_allowed(self) -> bool:
        """현행 확인서(FR-CRT-09 의 O1 구성) 실험 판인가. 실험자 역할과 함께여야 열린다(core 5단계)."""
        return bool(self.experiments.get("current_certificate"))

    @property
    def api_key_in_capsule(self) -> bool:
        """PC04 실험 판인가(egress 가 캡슐 안에 기관 API 키 헤더를 넣으려 하고 식별 위생 검사가 막는다)."""
        return bool(self.experiments.get("api_key_in_capsule"))

    @property
    def key_posting_action(self) -> str:
        """키 설정이 공용 게시값과 다를 때(PC08) pathmon 동작. warn(경고만) | suspend(경고 뒤 목적지 정지, 닫는 방향)."""
        action = (self.transport.get("key_posting") or {}).get("on_mismatch", "warn")
        return action if action in KEY_POSTING_ACTIONS else "suspend"

    @property
    def terminal_settings(self) -> "TerminalSettings":
        """단말 상태 확인 칸(판 7). 판 4~6 은 기본값(강제 켬, 시한 60초, 규칙 해시 비교 없음)."""
        return TerminalSettings.parse(self.terminals)

    @property
    def relays(self) -> list["relay_rules.Relay"]:
        """릴레이 목록(별칭·예전 역할을 정규화). 판 4~7 의 단일 릴레이(ohttp_relay)는 주."""
        return relay_rules.relays_of(self.transport)

    @property
    def primary_relay(self) -> "relay_rules.Relay | None":
        """egress 가 보낼 주 릴레이(FR-PTH-08). 주가 정확히 하나가 아니면 None(보내지 않는다)."""
        return relay_rules.primary(self.transport)

    @property
    def thresholds(self) -> dict:
        """위험 규칙 임계(판 8 risk_thresholds, 없으면 시작값)."""
        return relay_rules.thresholds(self.risk_thresholds)

    @property
    def padding(self) -> tuple[bool, int]:
        """(켜짐, 구간 바이트). 꺼졌거나 구간이 0 이면 패딩하지 않는다(FR-ENC-08, 기본 끔)."""
        pad = self.transport.get("padding") or {}
        bucket = int(pad.get("bucket_bytes") or 0)
        return bool(pad.get("enabled")) and bucket > 0, bucket


def finalize_source(source: dict, key_config_sha256: dict[str, str], scope_sha256: str | None = None) -> dict:
    """원본의 key_pins 에서 config_sha256 = "provision" 인 칸을 실제 키 설정 해시로, scope_sha256 = "provision" 을 범위표 해시로,
    terminals.profile.rules_sha256 = "provision" 을 단말 기준 방화벽 프로필 해시로 채운다."""
    bundle = json.loads(json.dumps(source))
    for pin in bundle["transport"]["key_pins"]:
        if pin["config_sha256"] == "provision":
            pin["config_sha256"] = key_config_sha256[pin["dest_id"]]
    if bundle.get("scope_sha256") == "provision":
        bundle["scope_sha256"] = scope_sha256 if scope_sha256 is not None else scope_digest()
    profile = (bundle.get("terminals") or {}).get("profile") or {}
    if profile.get("rules_sha256") == "provision":
        profile["rules_sha256"] = profile_digest()
    return bundle


def scope_digest(path: Path = SCOPE_FILE) -> str:
    """검사 범위표 내용 해시(읽은 값의 JCS SHA-256, 주석·띄어쓰기와 무관). 묶음 판 6 의 scope_sha256 과 대조한다."""
    import yaml  # 범위표를 읽는 쪽(provision·관리 PC 도구·control)만 쓴다

    return hash_obj(yaml.safe_load(path.read_text(encoding="utf-8")))


def draft_content(bundle: dict) -> dict:
    """초안 내용: 묶음에서 발행 번호·승인서·서명을 뺀 것(깊은 사본). 승인서의 draft_hash 는 이 값의 해시다."""
    return json.loads(json.dumps({k: v for k, v in bundle.items() if k not in DRAFT_STRIP}))


def missing_provenance(body: dict) -> list[str]:
    """판 6 묶음에서 근거(provenance)가 없거나 비운 칸이 있는 승인 모델·노드. 빈 목록이면 모두 채워졌다."""
    out: list[str] = []
    for d in body.get("destinations", []):
        for m in d.get("approved_models", []):
            prov = m.get("provenance")
            if not isinstance(prov, dict) or any(not prov.get(k) for k in PROVENANCE_FIELDS):
                out.append(f"{d.get('dest_id')}/model:{m.get('model_id')}")
        nodes = d.get("node_provenance")
        nodes = nodes if isinstance(nodes, dict) else {}
        kids = list(d.get("approved_node_kids", []))
        if set(nodes) != set(kids):
            out.append(f"{d.get('dest_id')}/node_provenance:키 집합")
        for kid in kids:
            prov = nodes.get(kid)
            if not isinstance(prov, dict) or any(not prov.get(k) for k in PROVENANCE_FIELDS):
                out.append(f"{d.get('dest_id')}/node:{kid}")
    return out


def check_approval_binding(body: dict) -> None:
    """승인서가 이 묶음 내용에 묶였는지, 작성자 ≠ 승인자인지(INV-POL-01). 서명 검증은 하지 않는다(verify_approval_signature)."""
    approval = body.get("approval")
    if approval is None:
        return
    try:
        schema_check("policy_approval", approval)
    except ValueError as exc:
        raise PolicyError(f"승인서 형식 오류: {exc}") from exc
    if approval["typ"] != APPROVAL_TYP:
        raise PolicyError("승인서 용도(typ)가 아님")
    if approval["author_ref"] == approval["approver_ref"]:
        raise PolicyError("작성자와 승인자가 같은 승인서(INV-POL-01)")
    if approval["draft_hash"] != hash_obj(draft_content(body)):
        raise PolicyError("승인서가 이 묶음 내용을 가리키지 않는다(draft_hash 불일치)")
    if approval["policy_version"] != body.get("policy_version"):
        raise PolicyError("승인서의 policy_version 이 묶음과 다르다")


def verify_approval_signature(approval: dict, ring: KeyRing) -> bool:
    return isinstance(approval, dict) and approval.get("typ") == APPROVAL_TYP and verify_object(ring, approval)


def check_v8(body: dict) -> None:
    """판 8 묶음의 릴레이·임계 칸(서명·적재 모두): 주 하나·예비 하나 이하·예전 이름 없음, risk_thresholds 있음."""
    try:
        relay_rules.validate_relays(body["transport"])
    except relay_rules.RelayError as exc:
        raise PolicyError(str(exc)) from exc
    if not isinstance(body.get("risk_thresholds"), dict):
        raise PolicyError("판 8 묶음에는 위험 규칙 임계 칸(risk_thresholds)이 있어야 한다")


def check_v6(body: dict) -> None:
    """판 6·7·8 묶음의 근거·승인서 규칙(서명·적재 모두). 판 7 부터 terminals 칸, 판 8 은 릴레이·임계 칸도 본다."""
    missing = missing_provenance(body)
    if missing:
        raise PolicyError("승인 목록 근거(GOV-REF-01)가 비었다: " + ", ".join(missing[:5]))
    if body.get("scope_sha256") == "provision":
        raise PolicyError("scope_sha256 에 채우지 않은 값이 있음")
    if ((body.get("terminals") or {}).get("profile") or {}).get("rules_sha256") == "provision":
        raise PolicyError("terminals.profile.rules_sha256 에 채우지 않은 값이 있음")
    terminals = body.get("terminals")
    if terminals is not None and terminals["report_interval_seconds"] >= terminals["heartbeat_ttl_seconds"]:
        raise PolicyError("단말 보고 주기는 heartbeat 시한보다 짧아야 한다")
    if body.get("bundle_version") == "8":
        check_v8(body)
    check_approval_binding(body)


def sign_bundle(key: SigningKey, bundle: dict) -> dict:
    """정책 묶음 서명(관리 PC 도구·provision 만 부른다). 판 8 이어야 하고 근거·승인서·릴레이 규칙을 지켜야 한다.
    승인서가 있어야 하는지(기준 판 예외)는 부르는 쪽(lab.tools.policy)이 정한다."""
    body = strip_signature(bundle)
    schema_check("policy_bundle", body)  # typ = n2sf-policy-bundle, bundle_version = 4~8, issue >= 1
    if body["bundle_version"] != BUNDLE_VERSION:
        raise PolicyError(f"새로 서명하는 묶음은 판 {BUNDLE_VERSION} 이다")
    if "terminals" not in body:
        raise PolicyError("판 8 묶음에는 단말 상태 칸(terminals)이 있어야 한다")
    if any(p["config_sha256"] == "provision" for p in body["transport"]["key_pins"]):
        raise PolicyError("key_pins 에 채우지 않은 값이 있음")
    check_v6(body)
    return sign_object(key, body)


def load_bundle(signed: dict, ring: KeyRing, approval_ring: KeyRing | None = None) -> PolicyBundle:
    """서명·용도·형식을 확인하고 적재한다. 판 6 은 근거·승인서 결속·작성자 ≠ 승인자를 다시 보고, approval_ring 을 주면
    (control) 승인서 서명까지 본다. 어긋나면 PolicyError(적재하는 쪽은 이전 정책을 유지한다, NFR-AVL-03)."""
    if not verify_object(ring, signed):
        raise PolicyError("정책 묶음 서명 불일치")
    if signed.get("typ") != BUNDLE_TYP:
        raise PolicyError("정책 묶음 용도(typ)가 아님")
    try:
        schema_check("policy_bundle", signed)
    except ValueError as exc:
        raise PolicyError(str(exc)) from exc
    if signed.get("bundle_version") not in READABLE_BUNDLE_VERSIONS:
        raise PolicyError("읽지 않는 묶음 판")
    if signed["bundle_version"] in APPROVAL_BOUND_VERSIONS:
        check_v6(strip_signature(signed))
        if approval_ring is not None and signed.get("approval") is not None and not verify_approval_signature(signed["approval"], approval_ring):
            raise PolicyError("승인서 서명 불일치(승인 전용 열쇠가 아님)")
    dests = {}
    for d in signed["destinations"]:
        dests[d["dest_id"]] = Destination(
            dest_id=d["dest_id"],
            operator=d["operator"],
            grade_ceiling=Grade.parse(d["grade_ceiling"]),
            status=d["status"],
            route=d["route"],
            request_models=tuple(d["request_models"]),
            approved_node_kids=tuple(d["approved_node_kids"]),
            approved_models=tuple(ApprovedModel(m["model_id"], m["file_sha256"], m.get("deepprove_commitment"), Provenance.parse(m.get("provenance")))
                                  for m in d["approved_models"]),
            xcert_dest_id=d.get("xcert_dest_id"),
            node_provenance=tuple((kid, prov) for kid in d["approved_node_kids"]
                                  if (prov := Provenance.parse((d.get("node_provenance") or {}).get(kid))) is not None),
        )
    return PolicyBundle(
        policy_version=signed["policy_version"],
        scope_version=signed["scope_version"],
        destinations=dests,
        transport=signed["transport"],
        auto_rules=signed["auto_rules"],
        experiments={"api_key_in_capsule": False, **signed["experiments"]},
        bundle_hash=hash_obj(signed),
        signer_key_id=signed["sig"]["key_id"],
        issue=int(signed["issue"]),
        bundle_version=signed["bundle_version"],
        scope_sha256=signed.get("scope_sha256"),
        approval=signed.get("approval"),
        terminals=signed.get("terminals"),
        risk_thresholds=signed.get("risk_thresholds"),
        signed_doc=signed,
    )


# 목적지 상태 파일 -------------------------------------------------------------
# 형식: {"status_version": "3", "entries": [항목, ...]}   (판 1·2 파일은 정지 항목만, 위 이관 규칙)
# 항목: {"typ": "n2sf-policy-status", "seq": 1, "prev": "<직전 항목 해시 | GENESIS>", "dest_id": "ext-ai",
#        "status": "suspended"|"active", "reason_code": "D-DRF", "at": 1764800000, "by": "pathmon"|"control:<관리자 참조값>",
#        "policy_version": "p-...", "sig": {"key_id", "value"}  (active 일 때만, 재개 전용 열쇠)}


def read_status(path: Path) -> list[dict]:
    if not path.exists():
        return []
    doc = json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(doc, dict) or doc.get("status_version") not in (STATUS_VERSION, *LEGACY_STATUS_VERSIONS)
            or not isinstance(doc.get("entries"), list)):
        raise PolicyError("목적지 상태 파일 형식 오류")
    return doc["entries"]


def is_chained(entries: list[dict]) -> bool:
    """모든 항목에 prev 가 있으면 판 3 사슬로 읽는다. 하나라도 없으면 사슬 없는(판 1·2) 파일로 보고 정지만 적용한다."""
    return all(isinstance(e, dict) and "prev" in e for e in entries)


def chain_break(entries: list[dict]) -> int | None:
    """사슬이 처음 끊긴 위치(0부터). 온전하면 None. seq 는 1부터 빈틈 없이, prev 는 직전 항목 해시여야 한다."""
    prev = GENESIS
    for i, e in enumerate(entries):
        if not isinstance(e, dict) or e.get("seq") != i + 1 or e.get("prev") != prev:
            return i
        prev = hash_obj(e)
    return None


def _legacy_suspensions(entries: list[dict]) -> list[dict]:
    """판 1·2 파일에서 정지 항목만 골라 새 사슬로 옮길 내용(서명 없음, 닫는 방향)."""
    keep = ("dest_id", "status", "reason_code", "at", "by", "policy_version")
    return [{k: e[k] for k in keep if k in e} for e in entries if isinstance(e, dict) and e.get("status") == "suspended"]


def _chain(entries: list[dict], body: dict) -> dict:
    prev = hash_obj(entries[-1]) if entries else GENESIS
    return {"typ": STATUS_TYP, "seq": len(entries) + 1, "prev": prev, **body}


def append_status(
    path: Path,
    *,
    dest_id: str,
    status: str,
    reason_code: str,
    actor: str,
    policy_version: str,
    signer: SigningKey | None = None,
    clock=time.time,
    still_held=None,
) -> dict:
    """목적지 상태 갱신 함수 경계(pathmon·control 이 부른다). 정지는 서명 없이, 재개는 재개 전용 열쇠로.
    still_held 를 주면 교체 직전에 잠금을 아직 가졌는지 확인하고, 회수당했으면 쓰지 않는다(LockLost, R1-L7).
    사슬이 끊긴 파일에는 쓰지 않는다(PolicyError). 그 동안 읽는 쪽은 모든 목적지를 정지로 본다."""
    if status not in ("suspended", "active"):
        raise PolicyError("status 는 suspended 또는 active")
    if status == "active" and signer is None:
        raise PolicyError("재개에는 재개 전용 열쇠의 서명이 필요하다")
    entries = read_status(path)
    if not is_chained(entries):  # 판 1·2: 정지 항목만 새 사슬로 옮긴다
        migrated: list[dict] = []
        for body in _legacy_suspensions(entries):
            migrated.append(_chain(migrated, body))
        entries = migrated
    elif chain_break(entries) is not None:
        raise PolicyError("목적지 상태 사슬이 끊겨 있다(운영자 확인 필요)")
    entry = _chain(entries, {
        "dest_id": dest_id,
        "status": status,
        "reason_code": reason_code,
        "at": int(clock()),
        "by": actor,
        "policy_version": policy_version,
    })
    if signer is not None:
        entry = sign_object(signer, entry)
    entries.append(entry)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps({"status_version": STATUS_VERSION, "entries": entries}, ensure_ascii=False, indent=1).encode("utf-8")
    atomic_write(path, data, still_held=still_held, durable=True)
    return entry


class StatusMark:
    """읽는 쪽이 본 사슬의 마지막 위치(seq, 해시)를 기억해 잘라내기·바꿔 쓰기(롤백)를 잡는다.

    path 를 주면 그 파일(서비스의 쓰기 폴더, 상태 파일과 다른 곳)에 남겨 재시작 뒤에도 이어 본다.
    새로 읽은 사슬이 기억한 위치까지 같은 항목을 갖고 있어야 받아들인다. 아니면 admit 이 False 이고 호출자는 닫는다."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path
        self.seq = 0
        self.hash = GENESIS
        if path is not None and path.exists():
            try:
                doc = json.loads(path.read_text(encoding="utf-8"))
                self.seq, self.hash = int(doc["seq"]), str(doc["hash"])
            except (OSError, ValueError, KeyError, TypeError) as exc:
                raise PolicyError("상태 사슬 표식 파일 형식 오류") from exc

    def admit(self, entries: list[dict]) -> bool:
        if self.seq:
            if not is_chained(entries) or len(entries) < self.seq or hash_obj(entries[self.seq - 1]) != self.hash:
                return False
        if entries and is_chained(entries) and len(entries) > self.seq:
            seq, digest = len(entries), hash_obj(entries[-1])
            if self.path is not None:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                atomic_write(self.path, json.dumps({"seq": seq, "hash": digest}).encode("utf-8"), durable=True)
            self.seq, self.hash = seq, digest
        return True


def effective_status(bundle: PolicyBundle, entries: list[dict], ring: KeyRing, mark: StatusMark | None = None,
                     *, applied: dict[str, dict] | None = None) -> dict[str, str]:
    """정책 묶음 상태 위에 상태 파일을 차례로 적용한다. ring 은 재개 검증 링(재개 전용 열쇠)만 넘긴다.

    서명 없는 재개, 다른 정책 판의 항목은 무시한다. 판 3 사슬이 끊겼거나 mark 가 롤백을 잡으면 모든 목적지를 정지로 본다.
    사슬 없는 판 1·2 파일은 정지 항목만 적용한다."""
    status = {dest_id: d.status for dest_id, d in bundle.destinations.items()}
    chained = is_chained(entries)
    if (chained and chain_break(entries) is not None) or (mark is not None and not mark.admit(entries)):
        return {dest_id: "suspended" for dest_id in status}
    for e in entries:
        dest_id = e.get("dest_id") if isinstance(e, dict) else None
        if dest_id not in status or e.get("policy_version") != bundle.policy_version:
            continue
        if e.get("status") == "suspended":
            status[dest_id] = "suspended"
        elif chained and e.get("status") == "active" and e.get("typ") == STATUS_TYP and verify_object(ring, e):
            status[dest_id] = "active"
        else:
            continue
        if applied is not None:
            applied[dest_id] = e
    return status
