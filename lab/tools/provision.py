"""프로비저닝: 열쇠를 만들고, 자료를 등급 등록부에 올리고, 기준집·문구 지문 색인·정책 묶음을 만들어 영역별 폴더에 나눠 담는다.

영역마다 자기 일에 필요한 열쇠만 받는다(NFR-SEC-03 키 분리). 시험 열쇠는 실행 때마다 새로 만들고 저장소에 넣지 않는다.
  core     : 기관 확인서 키(서명), 공용 경계 키(기관 공용 자료, 외부용 확인서 서명), 기관 HMAC 키(키 ID HMAC-01, GOV-PRV-01),
             등록부·자료, 카탈로그,
             정책 묶음(서명본)과 검증용 공개키(정책·노드 증거·분류자·카탈로그·사용자), 시험 발급자 JWKS,
             저장소 열쇠(keys/store_key.json, 판정 기록·확인서 보관 AES-256-GCM, R1-M13),
             control 위임 공개키 링(rings/control_delegation.json, R2-L3)
  dlp      : 기준집(서명본)과 검증 공개키, 문구 지문 색인(HMAC 표), 기관 HMAC 에서 나눈 dlp 하위 키
  egress   : 외부 노드의 OHTTP 공개 키 설정, 정책 묶음(서명본)과 정책 검증 공개키, 공용 경계 공개키 링
  node     : 외부 노드의 OHTTP 비밀키, 노드 증거 키, 공용 경계 공개키 링(기관 확인서 공개키는 받지 않는다)
  node_int : 내부 노드의 노드 증거 키, 기관 확인서 공개키
  terminal : 카탈로그(공개), 사용자 선언 서명 키, 자료 사본. 발급자 열쇠는 두지 않는다(R2-H1, 토큰은 실행 때 넘긴다).
             업무 단말 화면 로그인 대조값(login/accounts.json, 시험 발급자 모드에서 lab-user·lab-experimenter 비밀번호의 scrypt 값,
             비밀번호 원문은 없음, FR-OPS-07)
  issuer   : 시험 발급자 비밀 JWK(실제 Keycloak 을 대신하는 실습용). 호스트·관리 쪽에만 남기고 어느 컨테이너·단말 VM 에도 붙이지 않는다
  admin    : 정책 묶음 서명 키(POL-ADMIN-01)와 마지막 발행 번호(policy_issue.json). 호스트 관리자 도구(lab.tools.policy)만 쓰고
             어느 컨테이너에도 붙이지 않는다(R2-M4). 관리 PC 조작 기록 키(keys/audit_hmac.json, ADM-AUDIT-01, FR-LOG-08),
             승인서 검증 공개키 링(rings/policy_approval.json, 2인 승인을 거친 초안만 서명, 결정 4)
  pathmon  : 정책 묶음(서명본)과 정책 검증 공개키, 재개 검증 공개키 링, OHTTP 공개 키 설정(상태 화면용)
  control  : 정책 묶음(서명본)과 정책 검증 공개키, 재개 전용 서명 키(keys/resume_signing.json, POL-RESUME-01, R2-M4),
             시험 발급자 JWKS, 행위자 참조용 HMAC 키,
             위임 서명 키(keys/delegation_signing.json, CTL-DELEG-01, core 로 보내는 읽기 위임 주장, R2-L3),
             조작·조회 기록 키(keys/audit_hmac.json, CTL-AUDIT-01, 추가 전용 기록의 HMAC 사슬, FR-LOG-08·GOV-PRV-02),
             정책 초안 승인 전용 서명 키(keys/policy_approval_signing.json, POL-APPROVE-01, 결정 4)와 그 공개키 링
  iam      : Keycloak 렐름 가져오기 때 주입할 lab 계정 비밀번호(keycloak.env, 무작위). keycloak 컨테이너의 환경 파일로만 쓴다(R1-L3)
  단말 사슬(FR-GW-02 mTLS, FR-ICN-01·02, D4): 시험 CA(ECDSA P-256)가 서버·단말 인증서와 폐기 목록(CRL)을 서명한다.
    core/tls          : CA 인증서, core 단말 수신(8088) 서버 인증서·열쇠, CRL
    control_agent/tls : CA 인증서, 에이전트 수신(업무망 8089, /agent/* 만) 서버 인증서·열쇠, CRL.
                        keys/terminal_ref.json: 기관 HMAC 주 키에서 terminal-ref 칸으로 나눈 하위 키만(주 키 없음)
    terminal/tls      : CA 인증서, 업무 단말 인증서·열쇠(device, CN = 단말 ID), 에이전트 없는 시험 단말(noagent, B-DEV 시나리오)
    agent             : 모의 에이전트(UEM 모사). tls/ 에 CA 와 같은 단말의 인증서·열쇠, profile.json(기준 방화벽 프로필·보고 주기)
    admin/pki         : 시험 CA 비밀 열쇠와 발급 목록(관리 PC 전용, 폐기 목록 다시 서명용)
  runtime/<서비스> : 재전송 장부 쓰기 폴더(core·egress·pathmon·node·node_int, R2-L1)와 모의 에이전트 쓰기 폴더(agent). 열쇠 없음
  terminals        : 단말 상태 등록부(에이전트 수신만 씀, core·control 은 읽기). 열쇠 없음
비밀 열쇠의 배포 위치는 KEY_PLACEMENT 표가 정본이고 시험(KS01)이 이 표와 실제 폴더를 맞춰 본다.

공용 경계 키(FR-CRT-06)는 승인된 기관 게이트웨이들이 함께 쓰는 '기관 공용' 자료다. 처음 만드는 기관은 새로 만들고
(키 ID config.SHARED_BOUNDARY_KID), 다른 기관(예: 실험용 기관 B)은 --shared-boundary-key 로 그 파일을 받아 같은 키·같은 키 ID 를 쓴다.
비밀키는 core 상태 폴더에만 두고, 노드·릴레이·단말 폴더에는 두지 않는다. 기관별 경계 키는 만들지 않는다.

실행: python -m lab.tools.provision --datasets lab/datasets --out state
      python -m lab.tools.provision --out state_b --shared-boundary-key state/core/keys/boundary_shared_signing.json   (기관 B)
"""
from __future__ import annotations

import argparse
import base64
import os
import secrets
import shutil
import time
from pathlib import Path

from backend.audit.agefile import RECIPIENTS_FILE as DP_RECIPIENTS_FILE
from backend.audit.bundle import EXPORT_KEY_FILE as DP_EXPORT_KEY_FILE
from backend.audit.bundle import EXPORT_KID as DP_EXPORT_KID
from backend.audit.report import RESULT_RING_FILE as DP_RESULT_RING_FILE
from backend.audit.store import KEY_FILE as DP_STORE_KEY_FILE
from backend.audit.store import KEY_KID as DP_STORE_KID
from backend.catalog.store import CatalogStore
from backend.common import delegation
from backend.common import tls as pki
from backend.common.audit_trail import KEY_FILE as AUDIT_KEY_FILE
from backend.common.audit_trail import TrailKey
from backend.common.canonical import derive_key, hmac_hex, sha256_hex
from backend.common.grade import Grade
from backend.common.policy import APPROVAL_KEY_ID, RESUME_KEY_ID, finalize_source, sign_bundle
from backend.common.refs import DEFAULT_KID as HMAC_KID
from backend.common.sealed import StoreKey
from backend.common.signing import SigningKey, sign_object
from backend.common import terminal_policy as tpol
from backend.common.terminal_state import load_profile
from backend.common.text import normalize_content
from backend.dlp.engines.baseline.baseline import compile_baseline, load_source
from backend.dlp.engines.baseline.fingerprint import SentenceIndex
from backend.gateway.core.labels.registry import RegistryStore
from backend.ohttp.capsule import generate_keypair, key_config
from lab import config
from lab.store import load_signing_key, read_json, write_json
from lab.terminal.login import ACCOUNTS_FILE, TERMINAL_ACCOUNTS, make_verifier
from lab.tools import issuer

ROOT = Path(__file__).resolve().parents[2]
POLICY_SOURCE = ROOT / "config" / "policy" / "policy.json"
DLP_SUBKEYS = ("sentence-index", "dlp-findings", "evidence", "inspection")
# 쓰기 폴더: 재전송 장부(R2-L1), 모의 에이전트, 에이전트 수신(단말 정책 발행 번호 표식), 단말 방화벽 적용기(lab.agent.applier)
RUNTIME_SERVICES = ("core", "egress", "pathmon", "node", "node_int", "agent", "control_agent", "fw")
TERMINAL_POLICY_LIVE = "terminal_policy_live"  # 운영 중 서명 단말 정책 폴더(관리 PC 도구가 쓰고 core·control·에이전트 수신이 읽음)
REF_KEY_FILE = "terminal_ref.json"  # control_agent/keys/: 단말 참조값 하위 키
# 서버 인증서 SAN(이름·IP). IP 는 deploy/vm 의 업무망 고정 주소(core 10.10.1.10, 에이전트 수신 10.10.1.12)
CORE_TLS_NAMES, CORE_TLS_IPS = ("gateway_core", "localhost"), ("127.0.0.1", "10.10.1.10")
AGENT_TLS_NAMES, AGENT_TLS_IPS = ("control_agent", "localhost"), ("127.0.0.1", "10.10.1.12")
# 비밀 열쇠 파일 → 그 열쇠를 쓰는 구성요소 폴더(이 폴더에만 둔다). 시험 KS01 이 고정한다.
KEY_PLACEMENT = {
    "keys/inst_cert_signing.json": ("core",),
    f"keys/{config.SHARED_BOUNDARY_KEY_FILE}": ("core",),
    "keys/hmac_key.json": ("core",),
    f"keys/{config.STORE_KEY_FILE}": ("core",),
    "keys/core_to_egress.json": ("core", "egress"),
    f"keys/{delegation.KEY_FILE}": ("control",),
    "keys/actor_hmac.json": ("control",),
    f"keys/{AUDIT_KEY_FILE}": ("control", "admin"),
    "keys/dlp_hmac.json": ("dlp",),
    "ohttp_private.json": ("node",),
    "evidence_signing.json": ("node", "node_int"),
    "issuer_key.json": ("issuer",),
    "keys/policy_signing.json": ("admin",),
    f"keys/{config.RESUME_KEY_FILE}": ("control",),
    f"keys/{config.APPROVAL_KEY_FILE}": ("control",),
    "keycloak.env": ("iam",),
    f"tls/{pki.SERVER_KEY}": ("core", "control_agent"),
    f"tls/{pki.DEVICE_KEY}": ("terminal", "agent", "terminal2", "agent2"),  # term-1(TERM-LAB-001)·term-2(TERM-LAB-002) 단말 인증서
    "tls/noagent.key": ("terminal",),
    "pki/ca.key": ("admin",),
    f"keys/{REF_KEY_FILE}": ("control_agent",),
    f"keys/{DP_STORE_KEY_FILE}": ("core",),  # 사후 표본 감사 표본 봉인 열쇠(DP-STORE-01, 결정 8)
    f"keys/{DP_EXPORT_KEY_FILE}": ("core",),  # 감사 묶음 서명 열쇠(AUDIT-EXPORT-01)
}
# Keycloak lab 계정(config/iam/n2sf-realm.json 의 ${...} 자리표시자). 비밀번호는 provision 이 무작위로 만들어 state/iam 에만 둔다.
KEYCLOAK_PASSWORD_ENV = {
    "lab-user": "N2SF_KC_PW_LAB_USER",
    "lab-experimenter": "N2SF_KC_PW_LAB_EXPERIMENTER",
    "lab-admin": "N2SF_KC_PW_LAB_ADMIN",
    "lab-admin2": "N2SF_KC_PW_LAB_ADMIN2",
    "lab-auditor": "N2SF_KC_PW_LAB_AUDITOR",  # 사후 표본 감사 열람(n2sf-auditor)
}


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def shared_boundary_key(path: Path | None = None) -> SigningKey:
    """기관 공용 경계 키. 파일을 주면 그 키(다른 기관이 만든 것)를, 없으면 새로 만든다."""
    if path is None:
        return SigningKey.generate(config.SHARED_BOUNDARY_KID)
    key = load_signing_key(path)
    if key.key_id != config.SHARED_BOUNDARY_KID:
        raise ValueError(f"공용 경계 키 ID 가 {config.SHARED_BOUNDARY_KID} 가 아니다")
    return key


def terminal_pki(out: Path, policy_src: dict, hmac_master: bytes, policy_admin: SigningKey | None = None) -> None:
    """단말 사슬 PKI·에이전트 상태(FR-GW-02, FR-LAB-02), 기준 서명 단말 정책(FR-OPS-05). 열쇠는 쓰는 영역에만(KEY_PLACEMENT).
    term-1 은 terminal·agent(TERM-LAB-001), term-2 는 terminal2·agent2(TERM-LAB-002) 영역을 받는다(단말마다 다른 인증서·참조값,
    한 단말만 격리할 수 있게, FR-ICN-04 E01)."""
    ca = pki.make_ca()
    servers = {"core": pki.issue_server(ca, "gateway_core", CORE_TLS_NAMES, CORE_TLS_IPS),
               "control_agent": pki.issue_server(ca, "control_agent", AGENT_TLS_NAMES, AGENT_TLS_IPS)}
    device = pki.issue_device(ca, config.TERMINAL_ID)
    device2 = pki.issue_device(ca, config.TERMINAL2_ID)
    noagent = pki.issue_device(ca, config.NOAGENT_TERMINAL_ID)
    crl = pki.make_crl(ca)
    for area, server in servers.items():
        folder = out / area / "tls"
        pki.write_pem(folder / pki.CA_FILE, ca.cert_pem)
        pki.write_pem(folder / pki.SERVER_CERT, server.cert_pem)
        pki.write_pem(folder / pki.SERVER_KEY, server.key_pem, secret=True)
        pki.write_pem(folder / pki.CRL_FILE, crl)
    if (out / "terminal").is_dir() and not (out / "terminal2").exists():  # term-2: 같은 단말 자료(계정 대조값 등)에 자기 인증서
        shutil.copytree(out / "terminal", out / "terminal2")
    for area, item in (("terminal", device), ("agent", device), ("terminal2", device2), ("agent2", device2)):
        folder = out / area / "tls"
        pki.write_pem(folder / pki.CA_FILE, ca.cert_pem)
        pki.write_pem(folder / pki.DEVICE_CERT, item.cert_pem)
        pki.write_pem(folder / pki.DEVICE_KEY, item.key_pem, secret=True)
    pki.write_pem(out / "terminal" / "tls" / "noagent.pem", noagent.cert_pem)
    pki.write_pem(out / "terminal" / "tls" / "noagent.key", noagent.key_pem, secret=True)
    profile = load_profile()
    isolate = load_profile(tpol.ISOLATE_FILE)
    terminals = policy_src.get("terminals") or {}
    ref_key = derive_key(hmac_master, "terminal-ref")
    for area in ("agent", "agent2"):
        write_json(out / area / "profile.json", {"profile_id": profile["profile_id"], "table": profile["table"], "rules": profile["rules"],
                                                 "report_interval_seconds": int(terminals.get("report_interval_seconds", 10))})
        write_json(out / area / "isolate.json", {"profile_id": isolate["profile_id"], "table": isolate["table"], "rules": isolate["rules"]})
    write_json(out / "control_agent" / "keys" / REF_KEY_FILE, {"kid": HMAC_KID, "key": b64(ref_key)})
    pki.write_pem(out / "admin" / "pki" / pki.CA_FILE, ca.cert_pem)
    pki.write_pem(out / "admin" / "pki" / "ca.key", ca.key_pem, secret=True)
    pki.write_pem(out / "admin" / "pki" / pki.CRL_FILE, crl)
    write_json(out / "admin" / "pki" / "issued.json", {"crl_revoked": [], "issued": [
        {"name": name, "serial": str(item.serial), **({"terminal_id": tid, "terminal_ref": hmac_hex(ref_key, tid.encode("utf-8"))} if tid else {})}
        for name, item, tid in (("core", servers["core"], None), ("control_agent", servers["control_agent"], None),
                                ("device", device, config.TERMINAL_ID), ("device2", device2, config.TERMINAL2_ID),
                                ("noagent", noagent, config.NOAGENT_TERMINAL_ID))]})
    if policy_admin is not None:  # 기준 서명 단말 정책(발행 번호 1, 승인서 없음). 운영 중 판은 모두 초안 → 2인 승인 → 관리 PC 서명
        now = int(time.time())
        doc = tpol.sign_policy(policy_admin, {**tpol.baseline_content(), "issue": 1, "issued_at": now, "expires_at": now + 365 * 86400})
        for area in ("core", "control", "control_agent"):
            write_json(out / area / "policy" / tpol.POLICY_FILE, doc)
        for area in ("agent", "agent2", "control_agent"):
            write_json(out / area / "rings" / "policy.json", [policy_admin.verify_key().to_record()])
        write_json(out / "admin" / tpol.ISSUE_FILE, {"issue": 1})


def provision(datasets: Path, out: Path, policy_source: Path = POLICY_SOURCE, experimental_ohttp_only: bool = False,
              shared_boundary: Path | None = None) -> dict:
    boundary = shared_boundary_key(shared_boundary)  # out 을 지우기 전에 읽는다
    if out.exists():
        shutil.rmtree(out)
    source = read_json(datasets / "registry_source.json")
    docs = {}
    for item in source["documents"]:
        docs[item["doc_id"]] = {**item, "content": (datasets / "documents" / item["file"]).read_text(encoding="utf-8").strip()}
    public_texts = read_json(datasets / "public_texts.json")

    # 열쇠(용도마다 따로)
    catalog_admin = SigningKey.generate("CAT-ADMIN-01")
    classifier = SigningKey.generate("CLS-001")
    baseline_admin = SigningKey.generate("GEB-ADMIN-01")
    inst_cert = SigningKey.generate("INST-CERT-01")  # 기관 확인서 키
    policy_admin = SigningKey.generate("POL-ADMIN-01")  # 정책 묶음 서명 키(호스트 관리자 도구만)
    resume = SigningKey.generate(RESUME_KEY_ID)  # 목적지 재개 서명 전용(control 만, R2-M4)
    approval = SigningKey.generate(APPROVAL_KEY_ID)  # 정책 초안 승인서 서명 전용(control 만, 결정 4)
    node_ext = SigningKey.generate(config.EXT_NODE_KEY_ID)  # 노드 증거 키
    node_int = SigningKey.generate(config.INT_NODE_KEY_ID)
    users = [SigningKey.generate(uid) for uid in source.get("users", ["user-001"])]
    hmac_master = os.urandom(32)  # 기관 HMAC 키
    issuer_private, issuer_jwks = issuer.generate()  # 시험 발급자 키
    store_key = StoreKey.generate()  # 판정 기록·확인서 보관 저장 시 암호화(core 만)
    deleg = SigningKey.generate(delegation.KEY_ID)  # control → core 읽기 위임 서명(control 만, 공개키는 core 링)

    templates, slot_types = CatalogStore.load_sources()
    catalog = {"templates": [sign_object(catalog_admin, t) for t in templates], "slot_types": [sign_object(catalog_admin, s) for s in slot_types]}
    registry = [
        sign_object(
            classifier,
            {
                "doc_id": doc_id,
                "version": 1,
                "content_sha256": RegistryStore.content_hash(d["content"]),
                "grade": d["grade"],
                "basis": d["basis"],
                "classifier_id": classifier.key_id,
                "classified_at": source.get("classified_at", "2026-11-29T00:00:00+09:00"),
            },
        )
        for doc_id, d in docs.items()
    ]
    open_corpus = [d["content"] for d in docs.values() if d["grade"] == "O" and not d.get("exclude_from_open_corpus")] + public_texts
    baseline = compile_baseline(load_source(), open_corpus, source.get("baseline_version", "GEB-LAB-1"), baseline_admin)
    dlp_keys = {label: derive_key(hmac_master, label) for label in DLP_SUBKEYS}
    index = SentenceIndex.build(((doc_id, Grade.parse(d["grade"]), normalize_content(d["content"])) for doc_id, d in docs.items()), dlp_keys["sentence-index"])
    ohttp_sk, ohttp_pk = generate_keypair()
    ohttp_config = key_config(config.OHTTP_KEY_ID, ohttp_pk)

    policy_src = read_json(policy_source)
    if experimental_ohttp_only:
        policy_src["experiments"]["ohttp_only"] = True
    bundle = sign_bundle(policy_admin, finalize_source(policy_src, {config.EXT_DEST: sha256_hex(ohttp_config)}))

    core = out / "core"
    write_json(core / "catalog.json", catalog)
    write_json(core / "registry.json", registry)
    for doc_id, d in docs.items():
        (core / "documents").mkdir(parents=True, exist_ok=True)
        (core / "documents" / f"{doc_id}.txt").write_text(d["content"], encoding="utf-8")
    write_json(core / "keys" / "inst_cert_signing.json", inst_cert.to_record())
    write_json(core / "keys" / config.SHARED_BOUNDARY_KEY_FILE, boundary.to_record())
    write_json(core / "keys" / "hmac_key.json", {"kid": HMAC_KID, "key": b64(hmac_master)})
    write_json(core / "keys" / config.STORE_KEY_FILE, store_key.to_record())
    write_json(core / "rings" / delegation.RING_FILE, [deleg.verify_key().to_record()])
    write_json(core / "rings" / "catalog_admin.json", [catalog_admin.verify_key().to_record()])
    write_json(core / "rings" / "classifier.json", [classifier.verify_key().to_record()])
    write_json(core / "rings" / "users.json", [u.verify_key().to_record() for u in users])
    write_json(core / "rings" / "nodes.json", [node_ext.verify_key().to_record(), node_int.verify_key().to_record()])
    write_json(core / "rings" / "policy.json", [policy_admin.verify_key().to_record()])
    write_json(core / "rings" / config.RESUME_RING_FILE, [resume.verify_key().to_record()])
    write_json(core / "policy" / "policy_bundle.json", bundle)
    # 사후 표본 감사(DeepProve): 표본 봉인 열쇠와 묶음 서명 열쇠는 core 에만. 팀 PC 결과 서명 공개키(AUDIT-RESULT-01)와 묶음 암호화
    # 수신자(age 공개키)는 팀 PC 가 자기 열쇠를 만든 뒤 등록한다(처음에는 비어 있어 표본만 보관하고 내보내지 않는다)
    dp_export = SigningKey.generate(DP_EXPORT_KID)
    write_json(core / "keys" / DP_STORE_KEY_FILE, StoreKey.generate(DP_STORE_KID).to_record())
    write_json(core / "keys" / DP_EXPORT_KEY_FILE, dp_export.to_record())
    write_json(core / "rings" / DP_RESULT_RING_FILE, [])
    (core / "audit").mkdir(parents=True, exist_ok=True)
    (core / "audit" / DP_RECIPIENTS_FILE).write_text("# 팀 PC 묶음 수신자(age 공개키 age1...)를 한 줄에 하나. 비어 있으면 내보내지 않는다\n",
                                                     encoding="utf-8", newline="\n")
    write_json(out / "admin" / "rings" / "dp_export.json", [dp_export.verify_key().to_record()])  # 팀 PC 에 건넬 묶음 서명 공개키
    write_json(core / "oidc" / "jwks.json", issuer_jwks)
    write_json(core / "oidc" / "config.json", {"issuer": issuer.ISSUER, "audience": issuer.AUDIENCE, "algorithms": [issuer.ALGORITHM], "allowed_roles": ["n2sf-user"]})

    dlp = out / "dlp"
    write_json(dlp / "baseline.json", baseline)
    write_json(dlp / "rings" / "baseline_admin.json", [baseline_admin.verify_key().to_record()])
    write_json(dlp / "fingerprint.json", index.to_record())
    write_json(dlp / "keys" / "dlp_hmac.json", {label: b64(key) for label, key in dlp_keys.items()})

    egress = out / "egress"
    write_json(egress / "ohttp_key_config.json", {"key_config": b64(ohttp_config)})
    write_json(egress / "policy" / "policy_bundle.json", bundle)
    write_json(egress / "rings" / "policy.json", [policy_admin.verify_key().to_record()])
    write_json(egress / "rings" / config.SHARED_BOUNDARY_RING_FILE, [boundary.verify_key().to_record()])
    egress_key = {"key": b64(os.urandom(32))}
    for service in (core, egress):
        write_json(service / "keys" / "core_to_egress.json", egress_key)

    write_json(out / "node" / "ohttp_private.json", {"key_id": config.OHTTP_KEY_ID, "private": b64(ohttp_sk)})
    write_json(out / "node" / "evidence_signing.json", node_ext.to_record())
    write_json(out / "node" / config.SHARED_BOUNDARY_RING_FILE, [boundary.verify_key().to_record()])
    write_json(out / "node_int" / "evidence_signing.json", node_int.to_record())
    write_json(out / "node_int" / "inst_cert_ring.json", [inst_cert.verify_key().to_record()])

    term = out / "terminal"
    write_json(term / "catalog.json", catalog)
    write_json(term / "rings" / "catalog_admin.json", [catalog_admin.verify_key().to_record()])
    for u in users:
        write_json(term / "keys" / f"{u.key_id}.json", u.to_record())
    for doc_id, d in docs.items():
        (term / "documents").mkdir(parents=True, exist_ok=True)
        (term / "documents" / f"{doc_id}.txt").write_text(d["content"], encoding="utf-8")
    pathmon = out / "pathmon"
    telemetry_keys = {source: b64(os.urandom(32)) for source in ("core", "egress")}
    for service, key in telemetry_keys.items():
        write_json(out / service / "keys" / "telemetry.json", {service: key})
    write_json(pathmon / "keys" / "telemetry.json", telemetry_keys)
    write_json(pathmon / "policy" / "policy_bundle.json", bundle)
    write_json(pathmon / "rings" / "policy.json", [policy_admin.verify_key().to_record()])
    write_json(pathmon / "rings" / config.RESUME_RING_FILE, [resume.verify_key().to_record()])
    write_json(pathmon / "ohttp_key_config.json", {"key_id": config.OHTTP_KEY_ID, "key_config": b64(ohttp_config)})
    control = out / "control"  # 관리망 제어(8087): 정책 묶음·검증 공개키·관리자 토큰 검증값·행위자 참조용 HMAC 키
    write_json(control / "policy" / "policy_bundle.json", bundle)
    write_json(control / "rings" / "policy.json", [policy_admin.verify_key().to_record()])
    write_json(control / "rings" / config.RESUME_RING_FILE, [resume.verify_key().to_record()])
    write_json(control / "keys" / config.RESUME_KEY_FILE, resume.to_record())
    write_json(control / "keys" / config.APPROVAL_KEY_FILE, approval.to_record())
    write_json(control / "rings" / config.APPROVAL_RING_FILE, [approval.verify_key().to_record()])
    write_json(control / "oidc" / "jwks.json", issuer_jwks)
    write_json(control / "oidc" / "config.json", {"issuer": issuer.ISSUER, "audience": issuer.AUDIENCE, "algorithms": [issuer.ALGORITHM], "allowed_roles": ["n2sf-user", "n2sf-admin", "n2sf-auditor"]})
    write_json(control / "keys" / "actor_hmac.json", {"key": b64(os.urandom(32))})
    write_json(control / "keys" / delegation.KEY_FILE, deleg.to_record())
    write_json(control / "keys" / AUDIT_KEY_FILE, TrailKey.generate("CTL-AUDIT-01").to_record())
    (out / "relay").mkdir(parents=True)
    write_json(out / "issuer" / issuer.KEY_FILE, issuer_private)
    write_json(out / "admin" / "keys" / "policy_signing.json", policy_admin.to_record())
    write_json(out / "admin" / config.POLICY_ISSUE_FILE, {"issue": bundle["issue"]})
    write_json(out / "admin" / "keys" / AUDIT_KEY_FILE, TrailKey.generate("ADM-AUDIT-01").to_record())
    write_json(out / "admin" / "rings" / config.APPROVAL_RING_FILE, [approval.verify_key().to_record()])
    iam = out / "iam"
    iam.mkdir(parents=True, exist_ok=True)
    passwords = {account: secrets.token_urlsafe(24) for account in KEYCLOAK_PASSWORD_ENV}
    lines = [f"{env}={passwords[account]}" for account, env in KEYCLOAK_PASSWORD_ENV.items()]
    (iam / "keycloak.env").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    # 업무 단말 화면 로그인(시험 발급자 모드): Keycloak 과 같은 계정·비밀번호의 대조값만 단말에 둔다(원문 없음)
    write_json(out / "terminal" / ACCOUNTS_FILE, {"accounts": {account: {"kind": kind, "verifier": make_verifier(passwords[account])}
                                                              for account, kind in TERMINAL_ACCOUNTS.items()}})
    terminal_pki(out, policy_src, hmac_master, policy_admin)
    for live in ("policy_live", "policy_status", "obs", "control_data", "terminals", TERMINAL_POLICY_LIVE):
        (out / live).mkdir(parents=True, exist_ok=True)
    for service in RUNTIME_SERVICES:  # 재전송 장부 쓰기 폴더(R2-L1)
        (out / "runtime" / service).mkdir(parents=True, exist_ok=True)

    decisive = [r["spec"]["rule_id"] for r in baseline["rules"] if r["strength"] == "DECISIVE"]
    return {
        "documents": {g: sum(1 for d in docs.values() if d["grade"] == g) for g in "OSC"},
        "decisive_rules": decisive,
        "rules_total": len(baseline["rules"]),
        "policy_version": bundle["policy_version"],
        "experimental_ohttp_only": bundle["experiments"]["ohttp_only"],
        "boundary_kid": boundary.key_id,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--datasets", default="lab/datasets")
    ap.add_argument("--out", default="state")
    ap.add_argument("--policy", default=str(POLICY_SOURCE))
    ap.add_argument("--experimental-ohttp-only", action="store_true", help="경로 ② 실험 정책을 켠 정책 묶음으로 서명한다")
    ap.add_argument("--shared-boundary-key", default=None, help="다른 기관이 만든 공용 경계 키 파일(기관 공용 자료). 없으면 새로 만든다")
    args = ap.parse_args()
    shared = Path(args.shared_boundary_key) if args.shared_boundary_key else None
    summary = provision(Path(args.datasets), Path(args.out), Path(args.policy), args.experimental_ohttp_only, shared)
    d = summary["documents"]
    print("프로비저닝 완료")
    print(f"  등급 등록부: 공개(O) {d['O']}건, 민감(S) {d['S']}건, 기밀(C) {d['C']}건")
    print(f"  등급 근거 기준집: 규칙 {summary['rules_total']}개 중 결정 규칙 {len(summary['decisive_rules'])}개")
    print("  결정 규칙: " + ", ".join(summary["decisive_rules"]))
    print(f"  정책 묶음: {summary['policy_version']} (경로 ② 실험 정책 {'켬' if summary['experimental_ohttp_only'] else '끔'})")
    print(f"  공용 경계 키: {summary['boundary_kid']} ({'받은 기관 공용 파일' if shared else '새로 만듦'})")
    print(f"  영역별 폴더: {args.out}/core, dlp, egress, node, node_int, terminal, relay, issuer, admin, pathmon, control, iam, runtime,"
          " control_agent, agent, terminals")
    print("  단말 사슬: 시험 CA → core·에이전트 수신 서버 인증서, 단말 인증서(terminal·agent), 폐기 목록(core·control_agent)")
    print("  단말 토큰은 단말 밖에서 발급한다: python -m lab.tools.token env (발급자 열쇠는 issuer 폴더에만, 단말에 붙이지 않는다)")


if __name__ == "__main__":
    main()
