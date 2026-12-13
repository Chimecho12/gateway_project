"""실습 환경 공통 설정. 모든 값은 환경 변수로 바꿀 수 있다."""
from __future__ import annotations

import os
from pathlib import Path

from backend.common.policy_live import STATUS_FILE

STATE_DIR = Path(os.environ.get("N2SF_STATE", "/state"))
AUDIT_DIR = Path(os.environ.get("N2SF_AUDIT_DIR", "/data/audit"))
STORE_RECHECK_SECONDS = os.environ.get("N2SF_STORE_RECHECK_SECONDS")
STORE_LOCK_WAIT_SECONDS = os.environ.get("N2SF_STORE_LOCK_WAIT_SECONDS", "5")
CORE_URL = os.environ.get("N2SF_CORE_URL", "http://gateway_core:8080")
EGRESS_URL = os.environ.get("N2SF_EGRESS_URL", "http://gateway_egress:8081")
RELAY_URL = os.environ.get("N2SF_RELAY_URL", "http://relay:8082")
# 릴레이 A·B(FR-LAB-08): "relay-a=주소,relay-b=주소". egress 는 정책의 주 릴레이 주소를 여기서 찾는다. 비우면 RELAY_URL 하나(예전 구성)
RELAY_URLS = os.environ.get("N2SF_RELAY_URLS", "")
NODE_URL = os.environ.get("N2SF_NODE_URL", "http://node:8083")
INTERNAL_NODE_URL = os.environ.get("N2SF_INTERNAL_NODE_URL", "http://node_int:8084")
DLP_URL = os.environ.get("N2SF_DLP_URL", "http://dlp:8085")  # 경계 VM 내부망(zone_b) 전용
DLP_TIMEOUT_MS = int(os.environ.get("N2SF_DLP_TIMEOUT_MS", "2000"))
DLP_SCOPE = os.environ.get("N2SF_DLP_SCOPE", "")  # 비우면 config/dlp_scope/scope.yaml
PATHMON_URL = os.environ.get("N2SF_PATHMON_URL", "")  # 비우면 텔레메트리를 보내지 않는다(8086, w2-dev-b)
NODE_ROLE = os.environ.get("N2SF_NODE_ROLE", "ext")  # ext(외부 O등급 AI) | int(기관 내부 S등급 AI)
NODE_ACCEPT_UNCERTIFIED = os.environ.get("N2SF_NODE_ACCEPT_UNCERTIFIED", "0") == "1"  # 경로 ② 실험 때만 1
DP_POLL_SECONDS = float(os.environ.get("N2SF_DP_POLL_SECONDS", "30"))  # 사후 표본 감사 결과 반입·만료 주기(core)
NODE_GEN_META = os.environ.get("N2SF_NODE_GEN_META", "0") == "1"  # 응답 최상위 n2sf_gen(사후 표본 감사 재료, IF-DP-09). compose 는 켠다
SELF_URL = os.environ.get("N2SF_SELF_URL", "http://127.0.0.1:8080")
HTTP_TIMEOUT = float(os.environ.get("N2SF_HTTP_TIMEOUT", "20"))
OBS_DIR = os.environ.get("N2SF_OBS_DIR", "")  # 시험 관측 기록(JSONL) 폴더. 비우면 메모리에만(FR-PTH-10, 실제 운영에서는 볼 수 없음)
OBSERVER_ID = os.environ.get("N2SF_OBSERVER_ID", "")  # 관측자 이름(relay-a, relay-b, node-ext 등). 비우면 역할 이름
# 서명된 묶음은 읽기 전용으로 붙이고, 공동으로 갱신하는 정지·재개 상태는 별도 폴더에 둔다.
POLICY_LIVE_DIR = os.environ.get("N2SF_POLICY_LIVE_DIR", "")
POLICY_STATUS_DIR = os.environ.get("N2SF_POLICY_STATUS_DIR", "")
CORE_STATE = os.environ.get("N2SF_CORE_STATE", "")
CONTROL_DATA = os.environ.get("N2SF_CONTROL_DATA", "/data/control")  # control 승인 이력·시험 관측 보관 폴더
# 재개 서명은 재개 전용 열쇠(control 상태 폴더 keys/resume_signing.json, POL-RESUME-01)로만 한다(R2-M4).
# 정책 묶음 서명 열쇠(admin/keys/policy_signing.json)는 호스트 관리자 도구(lab.tools.policy)만 쓰고 어느 컨테이너에도 붙이지 않는다.
RESUME_KEY_FILE = "resume_signing.json"  # control/keys/
RESUME_RING_FILE = "policy_resume.json"  # core·pathmon·control 의 rings/(재개 검증 공개키)
POLICY_ISSUE_FILE = "policy_issue.json"  # admin/: 관리자 도구가 마지막으로 쓴 정책 묶음 발행 번호
# 정책 초안 승인서는 승인 전용 열쇠(control 상태 폴더 keys/policy_approval_signing.json, POL-APPROVE-01)로만 서명한다(결정 4).
# 관리 PC 도구는 admin/rings/policy_approval.json 공개키로 승인서를 확인한 뒤에만 정책 묶음에 서명한다.
APPROVAL_KEY_FILE = "policy_approval_signing.json"  # control/keys/
APPROVAL_RING_FILE = "policy_approval.json"  # control·admin 의 rings/(승인서 검증 공개키)
CONTROL_URL = os.environ.get("N2SF_CONTROL_URL", "")  # 관리망 control(8087). 수집기가 관측 기록을 올리는 곳
TERMINAL_ID = os.environ.get("N2SF_TERMINAL_ID", "TERM-LAB-001")
TERMINAL2_ID = os.environ.get("N2SF_TERMINAL2_ID", "TERM-LAB-002")  # term-2(다중 VM, 단말마다 다른 인증서)
NOAGENT_TERMINAL_ID = "TERM-LAB-900"  # 에이전트가 없는 시험 단말(인증서·토큰은 정상, B-DEV 시나리오 DV01)

# 단말 사슬(FR-GW-02 mTLS, FR-ICN-01·02 단말 상태). 단말 쪽은 단말 인증서로 core mTLS 수신(8088)에 요청을 보내고,
# 에이전트는 같은 인증서로 업무망 에이전트 수신(8089, /agent/* 만)에 상태를 보고한다. 관리 API(control 8087)는 관리망에만 있다.
TERMINAL_CORE_URL = os.environ.get("N2SF_TERMINAL_CORE_URL", "https://gateway_core:8088")
AGENT_URL = os.environ.get("N2SF_AGENT_URL", "https://control_agent:8089")
TLS_DIR = os.environ.get("N2SF_TLS_DIR", "")  # 비우면 상태 폴더의 tls/(ca.pem, 서버 또는 단말 인증서·열쇠, crl.pem)
DEVICE_CERT = os.environ.get("N2SF_DEVICE_CERT", "device")  # 단말 인증서 이름(tls/<이름>.pem·.key)
# core: 단말 요청에 인증서 필수. 0 은 단위 시험·이전 구성 비교용이며 N2SF_LAB_ONLY=1 일 때만 기동한다(lab_only, runtime.build_core)
DEVICE_MTLS = os.environ.get("N2SF_DEVICE_MTLS", "1") == "1"
LAB_ONLY_ENV = "N2SF_LAB_ONLY"


def lab_only() -> bool:
    """시험 조립임을 명시했는지(N2SF_LAB_ONLY=1). 시험 전용 경로(관리 PC 도구의 자동 2인 승인, 단말 인증서 없는 core 기동)는
    이 값이 켜졌을 때만 연다. 부르는 때의 환경을 본다(시험이 바꿀 수 있게)."""
    return os.environ.get(LAB_ONLY_ENV, "") == "1"
TERMINALS_DIR = os.environ.get("N2SF_TERMINALS_DIR", "/data/terminals")  # 단말 상태 등록부(에이전트 수신만 씀, core·control 은 읽기)
AGENT_RUNTIME = os.environ.get("N2SF_AGENT_RUNTIME", "/data/runtime")  # 모의 에이전트의 적용 규칙·모드·상태 파일
# 단말 방화벽 적용기(lab.agent.applier)의 상태 폴더(읽기 전용). 비우면 적용기 없이 모의(enforcer sim, local_up)
AGENT_FW_DIR = os.environ.get("N2SF_AGENT_FW_DIR", "")
# 서명 단말 정책(FR-OPS-05) 운영 중 폴더(core·control·에이전트 수신이 읽기, 관리 PC 도구가 씀). 비우면 상태 폴더 policy/ 의 기준 판만
TERMINAL_POLICY_DIR = os.environ.get("N2SF_TERMINAL_POLICY_DIR", "")


def tls_dir() -> Path:
    return Path(TLS_DIR) if TLS_DIR else STATE_DIR / "tls"

# OIDC(FR-GW-03). 비우면 provision 이 core 상태 폴더 oidc/ 에 쓴 시험 발급자 값을 쓴다.
OIDC_ISSUER = os.environ.get("N2SF_OIDC_ISSUER", "")
OIDC_AUDIENCE = os.environ.get("N2SF_OIDC_AUDIENCE", "")
OIDC_JWKS_URL = os.environ.get("N2SF_OIDC_JWKS_URL", "")
OIDC_ALGORITHMS = os.environ.get("N2SF_OIDC_ALGORITHMS", "")
OIDC_ALLOWED_ROLES = os.environ.get("N2SF_OIDC_ALLOWED_ROLES", "")
OIDC_AZP = os.environ.get("N2SF_OIDC_AZP", "n2sf-terminal")
CONTROL_OIDC_AZP = os.environ.get("N2SF_CONTROL_OIDC_AZP", "n2sf-terminal")
OIDC_JWKS_HTTP = os.environ.get("N2SF_OIDC_JWKS_HTTP", "0") == "1"  # 경계 내부 http JWKS 를 받을 때만 1(지문 고정 필수)
OIDC_JWKS_PINS = os.environ.get("N2SF_OIDC_JWKS_PINS", "")  # RFC 7638 JWK 지문(쉼표 구분)
# 단말 토큰(R2-H1). 단말은 발급자 열쇠를 갖지 않는다. 토큰은 단말 밖(호스트·관리 쪽, lab.tools.token)에서 발급해
# 실행 때 환경 변수로만 넘긴다. 역할별: 사용자, 사용자+실험자, 관리자, 같은 계정 관리자(승인자=작성자 거부 확인용).
# 값은 쓸 때 읽는다(lab.terminal.client.access_token).
TOKEN_ENV = {"user": "N2SF_TOKEN", "experimenter": "N2SF_TOKEN_EXPERIMENTER", "admin": "N2SF_TOKEN_ADMIN", "admin-author": "N2SF_TOKEN_ADMIN_AUTHOR",
             "user-noagent": "N2SF_TOKEN_NOAGENT", "auditor": "N2SF_TOKEN_AUDITOR"}
TOKEN_FILE = os.environ.get("N2SF_TOKEN_FILE", "")  # {역할: 토큰} JSON 파일(마운트한 토큰 파일). 환경 변수가 우선
# 재전송 장부(텔레메트리 서명, 반입·노드 nonce, core→egress 봉투, control 위임)를 두는 쓰기 폴더(R2-L1).
# 비우면 재시작 울타리: 기동 전에 발급·전송한 값은 받지 않는다.
RUNTIME_DIR = os.environ.get("N2SF_RUNTIME_DIR", "")
# SDPN 하이브리드 라우팅(등급 + 단말 신뢰도 → 외부·내부·Restrict·격리). 0 이면 예전처럼 요청한 목적지만 쓴다
SDPN_ENABLED = os.environ.get("N2SF_SDPN", "1") != "0"
SDPN_FW_DIR = os.environ.get("N2SF_SDPN_FW_DIR", "")  # SDPN 격리 지시(sdpn_override.json) 폴더
SDPN_FW_STATUS_DIR = os.environ.get("N2SF_SDPN_FW_STATUS_DIR", "")  # terminal_fw 가 기록하는 fw_status.json 폴더(읽기 전용)
SDPN_FLOW_PORT = int(os.environ.get("N2SF_SDPN_FLOW_PORT", "0"))  # >0 이면 UDP NetFlow 수집기 리스너 기동(compose 는 9996)
SDPN_DEMO_TOKENS = os.environ.get("N2SF_SDPN_DEMO_TOKENS", "")  # N2SF_LAB_ONLY=1 시연용 OIDC 관리자 토큰 파일(발급자 비밀키 없음)


def policy_status_path(fallback_state: Path | None) -> Path | None:
    if POLICY_STATUS_DIR:
        path = Path(POLICY_STATUS_DIR) / STATUS_FILE
        if POLICY_LIVE_DIR:
            legacy = Path(POLICY_LIVE_DIR) / STATUS_FILE
            if legacy != path and legacy.exists():
                raise ValueError("종전 정책 묶음의 상태 파일을 옮겨야 한다. 로컬에서는 서비스를 끄고 "
                                 "state/policy_live/policy_status.json을 state/policy_status/로 옮긴다")
        return path
    if POLICY_LIVE_DIR:
        return Path(POLICY_LIVE_DIR) / STATUS_FILE
    return fallback_state / "policy" / STATUS_FILE if fallback_state is not None else None

EXT_MODEL, INT_MODEL = "ext-ai", "int-ai"
EXT_DEST, INT_DEST = "ext-ai", "int-ai"
# 외부 노드의 공용 식별자(분석서 4.6.2): 외부용 확인서 dest_id 이며 모든 기관이 같은 값을 쓴다. 정책 목적지 ext-ai 의 xcert_dest_id 와 같아야 한다.
EXT_NODE_ID = os.environ.get("N2SF_NODE_ID", "node-01")
EXT_NODE_KEY_ID, INT_NODE_KEY_ID = "NODE-EXT-01", "NODE-INT-01"
OHTTP_KEY_ID = 1
# OHTTP 키 설정 게시(FR-ENC-05·06, RFC 9458 3절): 외부 노드가 GET OHTTP_KEYS_PATH 로 지금 키 설정을 application/ohttp-keys 로 낸다.
# egress 는 릴레이를 거쳐 이 게시값을 받아 쓰고(모든 기관이 같은 릴레이·같은 게시값, 조건 C2), 정책 핀과 다르면 B-KEY 로 막는다.
OHTTP_KEYS_PATH = "/ohttp-keys"
MEDIA_OHTTP_KEYS = "application/ohttp-keys"
# 바깥 HTTP 요청(egress → 릴레이)의 User-Agent. 모든 기관이 같은 고정값을 쓴다(FR-ENC-04 지문성 헤더 고정, httpx 판 번호를 내지 않는다).
FIXED_USER_AGENT = "ohttp-client"
# 공용 경계 키(FR-CRT-06): 승인된 기관 게이트웨이들이 같은 키·같은 키 ID 로 외부용 확인서에 서명한다.
# 비밀키는 각 기관 core 상태 폴더에만, 공개키 링은 egress 와 외부 노드에만 둔다(provision).
SHARED_BOUNDARY_KID = "bnd-2026-12"
SHARED_BOUNDARY_KEY_FILE = "boundary_shared_signing.json"  # core/keys/
SHARED_BOUNDARY_RING_FILE = "boundary_shared_ring.json"  # egress/rings/, node/
EGRESS_SIGNATURE_HEADER = "x-n2sf-envelope-signature"
ENVELOPE_WINDOW = 30  # core→egress 봉투의 신선도 창(초, R2-L2)
STORE_KEY_FILE = "store_key.json"  # core/keys/: 판정 기록·확인서 보관 저장 시 암호화 열쇠(R1-M13)
