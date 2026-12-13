"""외부용 확인서 v2(xcert, FR-CRT-03~08, DR-SCH-04).

캡슐 안에서 외부 노드로 가는 확인서다. 기관을 가려낼 수 있는 필드 없이 다음 11개만 담는다(FR-CRT-03).
  xcert_version, nonce, issued_at, expires_at, dest_id, grade_ceiling, salt, body_digest,
  cert_commitment, boundary_kid, boundary_sig
- 기관 키 ID, session_key, prev_cert_hash, policy_version, registry_snapshot, catalog_hash, 단말·사용자·요청 참조값은
  넣지 않고 cert_commitment 안에만 둔다(FR-CRT-04, 부록 9 조건 C3). 스키마가 additionalProperties false 로 막고,
  FORBIDDEN_FIELDS 로 이름을 한 번 더 확인한다.
- cert_commitment = SHA-256(c_salt || JCS(서명된 내부 확인서)). c_salt 는 요청마다 32바이트 무작위이며
  기관(경계 VM core)의 내부 확인서 보관소에만 둔다(FR-CRT-05). 반입 때 디렉터리 저장소의 봉인 행을 다시 읽는다.
  메모리 저장소는 복사본을 쓴다. 열기는 송신과 반입 사이의 보관소 훼손·누락을 확인한다.
  노드 응답의 변조는 xcert_hash, 요청 결속, 응답 해시 대조로 확인한다.
- boundary_sig = base64url(Ed25519(JCS(boundary_sig 를 뺀 객체))). 승인된 기관 게이트웨이들이 함께 쓰는
  공용 경계 키로 서명하고 boundary_kid 에 그 키 ID 를 적는다(FR-CRT-06). 기관별 키로 서명한 확인서는 거부한다.
- issued_at 은 10초 단위로 내리고 expires_at = issued_at + TTL_SECONDS 다. 유효기간 길이·dest_id·grade_ceiling·
  boundary_kid·xcert_version 은 모든 기관이 같은 값을 쓴다(FR-CRT-07).
- 캡슐 안 BHTTP 요청 헤더 HEADER 하나로만 나른다. salt 가 확인서 안에 있으므로 별도 salt 헤더는 없다(FR-CRT-08).
  LEGACY_SALT_HEADER 는 현행 확인서(FR-CRT-09 의 O1 실험 구성)에서만 쓴다.
core(발급)·egress(송신 전 검사)·node(사전 확인)·관측 실험이 같은 함수를 쓴다. 노드는 backend.common 에만 의존한다.
"""
from __future__ import annotations

import base64
import json
import secrets

from .canonical import canonical_json, salted_digest
from .schema import errors as schema_errors
from .signing import KeyRing, SigningKey, sign_detached, verify_detached

XCERT_VERSION = "2"
SCHEMA = "external_certificate"
FIELDS = ("xcert_version", "nonce", "issued_at", "expires_at", "dest_id", "grade_ceiling", "salt", "body_digest",
          "cert_commitment", "boundary_kid", "boundary_sig")
SIG_FIELD = "boundary_sig"
TIME_QUANTUM = 10
TTL_SECONDS = 120
C_SALT_BYTES = 32
HEADER = "n2sf-certificate"
LEGACY_SALT_HEADER = "n2sf-salt"

# 외부용 확인서에 있으면 안 되는 이름(FR-CRT-04 목록, 부록 9 C3 의 기관 서명·세션 연쇄·기관별 버전 값, 단말·사용자·요청 참조값)
FORBIDDEN_FIELDS = (
    "sig", "key_id", "session", "session_key", "prev_cert_hash", "policy_version", "scope_version", "registry_snapshot",
    "catalog_hash", "terminal_ref", "terminal_id", "user_ref", "user_id", "sub", "request_ref", "request_id",
)

PROFILES = ("external", "current")  # FR-CRT-09: external = 외부용 확인서(O2, 기본), current = 현행 확인서(O1, 실험 정책)
DEFAULT_PROFILE = "external"


def quantize(t: float) -> int:
    """시각을 TIME_QUANTUM 초 단위로 내린다(FR-CRT-07)."""
    return int(t) // TIME_QUANTUM * TIME_QUANTUM


def new_c_salt() -> str:
    return secrets.token_bytes(C_SALT_BYTES).hex()


def commitment(c_salt_hex: str, internal_cert: dict) -> str:
    """cert_commitment = SHA-256(c_salt || JCS(서명된 내부 확인서))(FR-CRT-05)."""
    if len(bytes.fromhex(c_salt_hex)) != C_SALT_BYTES:
        raise ValueError("c_salt 는 32바이트다")
    return salted_digest(c_salt_hex, canonical_json(internal_cert))


def is_xcert(obj: object) -> bool:
    return isinstance(obj, dict) and "xcert_version" in obj


def carried_salt(cert: object, salt: object) -> object:
    """노드가 본문 결속에 쓸 salt. 외부용 확인서면 확인서 안의 salt, 아니면 따로 받은 salt(내부 확인서·현행 확인서)."""
    return cert.get("salt") if is_xcert(cert) else salt  # type: ignore[union-attr]


def build(key: SigningKey, *, nonce: str, issued_at: float, dest_id: str, grade_ceiling: str, salt_hex: str, body_digest_hex: str,
          cert_commitment: str) -> dict:
    """외부용 확인서를 만들고 공용 경계 키로 서명한다. 스키마에 맞지 않으면 ValueError(호출 쪽이 B-ERR 로 닫는다)."""
    issued = quantize(issued_at)
    fields = {
        "xcert_version": XCERT_VERSION,
        "nonce": nonce,
        "issued_at": issued,
        "expires_at": issued + TTL_SECONDS,
        "dest_id": dest_id,
        "grade_ceiling": grade_ceiling,
        "salt": salt_hex,
        "body_digest": body_digest_hex,
        "cert_commitment": cert_commitment,
        "boundary_kid": key.key_id,
    }
    cert = sign_detached(key, fields, sig_field=SIG_FIELD)
    found = schema_errors(SCHEMA, cert)
    if found:
        raise ValueError(f"외부용 확인서 스키마 위반: {found[0]}")
    return cert


def forbidden(cert: object) -> list[str]:
    """FR-CRT-04 금지 이름 중 확인서에 있는 것(최상위)."""
    return sorted(k for k in cert if k in FORBIDDEN_FIELDS) if isinstance(cert, dict) else []


def problem(cert: object, ring: KeyRing) -> str | None:
    """외부용 확인서로 받을 수 없는 이유. 없으면 None.

    forbidden(FR-CRT-04 필드) → schema(DR-SCH-04) → time(시각 양자화·공용 유효기간) → kid(공용 경계 링 밖) → sig(서명 불일치)
    """
    if not isinstance(cert, dict):
        return "schema"
    if forbidden(cert):
        return "forbidden"
    if schema_errors(SCHEMA, cert):
        return "schema"
    if cert["issued_at"] % TIME_QUANTUM or cert["expires_at"] - cert["issued_at"] != TTL_SECONDS:
        return "time"
    key = ring.get(cert["boundary_kid"])
    if key is None:
        return "kid"
    if not verify_detached(key, cert, sig_field=SIG_FIELD):
        return "sig"
    return None


def encode_header(cert: dict) -> str:
    return base64.b64encode(canonical_json(cert)).decode("ascii")


def decode_header(value: str) -> dict:
    obj = json.loads(base64.b64decode(value, validate=True))
    if not isinstance(obj, dict):
        raise ValueError("확인서 헤더가 객체가 아니다")
    return obj


def capsule_headers(cert: dict | None, salt_hex: str | None = None) -> list[tuple[str, str]]:
    """캡슐 안 BHTTP 요청 헤더(egress 가 쓴다). 외부용 확인서는 HEADER 하나, 현행 확인서는 salt 헤더가 붙는다."""
    headers = [("content-type", "application/json")]
    if cert is not None:
        headers.append((HEADER, encode_header(cert)))
        if salt_hex is not None:
            headers.append((LEGACY_SALT_HEADER, salt_hex))
    return headers


def header_names(cert: dict | None, salt_hex: str | None = None) -> list[str]:
    return [name for name, _ in capsule_headers(cert, salt_hex)] if cert is not None else ["content-type"]
