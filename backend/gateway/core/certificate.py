"""내부 확인서(FR-CRT-01, DR-SCH-03, cert_version 3)와 외부용 확인서(FR-CRT-03~07, DR-SCH-04, 분석서 4.6.2 계약 xcert_version "1").

dlp-svc 가 PASS 를 낸 요청에만 발급하고 기관 확인서 키로 서명한다(서명 대상은 sig 를 뺀 객체의 JCS).
사용자 sub·단말 ID·요청 ID 는 기관 HMAC 참조값만 담는다. 발급한 확인서는 경계 VM 저장소에 보관한다.

외부 노드에는 외부용 확인서(backend.common.xcert)만 보낸다. dest_id 는 목적지의 공용 식별자(정책 xcert_dest_id, 예 node-01)이고
nonce·salt 는 내부 확인서와 같은 바이트를 base64url 로 적는다. 기관 식별 필드는 담지 않고
cert_commitment = SHA-256(c_salt || JCS(내부 확인서)) 로만 가리키며, 승인된 기관들이 함께 쓰는 공용 경계 키로 서명한다.
c_salt(32바이트 무작위)는 요청마다 새로 만들어 내부 확인서와 함께 기관 안에만 둔다(판정 기록·텔레메트리·외부로 보내지 않는다).
현행 확인서(기관 키 서명·세션 연쇄, O1 구성)는 서명된 실험 정책과 실험자 역할이 모두 있을 때만 core 가 고른다(FR-CRT-09).
"""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field
from typing import Callable

from backend.common import xcert
from backend.common.binding import body_digest, certificate_hash
from backend.common.grade import Grade
from backend.common.policy import Destination
from backend.common.refs import InstitutionRefs
from backend.common.schema import check as schema_check
from backend.common.signing import SigningKey, sign_object

CERT_VERSION = "3"
CERT_PROFILES = xcert.PROFILES
DEFAULT_CERT_PROFILE = xcert.DEFAULT_PROFILE


@dataclass(frozen=True)
class IssuedCertificate:
    cert: dict
    cert_hash: str
    salt_hex: str
    c_salt_hex: str = field(repr=False)  # FR-CRT-05: 기관만 보관한다
    xcert_dest_id: str | None = None  # 외부용 확인서 dest_id(목적지 공용 식별자). 없으면 내부 확인서의 dest_id

    @property
    def commitment(self) -> str:
        return xcert.commitment(self.c_salt_hex, self.cert)


@dataclass(frozen=True)
class CertificateInput:
    request_id: str
    request_ref: str
    user_ref: str
    terminal_ref: str
    destination: Destination
    aggregate_grade: Grade
    labels: list[dict]
    dlp: dict  # engine_id, contract_version, verdict, findings_digest, statement_digest
    device_posture_hash: str
    scope_version: str
    policy_version: str
    session: dict
    template: dict
    manifest_hash: str
    outbound_body: dict
    registry_snapshot: str
    catalog_hash: str


class CertificateIssuer:
    """boundary_key 는 승인된 기관 게이트웨이들이 함께 쓰는 공용 경계 키다(FR-CRT-06). 기관별 키를 넣으면 노드·egress 가 거부한다."""

    def __init__(self, signing_key: SigningKey, refs: InstitutionRefs, *, boundary_key: SigningKey, ttl_seconds: int = xcert.TTL_SECONDS,
                 clock: Callable[[], float] = time.time) -> None:
        if boundary_key.key_id == signing_key.key_id:
            raise ValueError("외부용 확인서는 기관 확인서 키로 서명하지 않는다")
        self._key = signing_key
        self._boundary_key = boundary_key
        self._refs = refs
        self._ttl = ttl_seconds
        self._clock = clock

    @property
    def key_id(self) -> str:
        return self._key.key_id

    def salt_for(self, request_id: str) -> str:
        return self._refs.body_salt(request_id)

    @property
    def boundary_kid(self) -> str:
        return self._boundary_key.key_id

    def for_external_node(self, issued: IssuedCertificate) -> dict:
        """외부용 확인서. 내부 확인서의 nonce·발급 시각·본문 결속과 목적지 공용 식별자를 쓰고 기관 식별 필드는 커밋먼트로만 가리킨다."""
        c = issued.cert
        return xcert.build(self._boundary_key, nonce=c["nonce"], issued_at=c["issued_at"], dest_id=issued.xcert_dest_id or c["dest_id"],
                           grade_ceiling=c["grade_ceiling"],
                           salt_hex=issued.salt_hex, body_digest_hex=c["body_digest"], cert_commitment=issued.commitment)

    def node_certificate(self, issued: IssuedCertificate, profile: str = DEFAULT_CERT_PROFILE) -> dict:
        """노드로 보낼 확인서(FR-CRT-09). external = 외부용 확인서(기본), current = 현행 확인서(내부 확인서 그대로, O1 실험 구성).
        실험 정책과 역할 확인은 core 5단계가 먼저 한다. 모르는 값이면 ValueError(B-ERR 로 닫힌다)."""
        if profile == "external":
            return self.for_external_node(issued)
        if profile == "current":
            return issued.cert
        raise ValueError("확인서 구성 값 오류")

    def issue(self, ci: CertificateInput) -> IssuedCertificate:
        now = int(self._clock())
        salt = self.salt_for(ci.request_id)
        cert = {
            "cert_version": CERT_VERSION,
            "request_ref": ci.request_ref,
            "user_ref": ci.user_ref,
            "terminal_ref": ci.terminal_ref,
            "nonce": secrets.token_hex(16),
            "issued_at": now,
            "expires_at": now + self._ttl,
            "dest_id": ci.destination.dest_id,
            "grade_ceiling": str(ci.destination.grade_ceiling),
            "aggregate_grade": str(ci.aggregate_grade),
            "labels": ci.labels,
            "dlp": ci.dlp,
            "device_posture_hash": ci.device_posture_hash,
            "scope_version": ci.scope_version,
            "policy_version": ci.policy_version,
            "session": ci.session,
            "template": ci.template,
            "manifest_hash": ci.manifest_hash,
            "body_digest": body_digest(salt, ci.outbound_body),
            "registry_snapshot": ci.registry_snapshot,
            "catalog_hash": ci.catalog_hash,
        }
        signed = sign_object(self._key, cert)
        schema_check("internal_certificate", signed)
        return IssuedCertificate(signed, certificate_hash(signed), salt, xcert.new_c_salt(), ci.destination.public_dest_id)
