"""FR-LAB-09 기관 B 송신기(합성 기관). 기관 A 와 같은 릴레이·같은 OHTTP 키 설정·같은 공용 경계 키로 외부용 확인서를 실어 보낸다.

기관마다 다른 것은 기관 확인서 키, 기관 HMAC 키, 세션, 정책·등록부·카탈로그 판 값뿐이다(부록 9 조건 C1~C4).
  InstitutionSender.request(...)   요청 본문 → (OHTTP 캡슐, 노드 쪽 메타: 크기, 확인서 해시, 직전 확인서 해시)
  InstitutionSender.send_http(...) 캡슐을 릴레이에 실제로 보낸다(message/ohttp-req). 실험(O03·AT03)은 한 프로세스 안에서 캡슐만 쓴다
공용 경계 키는 호출하는 쪽이 넘긴다. 이 도구는 열쇠를 파일로 쓰지 않고 컨테이너 서비스로 띄우지 않는다(서명 열쇠는 core 밖 다른
영역에 두지 않는다. 별도 송신기 서비스는 열쇠 배포 결정 뒤: docs/requirements_change_requests.md CR-D8).
위반 구성(실험 음성 대조): chain=True 는 직전 확인서 해시를 캡슐 안 헤더로 드러낸다(AN02, C3 위반), relay·key_config 를 기관마다
다르게 주면 AN04(C2 위반)다.
"""
from __future__ import annotations

import hashlib
import json
import random
from dataclasses import dataclass, field

from backend.common import xcert
from backend.common.grade import Grade
from backend.common.policy import Destination
from backend.common.refs import InstitutionRefs
from backend.common.signing import SigningKey
from backend.gateway.core.certificate import CertificateInput, CertificateIssuer
from backend.gateway.core.labels.session import SessionStore
from backend.ohttp import bhttp, capsule

XCERT_DEST_ID = "node-01"
EXT_DEST = Destination("ext-ai", "lab", Grade.O, "approved", "ohttp", ("lab-model",), ("NODE-EXT-01",), (), xcert_dest_id=XCERT_DEST_ID)
CHAIN_HEADER = "x-prev-cert"  # AN02 음성 대조에서만 쓰는 위반 헤더(실제 코드 경로에는 없음)


@dataclass
class InstitutionSender:
    name: str
    issuer: CertificateIssuer
    refs: InstitutionRefs
    sessions: SessionStore
    versions: dict
    rng: random.Random
    users: tuple[str, ...] = field(default_factory=lambda: tuple(f"user-{k}" for k in range(5)))
    seq: int = 0

    @classmethod
    def create(cls, name: str, shared_boundary: SigningKey, rng: random.Random, clock, index: int = 1) -> "InstitutionSender":
        refs = InstitutionRefs(rng.randbytes(32))
        versions = {"policy_version": f"p-2026-12-{index:02d}-{rng.getrandbits(16):04x}", "scope_version": f"s-{rng.getrandbits(16):04x}",
                    "registry_snapshot": f"{rng.getrandbits(256):064x}", "catalog_hash": f"{rng.getrandbits(256):064x}",
                    "device_posture_hash": f"{rng.getrandbits(256):064x}"}
        issuer = CertificateIssuer(SigningKey.generate(f"INST-CERT-{index:02d}"), refs, boundary_key=shared_boundary, clock=clock)
        return cls(name, issuer, refs, SessionStore(rng.randbytes(32)), versions, rng)

    def request(self, content: str, node_config: bytes, session_id: str, *, chain: bool = False) -> tuple[bytes, dict]:
        """외부용 확인서(공용 경계 키)를 실은 캡슐과 노드 쪽 메타(실험용, 글 없음)."""
        self.seq += 1
        body = {"model": "lab-model", "messages": [{"role": "user", "content": content}]}
        request_id = f"{self.name}-req-{self.seq:05d}"
        user = self.rng.choice(self.users)
        hexs = lambda: f"{self.rng.getrandbits(256):064x}"  # noqa: E731
        prev = self.sessions.last_cert(session_id)
        ci = CertificateInput(
            request_id=request_id, request_ref=self.refs.request_ref(request_id), user_ref=self.refs.user_ref(user),
            terminal_ref=self.refs.terminal_ref(f"{self.name}-{user}"), destination=EXT_DEST, aggregate_grade=Grade.O,
            labels=[{"cid": "c1", "kind": "free_text", "grade": "O", "claimed": "O", "basis_kind": "author", "basis_hash": hexs(), "rule_ids": []}],
            dlp={"engines": {"engine_id": "dlp-svc", "baseline": "b1", "fingerprint": "f1", "risk": "r1", "presidio": "p1"},
                 "contract_version": "1.1", "verdict": "PASS", "reason": "NONE", "defaults_used": [], "findings_digest": hexs(), "statement_digest": hexs()},
            device_posture_hash=self.versions["device_posture_hash"], scope_version=self.versions["scope_version"],
            policy_version=self.versions["policy_version"],
            session={"session_key": self.sessions.session_key(session_id), "prev_cert_hash": prev, "floor_before": "O", "floor_after": "O"},
            template={"template_id": "TPL-FREE-01", "version": 1, "entry_hash": "e1"}, manifest_hash=hexs(), outbound_body=body,
            registry_snapshot=self.versions["registry_snapshot"], catalog_hash=self.versions["catalog_hash"],
        )
        issued = self.issuer.issue(ci)
        self.sessions.advance(session_id, Grade.O, issued.cert_hash)
        cert = self.issuer.node_certificate(issued, "external")
        headers = xcert.capsule_headers(cert, None)
        if chain and prev:
            headers = [*headers, (CHAIN_HEADER, prev)]
        if chain:
            headers = [*headers, ("x-cert-hash", issued.cert_hash)]
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        req = bhttp.Request("POST", "https", "ai.example", "/v1/chat/completions", headers, raw)
        enc, _ = capsule.seal_request(node_config, bhttp.encode_request(req))
        return enc, {"size": len(enc), "cert_hash": hashlib.sha256(issued.cert_hash.encode("ascii")).hexdigest()[:16]}

    @staticmethod
    def send_http(relay_url: str, enc: bytes, timeout: float = 10.0) -> int:
        """캡슐을 릴레이에 보낸다(상태 코드만 돌려준다). 실험 기본 경로가 아니다."""
        from backend.common import http  # 공용 safe_http(시간 제한·응답 상한·압축 거절, HT01)

        r = http.post(relay_url, content=enc, headers={"content-type": "message/ohttp-req"}, timeout=timeout)
        return r.status_code
