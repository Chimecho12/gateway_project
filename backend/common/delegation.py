"""control → core 읽기 위임 주장(R2-L3).

control 은 관리자의 bearer 토큰을 core 로 넘기지 않는다. 토큰을 검증한 뒤 control 전용 서비스 열쇠(Ed25519,
CTL-DELEG-01, control 상태 폴더에만)로 짧은 수명의 읽기 전용 주장을 서명해 x-n2sf-delegation 헤더로 보낸다.
core 는 control 공개키 링(core 상태 폴더 rings/control_delegation.json)으로만 검증한다.

  주장 = {"typ": "n2sf-delegation:v2", "scope": "verdicts:read", "sub_ref": 관리자 sub 의 HMAC 참조값(control actor_ref, 원값 없음),
          "target_hash": GET 요청 경로와 쿼리의 SHA-256,
          "iat": 정수 초, "exp": iat + 30 이하, "nonce": 16바이트 16진수, "sig": {key_id, value}}
  헤더 값 = base64url(JCS(주장))
거부: 헤더 없음, 형식, 서명(다른 열쇠), typ·scope 다름, 수명이 MAX_TTL 초과, 만료·미래 시각, nonce 재사용.
"""
from __future__ import annotations

import json
import re
import secrets
import time
from typing import Callable

from .canonical import canonical_json, sha256_hex
from .replay import ReplayLedger
from .signing import KeyRing, SigningKey, b64url, b64url_decode, sign_object, verify_object

HEADER = "x-n2sf-delegation"
TYP = "n2sf-delegation:v2"
SCOPE_VERDICTS = "verdicts:read"
TTL = 30
MAX_TTL = 60
SKEW = 5
MAX_HEADER = 2048
KEY_ID = "CTL-DELEG-01"
KEY_FILE = "delegation_signing.json"  # control/keys/
RING_FILE = "control_delegation.json"  # core/rings/
_REF = re.compile(r"^[0-9a-f]{16,64}$")
_HEX32 = re.compile(r"^[0-9a-f]{32}$")


class DelegationError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def issue(key: SigningKey, sub_ref: str, target: bytes, *, scope: str = SCOPE_VERDICTS, ttl: int = TTL, now: float | None = None) -> str:
    if not _REF.match(sub_ref) or not 0 < ttl <= MAX_TTL:
        raise ValueError("위임 주장 값 오류")
    iat = int(now if now is not None else time.time())
    claim = {"typ": TYP, "scope": scope, "sub_ref": sub_ref, "iat": iat, "exp": iat + ttl, "nonce": secrets.token_hex(16),
             "target_hash": sha256_hex(target)}
    return b64url(canonical_json(sign_object(key, claim)))


class DelegationVerifier:
    def __init__(self, ring: KeyRing, ledger: ReplayLedger, clock: Callable[[], float] = time.time) -> None:
        self.ring = ring
        self.ledger = ledger
        self.clock = clock

    def verify(self, header: str | None, target: bytes, scope: str = SCOPE_VERDICTS) -> dict:
        if not header:
            raise DelegationError("missing")
        if len(header) > MAX_HEADER:
            raise DelegationError("format")
        try:
            claim = json.loads(b64url_decode(header).decode("utf-8"))
        except (ValueError, UnicodeError):
            raise DelegationError("format") from None
        if not isinstance(claim, dict) or set(claim) != {"typ", "scope", "sub_ref", "iat", "exp", "nonce", "sig", "target_hash"}:
            raise DelegationError("format")
        if not verify_object(self.ring, claim):
            raise DelegationError("signature")
        iat, exp = claim["iat"], claim["exp"]
        if claim["typ"] != TYP or claim["scope"] != scope:
            raise DelegationError("scope")
        if claim["target_hash"] != sha256_hex(target):
            raise DelegationError("target")
        if not (isinstance(iat, int) and isinstance(exp, int) and isinstance(claim["sub_ref"], str) and _REF.match(claim["sub_ref"])
                and isinstance(claim["nonce"], str) and _HEX32.match(claim["nonce"])):
            raise DelegationError("format")
        now = self.clock()
        if not 0 < exp - iat <= MAX_TTL or now > exp + SKEW or iat > now + SKEW:
            raise DelegationError("expired")
        if not self.ledger.consume(claim["nonce"], at=iat, expires_at=exp + SKEW):
            raise DelegationError("replay")
        return claim
