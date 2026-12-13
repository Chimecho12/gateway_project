"""Ed25519 서명 도구.

카탈로그 항목, 등급 등록부 항목, 작성자 선언, 검사 확인서가 모두 같은 서명 형식을 쓴다.
서명 대상은 서명 필드를 뺀 객체의 정규화 JSON이다.
"""
from __future__ import annotations

import base64
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .canonical import canonical_json

SIG_FIELD = "sig"


class VerifyKey:
    def __init__(self, key_id: str, public_key: Ed25519PublicKey) -> None:
        self.key_id = key_id
        self._public_key = public_key

    @classmethod
    def from_record(cls, record: dict) -> "VerifyKey":
        return cls(record["key_id"], Ed25519PublicKey.from_public_bytes(base64.b64decode(record["public"])))

    def to_record(self) -> dict:
        raw = self._public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
        return {"key_id": self.key_id, "public": base64.b64encode(raw).decode("ascii")}

    def verify(self, payload: bytes, signature_b64: str) -> bool:
        try:
            self._public_key.verify(base64.b64decode(signature_b64, validate=True), payload)
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False


class SigningKey:
    def __init__(self, key_id: str, private_key: Ed25519PrivateKey) -> None:
        self.key_id = key_id
        self._private_key = private_key

    @classmethod
    def generate(cls, key_id: str) -> "SigningKey":
        return cls(key_id, Ed25519PrivateKey.generate())

    @classmethod
    def from_record(cls, record: dict) -> "SigningKey":
        return cls(record["key_id"], Ed25519PrivateKey.from_private_bytes(base64.b64decode(record["private"])))

    def to_record(self) -> dict:
        raw = self._private_key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        return {"key_id": self.key_id, "private": base64.b64encode(raw).decode("ascii")}

    def sign(self, payload: bytes) -> str:
        return base64.b64encode(self._private_key.sign(payload)).decode("ascii")

    def verify_key(self) -> VerifyKey:
        return VerifyKey(self.key_id, self._private_key.public_key())


class KeyRing:
    """키 ID로 검증 키를 찾는 묶음. 등록되지 않은 키의 서명은 항상 거부한다."""

    def __init__(self, keys: list[VerifyKey] | None = None) -> None:
        self._keys: dict[str, VerifyKey] = {}
        for key in keys or []:
            self.add(key)

    def add(self, key: VerifyKey) -> None:
        self._keys[key.key_id] = key

    def get(self, key_id: Any) -> VerifyKey | None:
        return self._keys.get(key_id) if isinstance(key_id, str) else None

    def verify(self, key_id: Any, payload: bytes, signature_b64: Any) -> bool:
        if not isinstance(key_id, str) or not isinstance(signature_b64, str):
            return False
        key = self._keys.get(key_id)
        return key is not None and key.verify(payload, signature_b64)


def strip_signature(obj: dict, sig_field: str = SIG_FIELD) -> dict:
    return {k: v for k, v in obj.items() if k != sig_field}


def sign_object(key: SigningKey, obj: dict, sig_field: str = SIG_FIELD) -> dict:
    body = strip_signature(obj, sig_field)
    return {**body, sig_field: {"key_id": key.key_id, "value": key.sign(canonical_json(body))}}


def verify_object(ring: KeyRing, obj: dict, sig_field: str = SIG_FIELD) -> bool:
    sig = obj.get(sig_field)
    if not isinstance(sig, dict):
        return False
    return ring.verify(sig.get("key_id"), canonical_json(strip_signature(obj, sig_field)), sig.get("value"))


# 분리 서명(처리 증거 v1): 서명 필드에는 base64url(Ed25519(JCS(서명 필드를 뺀 객체))) 문자열만 둔다.
# 서명 키 ID는 객체의 다른 필드(node_kid 등)에 있고, 검증하는 쪽이 그 ID로 승인 여부를 먼저 본다.


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign_detached(key: SigningKey, obj: dict, sig_field: str = SIG_FIELD) -> dict:
    body = strip_signature(obj, sig_field)
    raw = base64.b64decode(key.sign(canonical_json(body)))
    return {**body, sig_field: b64url(raw)}


def verify_detached(key: VerifyKey, obj: dict, sig_field: str = SIG_FIELD) -> bool:
    sig = obj.get(sig_field)
    if not isinstance(sig, str):
        return False
    try:
        raw = b64url_decode(sig)
    except (ValueError, TypeError):
        return False
    return key.verify(canonical_json(strip_signature(obj, sig_field)), base64.b64encode(raw).decode("ascii"))
