"""AES-256-GCM 보관 형식. 3판 행의 연관 데이터는 종류, 키 ID, 순번, 직전까지의 사슬 해시를 묶는다."""
from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

STORE_VERSION = "3"
LEGACY_SEALED_VERSION = "2"
KEY_FILE = "store_key.json"
DEFAULT_KID = "STORE-01"


class SealedError(Exception):
    """열쇠가 없거나 맞지 않거나 줄이 바뀌었다."""


@dataclass(frozen=True)
class StoreKey:
    kid: str
    key: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if len(self.key) != 32:
            raise ValueError("저장소 열쇠는 32바이트(AES-256)여야 한다")

    @classmethod
    def generate(cls, kid: str = DEFAULT_KID) -> "StoreKey":
        return cls(kid, AESGCM.generate_key(bit_length=256))

    @classmethod
    def from_record(cls, record: dict) -> "StoreKey":
        return cls(record["kid"], base64.b64decode(record["key"], validate=True))

    def to_record(self) -> dict:
        return {"kid": self.kid, "alg": "A256GCM", "key": base64.b64encode(self.key).decode("ascii")}


def _aad(kind: str, row: dict) -> bytes:
    prefix = f"n2sf-store:{row['store_version']}:{kind}:{row['kid']}"
    if row["store_version"] == STORE_VERSION:
        prefix += f":{row['seq']}:{row['prev']}"
    return prefix.encode("utf-8")


def seal(key: StoreKey, kind: str, obj: dict, *, seq: int, prev: str) -> dict:
    nonce = os.urandom(12)
    row = {"store_version": STORE_VERSION, "kid": key.kid, "seq": seq, "prev": prev}
    plain = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ct = AESGCM(key.key).encrypt(nonce, plain, _aad(kind, row))
    return {**row, "n": base64.b64encode(nonce).decode("ascii"), "c": base64.b64encode(ct).decode("ascii")}


def is_sealed(row: dict) -> bool:
    return row.get("store_version") in (LEGACY_SEALED_VERSION, STORE_VERSION)


def open_row(key: StoreKey | None, kind: str, row: dict) -> dict:
    """봉인한 줄이면 열고, 평문 판 1 줄이면 그대로 돌려준다. 열쇠가 없거나 맞지 않으면 SealedError."""
    if "store_version" not in row:
        return row
    if not is_sealed(row):
        raise SealedError("지원하지 않는 저장 형식")
    if key is None or row.get("kid") != key.kid:
        raise SealedError("저장소 열쇠가 없거나 키 ID 가 다르다")
    try:
        plain = AESGCM(key.key).decrypt(base64.b64decode(row["n"], validate=True), base64.b64decode(row["c"], validate=True), _aad(kind, row))
    except (InvalidTag, ValueError, TypeError, KeyError) as exc:
        raise SealedError("봉인을 열 수 없다") from exc
    return json.loads(plain.decode("utf-8"))
