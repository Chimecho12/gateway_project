"""정규화 JSON(RFC 8785 JCS)과 해시.

canonical_json은 RFC 8785를 따른다.
- 객체 키는 UTF-16 코드 단위 순서로 정렬한다(배열 순서는 그대로).
- 수는 ECMAScript Number::toString 규칙으로 쓴다(1.0 -> 1, 1e-7 -> 1e-7).
- 문자열은 JSON.stringify와 같은 방식으로 이스케이프하고, 결과는 공백 없는 UTF-8이다.
확인서·처리 증거·정책 묶음·판정 계약의 해시와 서명은 모두 이 함수의 출력 위에서 계산한다.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
from decimal import Decimal
from typing import Any


def _utf16_key(key: str) -> bytes:
    return key.encode("utf-16-be")


def _number(value: float) -> str:
    if math.isnan(value) or math.isinf(value):
        raise ValueError("JCS는 NaN과 무한대를 허용하지 않는다")
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    digits_tuple = Decimal(repr(abs(value))).normalize().as_tuple()
    digits = "".join(str(d) for d in digits_tuple.digits)
    k = len(digits)
    n = k + digits_tuple.exponent  # 소수점 위치(ECMAScript의 n)
    if k <= n <= 21:
        body = digits + "0" * (n - k)
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        exp = ("+" if e >= 0 else "-") + str(abs(e))
        body = (digits if k == 1 else digits[0] + "." + digits[1:]) + "e" + exp
    return sign + body


def _write(obj: Any, out: list[str]) -> None:
    if obj is None or obj is True or obj is False:
        out.append(json.dumps(obj))
    elif isinstance(obj, str):
        out.append(json.dumps(obj, ensure_ascii=False))
    elif isinstance(obj, int):
        out.append(str(obj))
    elif isinstance(obj, float):
        out.append(_number(obj))
    elif isinstance(obj, (list, tuple)):
        out.append("[")
        for i, item in enumerate(obj):
            if i:
                out.append(",")
            _write(item, out)
        out.append("]")
    elif isinstance(obj, dict):
        for key in obj:
            if not isinstance(key, str):
                raise TypeError("JCS 객체 키는 문자열이어야 한다")
        out.append("{")
        for i, key in enumerate(sorted(obj, key=_utf16_key)):
            if i:
                out.append(",")
            out.append(json.dumps(key, ensure_ascii=False))
            out.append(":")
            _write(obj[key], out)
        out.append("}")
    else:
        raise TypeError(f"JCS로 직렬화할 수 없는 값: {type(obj).__name__}")


def canonical_json(obj: Any) -> bytes:
    out: list[str] = []
    _write(obj, out)
    return "".join(out).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_obj(obj: Any) -> str:
    return sha256_hex(canonical_json(obj))


def hash_text(text: str) -> str:
    return sha256_hex(text.encode("utf-8"))


def hmac_hex(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def derive_key(master: bytes, label: str) -> bytes:
    """용도별 키 분리. 한 마스터 키에서 용도마다 다른 HMAC 하위 키를 만든다."""
    return hmac.new(master, ("n2sf-gateway/" + label).encode("utf-8"), hashlib.sha256).digest()


def salted_digest(salt_hex: str, data: bytes) -> str:
    """SHA-256(salt || data). 짧은 본문을 해시로 추측하지 못하게 기관 키 기반 salt를 섞는다."""
    return sha256_hex(bytes.fromhex(salt_hex) + data)
