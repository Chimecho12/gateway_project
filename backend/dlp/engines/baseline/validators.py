"""정적 검증기.

정규식 일치 뒤에 형식의 실재성을 확인해 오탐을 줄인다. 모두 결정적이며 외부 호출이 없다.
"""
from __future__ import annotations

import datetime
import re
from typing import Callable

_DIGITS = re.compile(r"\D")


def _valid_birth(yymmdd: str, century: int) -> bool:
    try:
        datetime.date(century + int(yymmdd[:2]), int(yymmdd[2:4]), int(yymmdd[4:6]))
        return True
    except ValueError:
        return False


def _id13(value: str, century_by_code: dict[str, int]) -> bool:
    digits = _DIGITS.sub("", value)
    if len(digits) != 13:
        return False
    century = century_by_code.get(digits[6])
    return century is not None and _valid_birth(digits[:6], century)


def resident_number(value: str) -> bool:
    """주민등록번호 형식: 생년월일 실재 + 성별·세기 자리 1~4."""
    return _id13(value, {"1": 1900, "2": 1900, "3": 2000, "4": 2000})


def foreigner_number(value: str) -> bool:
    """외국인등록번호 형식: 생년월일 실재 + 성별·세기 자리 5~8."""
    return _id13(value, {"5": 1900, "6": 1900, "7": 2000, "8": 2000})


def luhn(value: str) -> bool:
    digits = _DIGITS.sub("", value)
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def always(value: str) -> bool:
    return True


VALIDATORS: dict[str, Callable[[str], bool]] = {
    "resident_number": resident_number,
    "foreigner_number": foreigner_number,
    "luhn": luhn,
    "none": always,
}
