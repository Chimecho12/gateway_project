"""검사 계층 공통 인터페이스.

U+SASE의 생성형 AI 대응(프롬프트·데이터 분석으로 위험 요청 차단, 개인정보·중요정보 외부 전송 방지)을
게이트웨이 안의 검사 계층으로 옮긴 것이다. 원칙은 두 가지다.
1. 검사 결과는 등급을 바꾸지 않는다(R3). 위험 요청은 차단, 개인정보·민감 표현은 보류만 일으킨다.
2. 감사 기록에는 일치한 원문이 아니라 기관 키 HMAC 값만 남긴다.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Protocol

from backend.common.canonical import hmac_hex

PII = "PII"
SENSITIVE = "SENSITIVE"
RISKY = "RISKY"


@dataclass(frozen=True)
class Finding:
    inspector: str
    rule_id: str
    category: str
    cid: str
    span_digest: str


class Inspector(Protocol):
    name: str
    category: str

    def inspect(self, cid: str, text: str, key: bytes) -> list[Finding]:
        ...


@dataclass(frozen=True)
class Rule:
    rule_id: str
    pattern: re.Pattern


class RegexInspector:
    """정규식 규칙 묶음 검사기. 규칙만 바꿔 개인정보·민감 표현·위험 요청 검사기를 만든다."""

    def __init__(self, name: str, category: str, rules: list[Rule]) -> None:
        self.name = name
        self.category = category
        self._rules = rules

    def inspect(self, cid: str, text: str, key: bytes) -> list[Finding]:
        findings: list[Finding] = []
        for rule in self._rules:
            for m in rule.pattern.finditer(text):
                findings.append(Finding(self.name, rule.rule_id, self.category, cid, hmac_hex(key, m.group(0).encode("utf-8"))))
        return findings
