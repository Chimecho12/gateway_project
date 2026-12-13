"""정적 규칙 정의와 일치 판정.

규칙 하나는 '이런 형식이 있으면 최소 이 등급이다'와 그 법적 연결 사슬을 담는다.
판정은 정규식 + 검증기 + 문맥 조건(근처 단어)만으로 이루어지며, 같은 입력은 항상 같은 결과를 낸다.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from backend.common.grade import Grade

from .validators import VALIDATORS

DECISIVE = "DECISIVE"  # 승격 시험 통과: 등급을 올린다
ADVISORY = "ADVISORY"  # 미승격 또는 법적 확정성 부족: 보류만 일으킨다

TIER_LAW = "LAW"          # 법령 정의로 확정되는 형식(고유식별정보 등)
TIER_MARKING = "MARKING"  # 공식 표지(보안 표시, 공개 구분 표시)
TIER_AGENCY = "AGENCY"    # 기관 비공개 대상정보 세부기준에서 만든 규칙


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    title: str
    tier: str
    target_strength: str
    pattern: str
    legal_chain: tuple[str, ...]
    grade: Grade | None = None
    grade_by_ho: bool = False  # 정규식 그룹 'ho'(정보공개법 제9조제1항 호)로 등급 결정
    validator: str = "none"
    context_terms: tuple[str, ...] = ()
    context_window: int = 20
    multiline: bool = False
    positives: tuple[str, ...] = ()
    note: str = ""
    _compiled: re.Pattern = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        flags = re.MULTILINE if self.multiline else 0
        object.__setattr__(self, "_compiled", re.compile(self.pattern, flags))
        if self.validator not in VALIDATORS:
            raise ValueError(f"알 수 없는 검증기: {self.validator}")
        if self.grade is None and not self.grade_by_ho:
            raise ValueError(f"등급 미지정 규칙: {self.rule_id}")

    @classmethod
    def from_dict(cls, raw: dict) -> "RuleSpec":
        return cls(
            rule_id=raw["rule_id"],
            title=raw["title"],
            tier=raw["tier"],
            target_strength=raw["target_strength"],
            pattern=raw["pattern"],
            legal_chain=tuple(raw["legal_chain"]),
            grade=Grade.parse(raw["grade"]) if raw.get("grade") else None,
            grade_by_ho=bool(raw.get("grade_by_ho", False)),
            validator=raw.get("validator", "none"),
            context_terms=tuple(raw.get("context_terms", [])),
            context_window=int(raw.get("context_window", 20)),
            multiline=bool(raw.get("multiline", False)),
            positives=tuple(raw.get("positives", [])),
            note=raw.get("note", ""),
        )

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "tier": self.tier,
            "target_strength": self.target_strength,
            "pattern": self.pattern,
            "legal_chain": list(self.legal_chain),
            "grade": str(self.grade) if self.grade else None,
            "grade_by_ho": self.grade_by_ho,
            "validator": self.validator,
            "context_terms": list(self.context_terms),
            "context_window": self.context_window,
            "multiline": self.multiline,
            "positives": list(self.positives),
            "note": self.note,
        }


@dataclass(frozen=True)
class RuleHit:
    rule_id: str
    grade: Grade
    start: int
    end: int
    matched: str  # 감사 기록에는 남기지 않는다(엔진이 HMAC으로 바꾼다)
    ho: int | None


def grade_for_ho(ho: int) -> Grade:
    """기본지침 제2조: 정보공개법 제9조제1항 1~4호는 기밀등급, 5~8호는 민감등급."""
    return Grade.C if ho <= 4 else Grade.S


def find_hits(spec: RuleSpec, text: str) -> list[RuleHit]:
    hits: list[RuleHit] = []
    validator = VALIDATORS[spec.validator]
    for m in spec._compiled.finditer(text):
        matched = m.group(0)
        if not validator(matched):
            continue
        if spec.context_terms:
            lo, hi = max(0, m.start() - spec.context_window), min(len(text), m.end() + spec.context_window)
            window = text[lo:hi]
            if not any(term in window for term in spec.context_terms):
                continue
        ho = None
        if spec.grade_by_ho:
            ho = int(m.group("ho"))
            grade = grade_for_ho(ho)
        else:
            assert spec.grade is not None
            grade = spec.grade
        hits.append(RuleHit(spec.rule_id, grade, m.start(), m.end(), matched, ho))
    return hits
