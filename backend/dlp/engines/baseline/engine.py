"""등급 근거 엔진(기준집).

구성요소 본문을 기준집과 대조해 '이 내용이 최소 어느 등급인가'의 근거를 만든다.
- 결정 규칙: 범위표 칸이 decisive 인 대상에 적용. 등급을 올릴 수만 있다.
- 경보 규칙: 범위표 칸이 decisive·advisory 인 대상 중 자유 입력과 슬롯에만 적용(분류자 결정 존중).
  목적지 상한을 넘는 경보는 보류(B-HLD)를 일으킨다.
근거에는 일치한 원문 대신 HMAC 값과 법적 연결 사슬을 남긴다.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from backend.common.canonical import hmac_hex
from backend.common.grade import Grade
from typing import Callable, Protocol

from .baseline import Baseline
from .rules import ADVISORY, DECISIVE, find_hits

ADVISORY_KINDS = {"free_text", "slot"}


class Scannable(Protocol):
    cid: str
    kind: str
    target: str
    texts: tuple[str, ...]


# (규칙 ID, 대상) -> 범위표 적용 값(decisive | advisory | block | off)
ApplyFn = Callable[[str, str], str]


@dataclass(frozen=True)
class Evidence:
    rule_id: str
    title: str
    cid: str
    kind: str
    grade: Grade
    strength: str
    tier: str
    legal_chain: tuple[str, ...]
    ho: int | None
    span_digest: str

    def to_record(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "cid": self.cid,
            "grade": str(self.grade),
            "strength": self.strength,
            "tier": self.tier,
            "legal_chain": list(self.legal_chain),
            "ho": self.ho,
            "span_digest": self.span_digest,
        }


@dataclass
class EvidenceResult:
    items: list[Evidence] = field(default_factory=list)
    decisive_floor: dict[str, Grade] = field(default_factory=dict)
    advisory_floor: dict[str, Grade] = field(default_factory=dict)


class EvidenceEngine:
    def __init__(self, baseline: Baseline, key: bytes) -> None:
        self.baseline = baseline
        self._key = key

    @staticmethod
    def strength_for(rule_strength: str, apply: str, kind: str) -> str | None:
        """범위표 적용 값과 승격 결과로 실제 강도를 정한다. None 이면 적용하지 않는다."""
        if apply in ("off", "block"):
            return None
        strength = rule_strength if apply == "decisive" else ADVISORY
        if strength != DECISIVE and kind not in ADVISORY_KINDS:
            return None
        return strength

    def evaluate(self, components: list[Scannable], apply: ApplyFn | None = None) -> EvidenceResult:
        result = EvidenceResult()
        for comp in components:
            for rule in self.baseline.rules:
                cell_apply = apply(rule.spec.rule_id, comp.target) if apply else "decisive"
                strength = self.strength_for(rule.strength, cell_apply, comp.kind)
                if strength is None:
                    continue
                for text in comp.texts:
                    for hit in find_hits(rule.spec, text):
                        ev = Evidence(
                            rule_id=rule.spec.rule_id,
                            title=rule.spec.title,
                            cid=comp.cid,
                            kind=comp.kind,
                            grade=hit.grade,
                            strength=strength,
                            tier=rule.spec.tier,
                            legal_chain=rule.spec.legal_chain,
                            ho=hit.ho,
                            span_digest=hmac_hex(self._key, hit.matched.encode("utf-8")),
                        )
                        result.items.append(ev)
                        floors = result.decisive_floor if strength == DECISIVE else result.advisory_floor
                        floors[comp.cid] = max(floors.get(comp.cid, Grade.O), hit.grade)
        return result
