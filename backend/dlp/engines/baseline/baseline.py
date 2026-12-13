"""등급 근거 기준집(Grade Evidence Baseline) 컴파일·서명·적재.

기준집은 '등급이 확실하게 판명된 근거'에서 만든 규칙 모음이다.
규칙이 등급을 올리는 결정 규칙(DECISIVE)이 되려면 승격 시험을 통과해야 한다.
  1. O 확정 코퍼스(등록부 O 자료 + 공표 자료)에서 일치 0건
  2. 자기 양성 표본(합성 S·C 예시)을 모두 탐지
통과하지 못한 규칙, 또는 처음부터 경보용으로 정의한 규칙은 경보 규칙(ADVISORY)으로 둔다.
시험 결과는 기준집에 함께 기록되어 N2SF 5단계(적절성 평가)의 증적이 된다.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from backend.common.canonical import hash_obj, hash_text
from backend.common.signing import KeyRing, SigningKey, sign_object, strip_signature, verify_object

from .rules import ADVISORY, DECISIVE, RuleSpec, find_hits

SOURCE_PATH = Path(__file__).parent / "data" / "baseline_source.json"


class BaselineError(Exception):
    """기준집 적재 실패(서명 불일치). 게이트웨이는 기동하지 않는다."""


@dataclass(frozen=True)
class Promotion:
    open_corpus_hits: int
    positives_detected: int
    positives_total: int


@dataclass(frozen=True)
class CompiledRule:
    spec: RuleSpec
    strength: str
    promotion: Promotion


@dataclass(frozen=True)
class Baseline:
    version: str
    rules: tuple[CompiledRule, ...]
    open_corpus_hash: str
    baseline_hash: str

    def decisive(self) -> list[CompiledRule]:
        return [r for r in self.rules if r.strength == DECISIVE]

    def advisory(self) -> list[CompiledRule]:
        return [r for r in self.rules if r.strength == ADVISORY]

    def get(self, rule_id: str) -> CompiledRule | None:
        return next((r for r in self.rules if r.spec.rule_id == rule_id), None)


def load_source(path: Path = SOURCE_PATH) -> list[RuleSpec]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    return [RuleSpec.from_dict(r) for r in raw["rules"]]


def _promote(spec: RuleSpec, open_corpus: list[str]) -> CompiledRule:
    open_hits = sum(len(find_hits(spec, text)) for text in open_corpus)
    detected = sum(1 for p in spec.positives if find_hits(spec, p))
    promo = Promotion(open_hits, detected, len(spec.positives))
    eligible = spec.target_strength == DECISIVE and open_hits == 0 and promo.positives_total > 0 and detected == promo.positives_total
    return CompiledRule(spec, DECISIVE if eligible else ADVISORY, promo)


def _document(version: str, rules: list[CompiledRule], corpus_hash: str) -> dict:
    return {
        "baseline_version": version,
        "open_corpus_hash": corpus_hash,
        "rules": [
            {
                "spec": r.spec.to_dict(),
                "strength": r.strength,
                "promotion": {
                    "open_corpus_hits": r.promotion.open_corpus_hits,
                    "positives_detected": r.promotion.positives_detected,
                    "positives_total": r.promotion.positives_total,
                },
            }
            for r in rules
        ],
    }


def compile_baseline(specs: list[RuleSpec], open_corpus: list[str], version: str, signer: SigningKey) -> dict:
    """규칙 원본과 O 확정 코퍼스로 기준집을 만들고 서명한 문서를 돌려준다."""
    corpus_hash = hash_obj(sorted(hash_text(t) for t in open_corpus))
    compiled = [_promote(s, open_corpus) for s in specs]
    return sign_object(signer, _document(version, compiled, corpus_hash))


def load_baseline(signed_doc: dict, ring: KeyRing) -> Baseline:
    if not verify_object(ring, signed_doc):
        raise BaselineError("기준집 서명 불일치")
    rules = []
    for item in signed_doc["rules"]:
        spec = RuleSpec.from_dict(item["spec"])
        p = item["promotion"]
        rules.append(CompiledRule(spec, item["strength"], Promotion(p["open_corpus_hits"], p["positives_detected"], p["positives_total"])))
    return Baseline(
        version=signed_doc["baseline_version"],
        rules=tuple(rules),
        open_corpus_hash=signed_doc["open_corpus_hash"],
        baseline_hash=hash_obj(strip_signature(signed_doc)),
    )
