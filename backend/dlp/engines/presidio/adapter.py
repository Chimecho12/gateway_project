"""Presidio Analyzer 어댑터(선택 의존성, requirements-dlp.txt).

설치돼 있을 때만 쓴다. 없으면 available() 이 False 이고 응답 engines.presidio 는 "absent" 이며,
같은 칸(범위표 PII 행: 연락처·전자우편·카드)은 기준집의 PII-MOBILE·PII-EMAIL·PII-CARD 패턴이 맡는다.
spaCy 모델 없이 동작하도록 NLP 엔진은 NoOpNlpEngine 을 쓰고, 패턴 인식기만 등록한다.
탐지 결과는 경보(advisory) 근거로만 쓰고, 일치한 원문은 HMAC 값으로만 남긴다.
"""
from __future__ import annotations

from dataclasses import dataclass

from backend.common.canonical import hmac_hex
from backend.common.grade import Grade

ENTITY_RULES = {
    "PHONE_NUMBER": "PRESIDIO-PHONE",
    "EMAIL_ADDRESS": "PRESIDIO-EMAIL",
    "CREDIT_CARD": "PRESIDIO-CARD",
}
RULE_TITLES = {
    "PRESIDIO-PHONE": "전화번호(Presidio)",
    "PRESIDIO-EMAIL": "전자우편 주소(Presidio)",
    "PRESIDIO-CARD": "카드번호(Presidio)",
}
LEGAL_CHAIN = ("개인정보 보호법 제2조(개인정보)", "기관 세부기준(민감등급 후보)")
LANGUAGE = "ko"


def version() -> str | None:
    try:
        from importlib.metadata import PackageNotFoundError, version as pkg_version
    except ImportError:  # pragma: no cover
        return None
    try:
        return pkg_version("presidio-analyzer")
    except PackageNotFoundError:
        return None


def available() -> bool:
    return version() is not None


@dataclass(frozen=True)
class PresidioHit:
    rule_id: str
    grade: Grade
    span_digest: str


class PresidioEngine:
    """설치된 Presidio 로 PII 를 찾는다. 만들 때 실패하면 예외를 그대로 올린다(dlp-svc 가 기동하지 않음)."""

    def __init__(self, key: bytes, score_threshold: float = 0.5) -> None:
        from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerRegistry
        from presidio_analyzer.nlp_engine import NoOpNlpEngine

        self._key = key
        self._threshold = score_threshold
        registry = RecognizerRegistry(supported_languages=[LANGUAGE])
        patterns = {
            "PHONE_NUMBER": [Pattern("kr-mobile", r"01[016789]-?[0-9]{3,4}-?[0-9]{4}", 0.6)],
            "EMAIL_ADDRESS": [Pattern("email", r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", 0.6)],
            "CREDIT_CARD": [Pattern("card", r"\b(?:[0-9]{4}[- ]?){3}[0-9]{4}\b", 0.5)],
        }
        for entity, pats in patterns.items():
            registry.add_recognizer(PatternRecognizer(supported_entity=entity, patterns=pats, supported_language=LANGUAGE))
        self._analyzer = AnalyzerEngine(registry=registry, nlp_engine=NoOpNlpEngine(), supported_languages=[LANGUAGE])
        self.version = version() or "unknown"

    def scan(self, text: str) -> list[PresidioHit]:
        hits = []
        for r in self._analyzer.analyze(text=text, language=LANGUAGE, entities=list(ENTITY_RULES)):
            if r.score < self._threshold or r.entity_type not in ENTITY_RULES:
                continue
            matched = text[r.start : r.end]
            hits.append(PresidioHit(ENTITY_RULES[r.entity_type], Grade.S, hmac_hex(self._key, matched.encode("utf-8"))))
        return hits
