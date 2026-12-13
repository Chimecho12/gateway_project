"""등급 결합기(GradeCombiner).

게이트웨이가 읽어 보낸 라벨(카탈로그·등록부·응답 원장·작성자 선언)과 엔진 근거로
구성요소 등급과 요청 등급을 정한다. 등급 결정은 dlp-svc 의 이 모듈에서만 한다(FR-CHK-02).

규칙
  R1 요청 등급 = max(구성요소 등급, 세션 하한, 요청 표지)
  R2 내용은 있으나 유효한 라벨이 없는 자유 입력은 S(DEFAULT_GRADE)
  표지 규칙: 실효 등급 = max(클라이언트 표지, 결정 등급). 표지가 낮으면 LABEL_BELOW
  지문 규칙: 등록 S·C 문구 일치는 결정 등급을 올린다(FINGERPRINT_RAISED)
  근거 규칙: 결정 규칙 근거는 등급을 올린다(RULE_RAISED). 표지보다 높으면 RULE_ABOVE_LABEL,
            등록부 자료면 REGISTRY_RECLASSIFY(등록부 재분류 요청)
  보류 규칙: 라벨을 읽지 못한 구성요소(available=false)가 있으면 UNLABELED
"""
from __future__ import annotations

from dataclasses import dataclass, field

from backend.common.grade import UNRESOLVED_DEFAULT, Grade, highest

LABEL_KINDS = {"slot": "slot_type", "document": "registry", "rag_chunk": "registry", "history": "ledger"}


@dataclass(frozen=True)
class JudgeComponent:
    cid: str
    kind: str
    target: str
    texts: tuple[str, ...]
    available: bool
    label_source: str
    label_grade: Grade | None
    sig_ok: bool
    claimed: Grade
    doc_id: str | None = None
    notes: tuple[str, ...] = ()

    @classmethod
    def from_request(cls, raw: dict) -> "JudgeComponent":
        label = raw["label"]
        return cls(
            cid=raw["cid"],
            kind=raw["kind"],
            target=raw["target"],
            texts=tuple(raw["texts"]),
            available=raw["available"],
            label_source=label["source"],
            label_grade=Grade.parse(label["grade"]) if label["grade"] else None,
            sig_ok=label["sig_ok"],
            claimed=Grade.parse(raw["claimed_grade"]),
            doc_id=raw.get("doc_id"),
            notes=tuple(raw.get("notes", [])),
        )


@dataclass
class CombinedComponent:
    comp: JudgeComponent
    determined: Grade | None
    grade: Grade | None
    basis_kind: str
    flags: list[str] = field(default_factory=list)
    rule_ids: list[str] = field(default_factory=list)

    def flag(self, name: str) -> None:
        if name not in self.flags:
            self.flags.append(name)


class GradeCombiner:
    @staticmethod
    def label(comp: JudgeComponent) -> CombinedComponent:
        """라벨만으로 정한 결정 등급(근거 적용 전)."""
        if not comp.available:
            return CombinedComponent(comp, None, None, "unlabeled")
        if comp.kind == "free_text":
            if comp.label_source == "author" and comp.sig_ok and comp.label_grade is not None:
                cc = CombinedComponent(comp, comp.label_grade, comp.label_grade, "author")
            else:
                cc = CombinedComponent(comp, UNRESOLVED_DEFAULT, UNRESOLVED_DEFAULT, "unresolved")
                cc.flag("DEFAULT_GRADE")
        elif comp.label_source == LABEL_KINDS.get(comp.kind) and comp.sig_ok and comp.label_grade is not None:
            cc = CombinedComponent(comp, comp.label_grade, comp.label_grade, comp.label_source)
        else:
            return CombinedComponent(comp, None, None, "unlabeled")
        if "OTHER_SESSION" in comp.notes:
            cc.flag("OTHER_SESSION")
        return cc

    @staticmethod
    def raise_by_fingerprint(cc: CombinedComponent, top: Grade, doc_ids: list[str], upgrades: list[dict]) -> None:
        if cc.determined is not None and top > cc.determined:
            upgrades.append({"cid": cc.comp.cid, "from": str(cc.determined), "to": str(top), "doc_ids": doc_ids})
            cc.determined = top
            cc.flag("FINGERPRINT_RAISED")
            cc.rule_ids.append("REG-FP")

    @staticmethod
    def finish_label(cc: CombinedComponent) -> None:
        """표지 규칙: 실효 등급 = max(표지, 결정 등급)."""
        if cc.determined is None:
            return
        cc.grade = max(cc.comp.claimed, cc.determined)
        if cc.comp.claimed < cc.determined:
            cc.flag("LABEL_BELOW")

    @staticmethod
    def apply_floor(cc: CombinedComponent, floor: Grade | None) -> None:
        if floor is None or cc.grade is None or floor <= cc.grade:
            return
        cc.flag("RULE_RAISED")
        if floor > cc.comp.claimed:
            cc.flag("RULE_ABOVE_LABEL")
        if cc.basis_kind == "registry":
            cc.flag("REGISTRY_RECLASSIFY")
        cc.grade = floor

    @staticmethod
    def request_grade(components: list[CombinedComponent], session_floor: Grade, claimed: Grade) -> Grade:
        grades = [c.grade for c in components if c.grade is not None] + [session_floor, Grade.O]
        return max(highest(grades), claimed)
