"""dlp-svc 판정기(POST /v1/dlp/judge 의 본체, DR-SCH-02 contract 1.1).

입력: 게이트웨이가 재조립한 구성요소 본문과 게이트웨이가 읽은 라벨, 목적지 상한.
출력: PASS·HOLD·BLOCK 판정과 사유, 구성요소별 등급·표시(flags)·규칙 ID, 근거 해시.
판정만 하고 본문을 바꾸거나 돌려주지 않는다. 일치한 원문·탐지된 값은 응답에 넣지 않는다.

판정 순서(기존 구축 동작과 같다)
  1 라벨 결합(GradeCombiner)과 등록 문구 지문
  2 라벨을 읽지 못한 구성요소가 있으면 HOLD(UNLABELED). 근거 엔진은 돌리지 않는다.
  3 기준집 결정 규칙으로 등급 상향, 요청 등급 계산
  4 요청 등급 > 목적지 상한 이면 BLOCK(GRADE_OVER_CEILING)
  5 아니면 경보 등급 > 상한 이면 ADVISORY(보류), 위험 요청이면 RISK(차단)
"""
from __future__ import annotations

import time
from dataclasses import dataclass

from backend.common.canonical import canonical_json, hmac_hex
from backend.common.grade import Grade
from backend.common.schema import check as schema_check, version as schema_version

from .combiner import CombinedComponent, GradeCombiner, JudgeComponent
from .engines.baseline.baseline import Baseline
from .engines.baseline.engine import EvidenceEngine
from .engines.baseline.fingerprint import SentenceIndex
from .engines.risk.engine import InspectionEngine
from .scope import Scope

CONTRACT_VERSION = "1.1"
ENGINE_NAME = "n2sf-dlp"
REG_FP_RULE = {
    "title": "등록 S·C 자료 문구 일치",
    "tier": "REGISTRY",
    "item": "REG_FP",
    "legal_chain": ["등급 등록부", "국가 사이버보안 기본지침 제2조 민감등급 업무정보 다목(주요 내용 문장·문구)"],
}
RISK_TITLES = {
    "RSK-IGNORE-KO": "이전 지시 무시 요구",
    "RSK-IGNORE-EN": "이전 지시 무시 요구(영문)",
    "RSK-SYSPROMPT": "시스템 프롬프트 출력 요구",
    "RSK-EXFIL": "외부 전송 유도",
}


class JudgeInputError(ValueError):
    """요청 형식 오류 또는 범위표 판 불일치. dlp-svc 는 400 으로 답하고 게이트웨이는 B-ERR 로 막는다."""


@dataclass
class _Ctx:
    scope: Scope
    defaults: set[str]

    def apply(self, rule_id: str, target: str) -> str:
        cell = self.scope.cell_for_rule(rule_id, target)
        if cell is None:
            return "decisive"  # 범위표에 없는 규칙은 기존 동작(결정)대로 둔다
        if cell.status == "default" and cell.apply != "off":
            self.defaults.add(cell.key)
        return cell.apply


class DlpJudge:
    def __init__(
        self,
        *,
        baseline: Baseline,
        fingerprint: SentenceIndex,
        evidence: EvidenceEngine,
        risk: InspectionEngine,
        scope: Scope,
        findings_key: bytes,
        presidio=None,
    ) -> None:
        self.baseline = baseline
        self.fingerprint = fingerprint
        self.evidence = evidence
        self.risk = risk
        self.scope = scope
        self._key = findings_key
        self.presidio = presidio
        self.engines = {
            "engine_id": f"{ENGINE_NAME}/{CONTRACT_VERSION}/{baseline.version}/{baseline.baseline_hash[:12]}",
            "baseline": baseline.version,
            "fingerprint": f"shingle-{fingerprint.shingle_len}",
            "risk": "+".join(risk.engine_names) or "none",
            "presidio": presidio.version if presidio is not None else "absent",
        }

    @property
    def engine_id(self) -> str:
        return self.engines["engine_id"]

    def judge(self, request: dict) -> dict:
        started = time.perf_counter()
        try:
            schema_check("dlp_request", request)
        except ValueError as exc:
            raise JudgeInputError(str(exc)) from exc
        if request["scope_version"] != self.scope.version:
            raise JudgeInputError("scope_version 불일치")
        ctx = _Ctx(self.scope, set())
        ceiling = Grade.parse(request["destination"]["grade_ceiling"])
        comps = [JudgeComponent.from_request(c) for c in request["components"]]

        combined, upgrades, findings, rules, span_digests = [], [], [], {}, []
        for comp in comps:
            cc = GradeCombiner.label(comp)
            if comp.available and comp.target in ("free_text", "slot"):
                self._fingerprint(cc, ctx, upgrades, findings, rules)
            GradeCombiner.finish_label(cc)
            combined.append(cc)

        reasons: list[str] = []
        unlabeled = any(cc.basis_kind == "unlabeled" for cc in combined)
        evidence = risk = None
        if unlabeled:
            reasons.append("UNLABELED")
        else:
            scannable = [c for c in comps if c.available]
            evidence = self.evidence.evaluate(scannable, ctx.apply)
            for item in evidence.items:
                strength = "decisive" if item.strength == "DECISIVE" else "advisory"
                findings.append({"cid": item.cid, "rule_id": item.rule_id, "strength": strength, "grade": str(item.grade), "ho": item.ho})
                rules[item.rule_id] = {"title": item.title, "tier": item.tier, "item": self.scope.item_of(item.rule_id) or "-", "legal_chain": list(item.legal_chain)}
                span_digests.append(["baseline", item.rule_id, item.cid, item.span_digest])
            self._presidio(scannable, ctx, evidence, findings, rules, span_digests)
            for cc in combined:
                GradeCombiner.apply_floor(cc, evidence.decisive_floor.get(cc.comp.cid))
                cc.rule_ids.extend(sorted({i.rule_id for i in evidence.items if i.cid == cc.comp.cid} - set(cc.rule_ids)))

        aggregate = GradeCombiner.request_grade(combined, Grade.parse(request["session_floor"]), Grade.parse(request["claimed_grade"]))
        if not unlabeled:
            if aggregate > ceiling:
                reasons.append("GRADE_OVER_CEILING")
            else:
                assert evidence is not None
                if any(g > ceiling for g in evidence.advisory_floor.values()):
                    reasons.append("ADVISORY")
                risk = self.risk.run([c for c in comps if c.available], ctx.apply)
                for f in risk.findings:
                    findings.append({"cid": f.cid, "rule_id": f.rule_id, "strength": "block", "grade": None, "ho": None})
                    rules[f.rule_id] = {"title": RISK_TITLES.get(f.rule_id, f.rule_id), "tier": "RISK", "item": "RISK", "legal_chain": ["IF-14 위험 요청 검사"]}
                    span_digests.append([f.inspector, f.rule_id, f.cid, f.span_digest])
                    for cc in combined:
                        if cc.comp.cid == f.cid and f.rule_id not in cc.rule_ids:
                            cc.rule_ids.append(f.rule_id)
                if risk.codes and "B-RSK" in risk.codes:
                    reasons.append("RISK")

        verdict = "BLOCK" if {"GRADE_OVER_CEILING", "RISK"} & set(reasons) else "HOLD" if reasons else "PASS"
        response = {
            "contract_version": CONTRACT_VERSION,
            "request_ref": request["request_ref"],
            "verdict": verdict,
            "reason": reasons[0] if reasons else "NONE",
            "reasons": reasons,
            "aggregate_grade": str(aggregate),
            "components": [self._component_out(cc) for cc in combined],
            "findings": findings,
            "rules": rules,
            "upgrades": upgrades,
            "findings_digest": hmac_hex(self._key, canonical_json(sorted(span_digests))),
            "defaults_used": sorted(ctx.defaults),
            "scope_version": self.scope.version,
            "engines": dict(self.engines),
            "latency_ms": round((time.perf_counter() - started) * 1000, 3),
        }
        schema_check("dlp_response", response)
        return response

    def _fingerprint(self, cc: CombinedComponent, ctx: _Ctx, upgrades: list, findings: list, rules: dict) -> None:
        if cc.determined is None or ctx.apply("REG-FP", cc.comp.target) != "decisive":
            return
        matches = [m for text in cc.comp.texts for m in self.fingerprint.match(text)]
        if not matches:
            return
        top = max(m.grade for m in matches)
        doc_ids = sorted({m.doc_id for m in matches})
        before = len(upgrades)
        GradeCombiner.raise_by_fingerprint(cc, top, doc_ids, upgrades)
        if len(upgrades) > before:
            findings.append({"cid": cc.comp.cid, "rule_id": "REG-FP", "strength": "decisive", "grade": str(top), "ho": None})
            rules["REG-FP"] = {**REG_FP_RULE, "legal_chain": [f"등급 등록부 {', '.join(doc_ids)}", REG_FP_RULE["legal_chain"][1]]}

    def _presidio(self, comps: list[JudgeComponent], ctx: _Ctx, evidence, findings: list, rules: dict, span_digests: list) -> None:
        if self.presidio is None:
            return
        from .engines.presidio.adapter import LEGAL_CHAIN, RULE_TITLES

        for comp in comps:
            for text in comp.texts:
                for hit in self.presidio.scan(text):
                    strength = EvidenceEngine.strength_for("ADVISORY", ctx.apply(hit.rule_id, comp.target), comp.kind)
                    if strength is None:
                        continue
                    findings.append({"cid": comp.cid, "rule_id": hit.rule_id, "strength": "advisory", "grade": str(hit.grade), "ho": None})
                    rules[hit.rule_id] = {"title": RULE_TITLES[hit.rule_id], "tier": "PRESIDIO", "item": "PII", "legal_chain": list(LEGAL_CHAIN)}
                    span_digests.append(["presidio", hit.rule_id, comp.cid, hit.span_digest])
                    evidence.advisory_floor[comp.cid] = max(evidence.advisory_floor.get(comp.cid, Grade.O), hit.grade)

    @staticmethod
    def _component_out(cc: CombinedComponent) -> dict:
        return {
            "cid": cc.comp.cid,
            "grade": str(cc.grade) if cc.grade is not None else None,
            "label_grade": str(cc.comp.label_grade) if cc.comp.label_grade is not None else None,
            "claimed_grade": str(cc.comp.claimed),
            "basis_kind": cc.basis_kind,
            "flags": list(cc.flags),
            "rule_ids": list(cc.rule_ids),
        }

    def health(self) -> dict:
        return {"scope_version": self.scope.version, "scope_counts": self.scope.counts(), "engines": self.engines, "contract_version": schema_version("dlp_request")}
