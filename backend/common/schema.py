"""backend/common/schemas 의 JSON Schema 적재·검증.

이름 → 파일 → 스키마 버전($id 끝자리)을 한 곳에서 관리한다. 모든 서비스가 같은 검증기를 쓴다.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from jsonschema import Draft202012Validator

SCHEMA_DIR = Path(__file__).parent / "schemas"

FILES = {
    "manifest": "manifest.schema.json",
    "dlp_request": "dlp_judge_request.schema.json",  # DR-SCH-02
    "dlp_response": "dlp_judge_response.schema.json",  # DR-SCH-02
    "internal_certificate": "internal_certificate.schema.json",  # DR-SCH-03
    "external_certificate": "external_certificate.schema.json",
    "node_evidence": "node_evidence.schema.json",  # DR-SCH-05
    "telemetry_event": "telemetry_event.schema.json",  # DR-SCH-07
    "emitter_stats": "emitter_stats.schema.json",
    "policy_bundle": "policy_bundle.schema.json",  # DR-SCH-08
    "dlp_scope": "dlp_scope.schema.json",  # DR-SCH-09
    "verdict_codes": "verdict_codes.schema.json",  # DR-SCH-10
    "verdict_record": "verdict_record.schema.json",  # FR-LOG-06
    "evidence_export": "evidence_export.schema.json",  # FR-LOG-07
    "admin_audit_row": "admin_audit_row.schema.json",  # FR-LOG-08, GOV-PRV-02
    "policy_approval": "policy_approval.schema.json",  # GOV-POL-01, INV-POL-01
    "policy_draft": "policy_draft.schema.json",  # FR-OPS-03, GOV-POL-02
    "terminal_report": "terminal_report.schema.json",  # IF-API-02, FR-ICN-02
    "terminal_record": "terminal_record.schema.json",  # FR-ICN-01·02 단말 상태 등록부
    "terminal_policy": "terminal_policy.schema.json",  # FR-OPS-05 서명 단말 정책
    "terminal_approval": "terminal_approval.schema.json",  # FR-OPS-05, GOV-POL-01 단말 제어 승인서
    "terminal_draft": "terminal_draft.schema.json",  # FR-OPS-05 단말 제어 초안 요약
    "node_gen": "node_gen.schema.json",  # IF-DP-09 노드 생성 메타데이터
    "dp_registry": "dp_registry.schema.json",  # IF-DP-01 DeepProve 등록 항목
    "audit_bundle": "audit_bundle.schema.json",  # IF-DP-02 감사 묶음
    "audit_result": "audit_result.schema.json",  # IF-DP-08 감사 결과
    "audit_attachment": "audit_attachment.schema.json",  # FR-LOG-09 판정 기록 감사 첨부
}


class SchemaError(ValueError):
    """스키마 위반. 메시지에는 위치와 검증 키워드만 담고 값은 담지 않는다."""


@lru_cache(maxsize=None)
def schema(name: str) -> dict:
    doc = json.loads((SCHEMA_DIR / FILES[name]).read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(doc)
    return doc


@lru_cache(maxsize=None)
def validator(name: str) -> Draft202012Validator:
    return Draft202012Validator(schema(name))


def version(name: str) -> str:
    """$id 의 마지막 칸(예: urn:n2sf:dlp:judge-request:1.1 -> 1.1)."""
    return schema(name)["$id"].rsplit(":", 1)[1]


def errors(name: str, obj: object) -> list[str]:
    found = sorted(validator(name).iter_errors(obj), key=lambda e: list(e.absolute_path))
    return [f"{'/'.join(str(p) for p in e.absolute_path) or '(최상위)'}: {e.validator}" for e in found]


def check(name: str, obj: object) -> None:
    found = errors(name, obj)
    if found:
        raise SchemaError(f"{name} 스키마 위반: {found[0]}")


def versions() -> dict[str, str]:
    return {name: version(name) for name in FILES}
