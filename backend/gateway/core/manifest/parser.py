"""요청 본문의 엄격 파싱과 스키마 검증.

CDS 콘텐츠 기반 공격 방어의 '변환·검증'에 해당한다.
- 크기·중복 키·NaN 거부(파서 자체에 대한 공격 방어)
- OpenAI 호환 필드 중 허용 목록만 받는다(tools, stream 등은 거부)
- 매니페스트는 JSON 스키마로 구조와 필드 값을 검증한다
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from jsonschema import Draft202012Validator

from backend.common import schema as schemas
from backend.common.canonical import hash_obj
from backend.common.model_choice import EXTERNAL_MODELS

MAX_BODY_BYTES = 256 * 1024
ALLOWED_TOP_FIELDS = {"model", "messages", "temperature", "max_tokens", "n2sf_manifest", "external_model"}
ALLOWED_ROLES = {"system", "user", "assistant"}


class SchemaViolation(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class ParsedRequest:
    model: str
    client_messages: list[dict]
    params: dict
    manifest: dict
    manifest_hash: str


def _validator() -> Draft202012Validator:
    return schemas.validator("manifest")


def reason_category(reason: str) -> str:
    """기록용 사유. 콜론 뒤(필드 이름·값이 섞일 수 있는 부분)는 버린다."""
    return reason.split(":", 1)[0].strip()


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise SchemaViolation(f"중복 키: {key}")
        result[key] = value
    return result


def _reject_constant(name: str) -> Any:
    raise SchemaViolation(f"허용되지 않는 수 표현: {name}")


def load_json_strict(raw: bytes) -> dict:
    if len(raw) > MAX_BODY_BYTES:
        raise SchemaViolation("본문 크기 초과")
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicates, parse_constant=_reject_constant)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SchemaViolation(f"JSON 형식 오류: {exc}") from exc
    if not isinstance(obj, dict):
        raise SchemaViolation("최상위는 객체여야 한다")
    return obj


def _check_messages(messages: Any) -> list[dict]:
    if not isinstance(messages, list) or not messages:
        raise SchemaViolation("messages는 비어 있지 않은 배열이어야 한다")
    for m in messages:
        if not isinstance(m, dict) or set(m.keys()) != {"role", "content"}:
            raise SchemaViolation("messages 항목은 role과 content만 가질 수 있다")
        if m["role"] not in ALLOWED_ROLES or not isinstance(m["content"], str):
            raise SchemaViolation("messages 항목의 role 또는 content 형식 오류")
    return messages


def parse_request(body: dict | bytes) -> ParsedRequest:
    obj = load_json_strict(body) if isinstance(body, (bytes, bytearray)) else body
    extra = set(obj.keys()) - ALLOWED_TOP_FIELDS
    if extra:
        raise SchemaViolation(f"허용되지 않은 필드: {sorted(extra)}")
    model = obj.get("model")
    if not isinstance(model, str) or not model:
        raise SchemaViolation("model 누락")
    messages = _check_messages(obj.get("messages"))

    params: dict = {}
    if "external_model" in obj:
        if obj["external_model"] not in EXTERNAL_MODELS.values():
            raise SchemaViolation("지원하지 않는 외부 AI 모델")
        params["external_model"] = obj["external_model"]
    if "temperature" in obj:
        t = obj["temperature"]
        if not isinstance(t, (int, float)) or isinstance(t, bool) or not 0 <= t <= 2:
            raise SchemaViolation("temperature 범위 오류")
        params["temperature"] = t
    if "max_tokens" in obj:
        mt = obj["max_tokens"]
        if not isinstance(mt, int) or isinstance(mt, bool) or not 1 <= mt <= 4096:
            raise SchemaViolation("max_tokens 범위 오류")
        params["max_tokens"] = mt

    manifest = obj.get("n2sf_manifest")
    if not isinstance(manifest, dict):
        raise SchemaViolation("n2sf_manifest 누락")
    errors = sorted(_validator().iter_errors(manifest), key=lambda e: list(e.path))
    if errors:
        first = errors[0]
        raise SchemaViolation(f"매니페스트 스키마 위반: {list(first.path)} {first.message}")
    cids = [c["cid"] for c in manifest["components"]]
    if len(cids) != len(set(cids)):
        raise SchemaViolation("중복 cid")
    return ParsedRequest(model, messages, params, manifest, hash_obj(manifest))
