"""화면이 자주 다시 읽는 읽기 API 의 조건부 응답(ETag, If-None-Match). control·pathmon 공용.

시연용으로 관제 화면이 1~3초마다 다시 읽어도, 응답이 바뀌지 않았으면 본문 없이 304 로 끝낸다(전송·화면 다시 그리기를 줄인다).
ETag 는 응답 JSON 의 해시(약한 비교)다. 200 이 아닌 응답에는 붙이지 않는다. 응답 자체는 Cache-Control: no-cache 로
브라우저가 매번 다시 확인하게 한다.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse, Response


def etag_of(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")
    return f'W/"{hashlib.sha256(raw).hexdigest()[:32]}"'


def matches(header: str | None, tag: str) -> bool:
    if not header:
        return False
    if header.strip() == "*":
        return True
    return tag in {t.strip() for t in header.split(",")}


def conditional_json(request: Request, payload: Any, status_code: int = 200) -> Response:
    if status_code != 200:
        return JSONResponse(payload, status_code=status_code)
    tag = etag_of(payload)
    headers = {"ETag": tag, "Cache-Control": "no-cache"}
    if matches(request.headers.get("if-none-match"), tag):
        return Response(status_code=304, headers=headers)
    return JSONResponse(payload, headers=headers)
