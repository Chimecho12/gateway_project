"""dlp-svc 호출(IDlpClient, IF-API-04).

core 는 이 경계로만 dlp-svc 를 부른다. 서비스 쪽 모듈(backend.dlp)을 가져오지 않는다(NFR-MAI-06).
응답이 없거나, 시간이 넘거나, 형식이 틀리면 DlpUnavailable -> B-ERR(실패 시 차단, NFR-AVL-02, DL01).
"""
from __future__ import annotations

from typing import Protocol

import httpx

from backend.common import http as safe_http
from backend.common.schema import errors as schema_errors

JUDGE_PATH = "/v1/dlp/judge"


class DlpUnavailable(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason  # unreachable | timeout | status | format


class DlpClient(Protocol):
    def judge(self, request: dict) -> dict: ...


def check_response(request: dict, response: object) -> dict:
    if not isinstance(response, dict) or schema_errors("dlp_response", response):
        raise DlpUnavailable("format")
    if response["request_ref"] != request["request_ref"] or response["scope_version"] != request["scope_version"]:
        raise DlpUnavailable("format")
    if {c["cid"] for c in response["components"]} != {c["cid"] for c in request["components"]}:
        raise DlpUnavailable("format")
    return response


class DlpHttpClient:
    def __init__(self, base_url: str, timeout_ms: int = 2000) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout_ms / 1000
        self._client = httpx.Client(timeout=self.timeout)

    def judge(self, request: dict) -> dict:
        try:
            r = safe_http.request(self._client, "POST", self.base_url + JUDGE_PATH, json=request)
        except httpx.TimeoutException as exc:
            raise DlpUnavailable("timeout") from exc
        except httpx.HTTPError as exc:
            raise DlpUnavailable("unreachable") from exc
        except safe_http.UnsafeResponse as exc:
            raise DlpUnavailable("format") from exc
        if r.status_code != 200:
            raise DlpUnavailable("status")
        try:
            body = r.json()
        except ValueError as exc:
            raise DlpUnavailable("format") from exc
        return check_response(request, body)


class InProcessDlpClient:
    """시험용: 같은 프로세스의 판정 함수를 부른다(testkit 이 backend.dlp 를 엮어 넘긴다)."""

    def __init__(self, judge_fn) -> None:
        self._judge = judge_fn

    def judge(self, request: dict) -> dict:
        try:
            body = self._judge(request)
        except Exception as exc:
            raise DlpUnavailable("status") from exc
        return check_response(request, body)
