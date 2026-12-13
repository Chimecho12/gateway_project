"""서비스 사이 HTTP 호출의 공용 안전장치(모든 외부·내부 HTTP 호출이 이 모듈만 쓴다).

httpx 0.29.0 은 중첩 Content-Encoding 응답의 압축 해제 폭탄(CVE-2026-142228, CVE-2026-142229)에 걸린다.
2026-12-04 에 `pip index versions httpx` 로 다시 확인했을 때도 0.29.0 이 최신이라(고친 안정판 없음) 여기서 막는다.
  - 요청에 Accept-Encoding: identity 를 붙인다.
  - 응답은 압축을 풀지 않는 raw 스트림으로 읽고, Content-Encoding 이 identity 가 아니면 버린다.
  - 읽는 바이트 수에 상한을 둔다(기본 4MiB).
  - 시간 제한을 항상 준다. 리다이렉트는 따르지 않는다.
외부 구간(egress → relay → node), 경계 내부(core → egress·dlp·내부 노드, 텔레메트리, JWKS),
관리 구간(control → core·pathmon, 수집기 → control), 단말·실험 도구가 모두 같은 함수를 쓴다.
httpx 의 요청 메서드를 직접 부르는 코드는 시험(testkit/scenarios/test_hardening.py HT01)이 찾아 실패시킨다.
"""
from __future__ import annotations

import json
import ssl
from dataclasses import dataclass
from typing import Any

import httpx

MAX_BYTES = 4 * 1024 * 1024
DEFAULT_TIMEOUT = 10.0
IDENTITY = {"accept-encoding": "identity"}


class UnsafeResponse(Exception):
    """압축된 응답이거나 크기 상한을 넘은 응답."""


@dataclass(frozen=True)
class BoundedResponse:
    status_code: int
    headers: httpx.Headers
    content: bytes

    def json(self) -> Any:
        return json.loads(self.content.decode("utf-8"))

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")

    @property
    def media_type(self) -> str | None:
        return self.headers.get("content-type")


def _encoding_ok(headers: httpx.Headers) -> bool:
    return headers.get("content-encoding", "identity").strip().lower() in ("", "identity")


def _headers(extra: dict | None) -> dict:
    return {**(extra or {}), **IDENTITY}


async def arequest(client: httpx.AsyncClient, method: str, url: str, *, max_bytes: int = MAX_BYTES, headers: dict | None = None, **kw) -> BoundedResponse:
    async with client.stream(method, url, headers=_headers(headers), follow_redirects=False, **kw) as r:
        if not _encoding_ok(r.headers):
            raise UnsafeResponse("content-encoding")
        buf = bytearray()
        async for chunk in r.aiter_raw():
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise UnsafeResponse("too_large")
        return BoundedResponse(r.status_code, r.headers, bytes(buf))


def request(client: httpx.Client, method: str, url: str, *, max_bytes: int = MAX_BYTES, headers: dict | None = None, **kw) -> BoundedResponse:
    with client.stream(method, url, headers=_headers(headers), follow_redirects=False, **kw) as r:
        if not _encoding_ok(r.headers):
            raise UnsafeResponse("content-encoding")
        buf = bytearray()
        for chunk in r.iter_raw():
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise UnsafeResponse("too_large")
        return BoundedResponse(r.status_code, r.headers, bytes(buf))


def call(method: str, url: str, *, timeout: float = DEFAULT_TIMEOUT, max_bytes: int = MAX_BYTES, headers: dict | None = None,
         tls: ssl.SSLContext | None = None, **kw) -> BoundedResponse:
    """한 번 쓰고 버리는 동기 호출(도구·단말용). 시간 제한·상한·identity 는 request 와 같다.
    tls: 단말 인증서를 내는 TLS 문맥(mTLS, backend.common.tls.client_context). 없으면 httpx 기본 확인."""
    with httpx.Client(timeout=timeout, verify=tls if tls is not None else True) as client:
        return request(client, method, url, max_bytes=max_bytes, headers=headers, **kw)


async def acall(method: str, url: str, *, timeout: float = DEFAULT_TIMEOUT, max_bytes: int = MAX_BYTES, headers: dict | None = None,
                tls: ssl.SSLContext | None = None, **kw) -> BoundedResponse:
    """한 번 쓰고 버리는 비동기 호출."""
    async with httpx.AsyncClient(timeout=timeout, verify=tls if tls is not None else True) as client:
        return await arequest(client, method, url, max_bytes=max_bytes, headers=headers, **kw)


def get(url: str, **kw) -> BoundedResponse:
    return call("GET", url, **kw)


def post(url: str, **kw) -> BoundedResponse:
    return call("POST", url, **kw)


ERRORS = (httpx.HTTPError, UnsafeResponse, ValueError)  # 호출자가 함께 잡는 실패(ValueError 는 JSON 해석)
