"""서비스 앱 공통 조립(FastAPI). 모든 서비스(core, egress, dlp, pathmon, control, relay, node, 노드 서빙)가 make_app 으로 만든다.

  - 자동 문서(/docs, /redoc, /openapi.json)는 끈다. 업무망·외부망에 경로·스키마를 보이지 않는다(R2-L5).
  - 요청 본문 상한(BodyLimit, 기본 512KiB)을 ASGI 단계에 둔다. Content-Length 가 상한을 넘거나 형식이 틀리면
    본문을 읽기 전에 413·400 으로 끊고, Content-Length 없이 스트림으로 오면 받은 바이트를 세다가 넘는 순간 413 으로 끊는다.
    앱이 본문을 읽지 않으면(예: core 가 인증 실패로 본문을 버림) 이 미들웨어도 읽지 않는다(R2-M5).
  - 화면을 내는 서비스(control·pathmon)는 ui_headers=True 로 모든 응답에 보안 헤더를 붙인다(R1-L4).
    정적 화면 응답은 backend.common.webui 가 화면용 CSP 를 직접 붙이고, 그 밖의 응답(JSON API·오류)에는
    아무것도 불러오지 못하는 CSP(default-src 'none'; frame-ancestors 'none')를 붙인다.
"""
from __future__ import annotations

import json
import re
from typing import Any

from fastapi import FastAPI
from starlette.datastructures import Headers
from starlette.exceptions import HTTPException

MAX_BODY_BYTES = 512 * 1024
_BODY_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_AUTHORITY = re.compile(r"(\[[0-9a-f:.]+\]|[a-z0-9.-]+)(?::([0-9]{1,5}))?", re.ASCII)
_DEFAULT_PORT = {"http": 80, "https": 443}


class BodyTooLarge(HTTPException):
    """스트림이 상한을 넘었다. 앱 안에서 본문을 읽던 곳에서 나면 413 응답이 된다."""

    def __init__(self) -> None:
        super().__init__(status_code=413, detail="too_large")


def _reply(status: int, error: str) -> tuple[dict, dict]:
    body = json.dumps({"error": error}).encode("ascii")
    start = {"type": "http.response.start", "status": status,
             "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode("ascii"))]}
    return start, {"type": "http.response.body", "body": body}


class BodyLimit:
    """ASGI 본문 상한. 상한을 넘으면 앱에 본문을 넘기지 않고 413 을 돌려준다."""

    def __init__(self, app: Any, max_bytes: int = MAX_BODY_BYTES) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or scope.get("method") not in _BODY_METHODS:
            await self.app(scope, receive, send)
            return
        length = None
        for name, value in scope.get("headers", []):
            if name == b"content-length":
                try:
                    length = int(value)
                except ValueError:
                    length = -1
        if length is not None and (length < 0 or length > self.max_bytes):
            start, body = _reply(400 if length < 0 else 413, "bad_length" if length < 0 else "too_large")
            await send(start)
            await send(body)
            return
        seen = 0
        started = False

        async def limited_receive() -> dict:
            nonlocal seen
            message = await receive()
            if message.get("type") == "http.request":
                seen += len(message.get("body", b""))
                if seen > self.max_bytes:
                    raise BodyTooLarge()
            return message

        async def tracking_send(message: dict) -> None:
            nonlocal started
            if message.get("type") == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except BodyTooLarge:
            if started:
                raise
            start, body = _reply(413, "too_large")
            await send(start)
            await send(body)


API_SECURITY_HEADERS = (
    (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"x-frame-options", b"DENY"),
)


class SecurityHeaders:
    """응답 시작 메시지에 없는 보안 헤더만 더한다(정적 화면이 붙인 화면용 CSP 는 그대로 둔다)."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        async def with_headers(message: dict) -> None:
            if message.get("type") == "http.response.start":
                headers = list(message.get("headers", []))
                present = {name.lower() for name, _ in headers}
                headers += [(name, value) for name, value in API_SECURITY_HEADERS if name not in present]
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, with_headers)


def _authority(value: str, scheme: str) -> tuple[str, int] | None:
    match = _AUTHORITY.fullmatch(value.lower())
    if match is None:
        return None
    host, port = match.groups()
    number = int(port) if port else _DEFAULT_PORT.get(scheme, 0)
    return (host, number) if 0 < number <= 65535 else None


class BrowserOrigin:
    """Limit HTTP hosts and require an exact origin when a browser sends one."""

    def __init__(self, app: Any, allowed_hosts: tuple[str, ...]) -> None:
        self.app = app
        self.allowed_hosts = {host.lower() for host in allowed_hosts}

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        hosts = headers.getlist("host")
        scheme = scope["scheme"]
        authority = _authority(hosts[0], scheme) if len(hosts) == 1 else None
        if authority is None or authority[0] not in self.allowed_hosts:
            start, body = _reply(421, "host_not_allowed")
        else:
            origins = headers.getlist("origin")
            if not origins:
                await self.app(scope, receive, send)
                return
            origin_scheme, separator, origin_host = origins[0].partition("://")
            if (len(origins) == 1 and separator and origin_scheme == scheme
                    and _authority(origin_host, scheme) == authority):
                await self.app(scope, receive, send)
                return
            start, body = _reply(403, "origin_not_allowed")
        await send(start)
        await send(body)


def make_app(title: str, *, max_body: int = MAX_BODY_BYTES, ui_headers: bool = False,
             allowed_hosts: tuple[str, ...] | None = None, **kw: Any) -> FastAPI:
    app = FastAPI(title=title, docs_url=None, redoc_url=None, openapi_url=None, **kw)
    app.add_middleware(BodyLimit, max_bytes=max_body)
    if allowed_hosts is not None:
        app.add_middleware(BrowserOrigin, allowed_hosts=allowed_hosts)
    if ui_headers:
        app.add_middleware(SecurityHeaders)
    return app
