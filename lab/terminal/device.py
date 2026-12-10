"""단말 인증서(mTLS, FR-GW-02): 단말 쪽 도구가 core 수신(8088)과 에이전트 수신(8089)에 낼 TLS 문맥과 인증서 신원.

단말 상태 폴더의 tls/ 에 시험 CA(ca.pem)와 그 단말의 인증서·열쇠(device.pem·device.key)가 있다(provision 이 단말 영역에만 넣음).
단말 ID 헤더(x-n2sf-terminal-id)는 인증서 신원(CN)에서 읽는다. core 는 헤더·토큰 클레임(n2sf_tid)이 인증서 신원과 같아야 받는다.
주소가 https 가 아니면(이전 구성·단위 시험) 인증서 없이 N2SF_TERMINAL_ID 로 보낸다. core 기본은 인증서 필수라 B-AUT 가 된다.
"""
from __future__ import annotations

import ssl
from dataclasses import dataclass

from backend.common import http as safe_http
from backend.common.tls import CA_FILE, client_context, subject_cn
from lab import config

TERMINAL_HEADER = "x-n2sf-terminal-id"


@dataclass(frozen=True)
class DeviceTls:
    context: ssl.SSLContext | None
    terminal_id: str


def device(name: str | None = None, url: str | None = None) -> DeviceTls:
    """name: tls/<name>.pem·.key(기본 N2SF_DEVICE_CERT=device). url 이 https 가 아니면 인증서를 쓰지 않는다."""
    target = url if url is not None else config.TERMINAL_CORE_URL
    if not target.startswith("https://"):
        return DeviceTls(None, config.TERMINAL_ID)
    folder = config.tls_dir()
    cert_name = name or config.DEVICE_CERT
    cert, key = folder / f"{cert_name}.pem", folder / f"{cert_name}.key"
    return DeviceTls(client_context(folder / CA_FILE, cert, key), subject_cn(cert.read_bytes()))


def chat(headers: dict, *, device_name: str | None = None, terminal_header: str | None = None, **kw) -> safe_http.BoundedResponse:
    """core 에 단말 요청 한 건(/v1/chat/completions). terminal_header 를 주면 단말 ID 헤더만 그 값으로 바꾼다(결속 확인용)."""
    d = device(device_name)
    sent = {**headers, TERMINAL_HEADER: terminal_header or d.terminal_id}
    return safe_http.call("POST", f"{config.TERMINAL_CORE_URL.rstrip('/')}/v1/chat/completions", headers=sent, tls=d.context,
                          timeout=kw.pop("timeout", config.HTTP_TIMEOUT), **kw)
