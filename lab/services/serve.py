"""한 프로세스에서 평문 수신과 단말 mTLS 수신을 함께 띄운다(FR-GW-02).

  python -m lab.services.serve lab.services.core_app:app --port 8080 --tls-port 8088 --tls-dir /state/tls
  python -m lab.services.serve lab.services.agent_app:app --host 127.0.0.1 --port 8189 --tls-host 0.0.0.0 --tls-port 8089 --tls-dir /state/tls

평문 수신(--port)은 지금처럼 경계 안 읽기(관제·control 위임 읽기)와 건강 확인용이다. 단말 요청(/v1/chat/completions)은
mTLS 수신(--tls-port)으로만 받는다: 평문으로 오면 core 가 인증서 없음(B-AUT)으로 막고 기록한다.
mTLS 수신은 TLS 1.2 이상, 시험 CA 가 서명한 클라이언트 인증서가 없으면 핸드셰이크에서 끊는다(backend.common.tls.server_context).
확인한 클라이언트 인증서는 ASGI TLS 확장(scope["extensions"]["tls"]["client_cert_chain"], PEM)으로 응용에 넘긴다.
폐기·신원 확인은 응용이 한다(backend.common.tls.DeviceVerifier). 앱 기동·종료(lifespan)는 평문 수신 쪽에서 한 번만 돈다.
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import signal
from pathlib import Path

import uvicorn
from uvicorn.protocols.http.h11_impl import H11Protocol

from backend.common.tls import pem_from_der, server_context

CERT_CHAIN_KEY = "client_cert_chain"


def client_chain(scope: dict) -> list[str]:
    """ASGI 범위에서 mTLS 로 확인한 클라이언트 인증서(PEM) 목록. 평문 수신이면 빈 목록."""
    tls = (scope.get("extensions") or {}).get("tls") or {}
    chain = tls.get(CERT_CHAIN_KEY) or []
    return [c for c in chain if isinstance(c, str)]


class TlsH11Protocol(H11Protocol):
    """연결마다 TLS 상대 인증서를 읽어 요청 범위의 TLS 확장에 싣는다."""

    def connection_made(self, transport) -> None:  # type: ignore[override]
        super().connection_made(transport)
        ssl_object = transport.get_extra_info("ssl_object")
        der = ssl_object.getpeercert(binary_form=True) if ssl_object is not None else None
        chain = [pem_from_der(der)] if der else []
        inner = self.app

        async def app(scope, receive, send):
            if scope.get("type") in ("http", "websocket"):
                extensions = dict(scope.get("extensions") or {})
                extensions["tls"] = {CERT_CHAIN_KEY: list(chain), "server_cert": None}
                scope = {**scope, "extensions": extensions}
            await inner(scope, receive, send)

        self.app = app


class _Server(uvicorn.Server):
    """신호는 serve.main 이 두 수신에 함께 건다(uvicorn 의 수신별 신호 가로채기를 쓰지 않는다)."""

    @contextlib.contextmanager
    def capture_signals(self):
        yield


async def serve(app: str, *, host: str, port: int, tls_host: str, tls_port: int, tls_dir: Path, log_level: str) -> None:
    plain = _Server(uvicorn.Config(app, host=host, port=port, log_level=log_level, lifespan="on"))
    secure = _Server(uvicorn.Config(app, host=tls_host, port=tls_port, log_level=log_level, lifespan="off", http=TlsH11Protocol,
                                    ssl_context_factory=lambda _config, _default: server_context(tls_dir)))
    servers = (plain, secure)

    def stop(*_args) -> None:
        for s in servers:
            s.should_exit = True

    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, stop)
    first = asyncio.create_task(plain.serve())
    while not plain.started and not first.done():
        await asyncio.sleep(0.05)
    if first.done():  # 평문 수신 기동 실패(앱 조립 실패 포함): mTLS 수신도 열지 않는다
        await first
        raise SystemExit(3)
    second = asyncio.create_task(secure.serve())
    done, _ = await asyncio.wait({first, second}, return_when=asyncio.FIRST_COMPLETED)
    stop()
    await asyncio.gather(first, second, return_exceptions=True)
    for task in done:
        if task.exception() is not None:
            raise SystemExit(3)
    if not secure.started:
        raise SystemExit(3)


def main() -> None:
    ap = argparse.ArgumentParser(prog="python -m lab.services.serve")
    ap.add_argument("app")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--tls-host", default=None)
    ap.add_argument("--tls-port", type=int, required=True)
    ap.add_argument("--tls-dir", required=True)
    ap.add_argument("--log-level", default="warning")
    a = ap.parse_args()
    server_context(Path(a.tls_dir))  # 인증서·열쇠·CA 를 미리 읽어 본다(없으면 기동하지 않음)
    asyncio.run(serve(a.app, host=a.host, port=a.port, tls_host=a.tls_host or a.host, tls_port=a.tls_port, tls_dir=Path(a.tls_dir),
                      log_level=a.log_level))


if __name__ == "__main__":
    main()
