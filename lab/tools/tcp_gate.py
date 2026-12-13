"""관리망 공개 중계(control_gate, R2-M4). 호스트 127.0.0.1:8087 로 들어온 TCP 연결을 control:8087 하나로만 잇는다.

왜 필요한가: Docker 의 internal 망은 포트를 공개할 수 없다. control 이 붙는 관리망(mgmt)을 internal 로 두어 control 이
밖으로 나가지 못하게 하면서 호스트에서 화면을 보려면, internal 이 아닌 망(mgmt_edge)에 붙은 별도 중계가 있어야 한다.
Docker Desktop 에서는 브리지의 마스커레이드를 꺼도 밖으로 나가는 연결이 막히지 않음을 실측했다(r2-dev-c 보고서).
그래서 바깥에 닿을 수 있는 쪽에는 열쇠·상태·설정이 하나도 없는 이 중계만 둔다. 내용을 해석하지 않고 바이트만 넘긴다.

  python -m lab.tools.tcp_gate --listen 0.0.0.0:8087 --target control:8087
동시 연결 수와 유휴 시간을 제한한다. 대상은 실행 인자로만 정하고 요청에 따라 바뀌지 않는다.
실제 gw VM 에서는 control 이 관리망(host-only) 주소에 직접 붙으므로 이 중계를 띄우지 않는다(deploy/vm/gw).
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib

MAX_CONNECTIONS = 64
IDLE_SECONDS = 120.0
CHUNK = 64 * 1024


def _addr(text: str) -> tuple[str, int]:
    host, _, port = text.rpartition(":")
    if not host or not port.isdigit():
        raise argparse.ArgumentTypeError("host:port")
    return host, int(port)


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await asyncio.wait_for(reader.read(CHUNK), timeout=IDLE_SECONDS)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (asyncio.TimeoutError, ConnectionError, OSError):
        pass
    finally:
        with contextlib.suppress(Exception):
            writer.close()


def handler(target: tuple[str, int], slots: asyncio.Semaphore):
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if slots.locked():
            writer.close()
            return
        async with slots:
            try:
                up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection(*target), timeout=3.0)
            except (asyncio.TimeoutError, OSError):
                writer.close()  # control 이 없으면 닫는다(다른 곳으로 돌리지 않는다)
                return
            await asyncio.gather(_pipe(reader, up_writer), _pipe(up_reader, writer))

    return handle


async def start(listen: tuple[str, int], target: tuple[str, int]) -> asyncio.Server:
    return await asyncio.start_server(handler(target, asyncio.Semaphore(MAX_CONNECTIONS)), *listen)


async def serve(listen: tuple[str, int], target: tuple[str, int]) -> None:
    server = await start(listen, target)
    async with server:
        await server.serve_forever()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", type=_addr, default=_addr("0.0.0.0:8087"))
    ap.add_argument("--target", type=_addr, default=_addr("control:8087"))
    a = ap.parse_args()
    asyncio.run(serve(a.listen, a.target))


if __name__ == "__main__":
    main()
