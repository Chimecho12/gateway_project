"""relay·node 의 실험자 제어 엔드포인트 보호(FR-OPS-06).

훅 전환과 관측 기록 조회는 같은 VM(컨테이너) 안의 lab/tools/ctl 만 쓴다. 루프백이 아닌 출발지는 403.
경계 서비스·대시보드는 외부 VM 을 제어하지 않는다.
"""
from __future__ import annotations

import ipaddress

from fastapi import HTTPException, Request


def loopback_only(request: Request) -> None:
    host = request.client.host if request.client else ""
    try:
        ok = ipaddress.ip_address(host).is_loopback
    except ValueError:
        ok = host in ("localhost", "testclient")
    if not ok:
        raise HTTPException(status_code=403, detail="loopback only")
