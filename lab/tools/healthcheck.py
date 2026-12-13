"""컨테이너 건강 확인(compose healthcheck). 자기 자신(127.0.0.1)의 건강 경로만 부른다.

  python -m lab.tools.healthcheck 8080              /healthz 가 200 이고 ok 가 true 면 종료 0
  python -m lab.tools.healthcheck 8082 /admin/state  릴레이처럼 /healthz 가 없으면 경로를 준다(200 확인)
  python -m lab.tools.healthcheck 8088 --tls DIR    mTLS 수신(단말 인증서 DIR/device.pem·device.key, 시험 CA DIR/ca.pem)
응답 본문은 출력하지 않는다. 요청은 공용 safe_http(크기 상한, 시간 제한)로만 한다.
"""
from __future__ import annotations

import sys
from pathlib import Path

from backend.common import http as safe_http


def main() -> None:
    args = sys.argv[1:]
    tls = None
    if "--tls" in args:
        i = args.index("--tls")
        if i + 1 >= len(args):
            sys.exit(2)
        tls, args = Path(args[i + 1]), args[:i] + args[i + 2:]
    if len(args) not in (1, 2) or not args[0].isdigit():
        print(__doc__)
        sys.exit(2)
    path = args[1] if len(args) == 2 else "/healthz"
    if not path.startswith("/"):
        sys.exit(2)
    try:
        context = None
        if tls is not None:
            from backend.common.tls import CA_FILE, DEVICE_CERT, DEVICE_KEY, client_context
            context = client_context(tls / CA_FILE, tls / DEVICE_CERT, tls / DEVICE_KEY)
        scheme = "https" if context is not None else "http"
        r = safe_http.call("GET", f"{scheme}://127.0.0.1:{int(args[0])}{path}", timeout=2.0, tls=context)
        healthy = r.status_code == 200 and (path != "/healthz" or r.json().get("ok") is True)
    except Exception:
        sys.exit(1)
    sys.exit(0 if healthy else 1)


if __name__ == "__main__":
    main()
