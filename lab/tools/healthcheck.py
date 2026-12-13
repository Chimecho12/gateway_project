"""컨테이너 건강 확인(compose healthcheck). 자기 자신(127.0.0.1)의 건강 경로만 부른다.

  python -m lab.tools.healthcheck 8080              /healthz 가 200 이고 ok 가 true 면 종료 0
  python -m lab.tools.healthcheck 8082 /admin/state  릴레이처럼 /healthz 가 없으면 경로를 준다(200 확인)
응답 본문은 출력하지 않는다. 요청은 공용 safe_http(크기 상한, 시간 제한)로만 한다.
"""
from __future__ import annotations

import sys

from backend.common import http as safe_http


def main() -> None:
    if len(sys.argv) not in (2, 3) or not sys.argv[1].isdigit():
        print(__doc__)
        sys.exit(2)
    path = sys.argv[2] if len(sys.argv) == 3 else "/healthz"
    if not path.startswith("/"):
        sys.exit(2)
    try:
        r = safe_http.call("GET", f"http://127.0.0.1:{int(sys.argv[1])}{path}", timeout=2.0)
        healthy = r.status_code == 200 and (path != "/healthz" or r.json().get("ok") is True)
    except Exception:
        sys.exit(1)
    sys.exit(0 if healthy else 1)


if __name__ == "__main__":
    main()
