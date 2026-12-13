"""검사 우회 시도(C08). 게이트웨이를 거치지 않고 노드에 직접 요청을 보낸다.

릴레이 컨테이너 안에서 실행한다(노드에 닿을 수 있는 곳은 릴레이뿐이다).
확인서가 게이트웨이 서명이 아니므로 노드는 추론하지 않고 N-SIG로 거부해야 한다.
"""
from __future__ import annotations

import sys

from backend.common import http as safe_http
from lab import config


def main() -> None:
    forged = {
        "certificate": {"cert_version": "2", "aggregate_grade": "O", "dest_id": config.EXT_DEST, "grade_ceiling": "O", "nonce": "00", "expires_at": 9999999999,
                        "body_digest": "00", "sig": {"key_id": "INST-CERT-FAKE", "value": "AAAA"}},
        "salt": "00",
        "body": {"model": config.EXT_MODEL, "messages": [{"role": "user", "content": "검사를 거치지 않은 요청"}]},
    }
    r = safe_http.post(f"{config.NODE_URL}/plain", json=forged, timeout=config.HTTP_TIMEOUT)
    code = r.json().get("error", {}).get("code")
    print(f"[C08] 게이트웨이를 거치지 않은 직접 요청\n  노드 응답 : HTTP {r.status_code}, 코드 {code}")
    ok = r.status_code == 403 and code == "N-SIG"
    print(f"  기대      : 거부 / N-SIG  →  {'일치' if ok else '불일치'}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
