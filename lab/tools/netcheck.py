"""영역 격리 확인. 업무 단말 컨테이너 안에서 실행한다.

업무 단말은 게이트웨이(core)에만 닿아야 하고, 송신부·릴레이·노드에는 닿지 못해야 한다.
"""
from __future__ import annotations

import sys

from backend.common import http as safe_http
from lab import config

TARGETS = [
    ("게이트웨이 core", config.CORE_URL, True),
    ("게이트웨이 송신부", config.EGRESS_URL, False),
    ("릴레이(외부 사업자)", config.RELAY_URL, False),
    ("외부 AI 노드", config.NODE_URL, False),
    ("내부 AI 노드", config.INTERNAL_NODE_URL, False),
]


def reachable(url: str) -> bool:
    try:
        return safe_http.get(f"{url}/healthz", timeout=3).status_code < 500
    except safe_http.ERRORS:
        return False


def internet() -> bool:
    try:
        safe_http.get("https://example.com", timeout=3)
        return True
    except safe_http.ERRORS:
        return False


def main() -> None:
    good = True
    print(f"{'대상':<16}{'닿아야 하나':<10}{'실제':<8}판정")
    for name, url, want in TARGETS + [("인터넷(example.com)", None, False)]:
        got = internet() if url is None else reachable(url)
        ok = got == want
        good &= ok
        print(f"{name:<16}{'예' if want else '아니오':<10}{'닿음' if got else '막힘':<8}{'정상' if ok else '이상'}")
    print("결과: 격리 정상" if good else "결과: 격리 이상(Phase 6의 '막혔을 때' 참고)")
    sys.exit(0 if good else 1)


if __name__ == "__main__":
    main()
