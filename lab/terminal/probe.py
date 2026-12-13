"""단말 쪽 판정 확인(scripts/iam_check.sh). 정상 요청 한 건(A01 과 같은 등록 문서 요약)을 보내고 판정만 한 줄로 낸다.

  python -m lab.terminal.probe [--role user|experimenter|admin] [--transport ohttp|plain] [--terminal-id ID] [--no-token] [--tamper]
출력: {"http": 200, "action": "PASS", "codes": ["PASS"]} 한 줄. 요청 원문·응답 본문·토큰은 출력하지 않는다.
--tamper 는 토큰 서명 부분의 한 글자를 바꿔 보낸다(B-AUT 확인용). --terminal-id 는 단말 ID 헤더만 바꾼다(단말 결속 확인, R1-L2).
"""
from __future__ import annotations

import argparse
import json

from backend.common import http as safe_http
from lab import config
from lab.terminal.client import Terminal, access_token
from lab.terminal.scenarios import _summary


def tampered(token: str) -> str:
    head, payload, sig = token.split(".")
    flip = "A" if sig[:1] != "A" else "B"
    return f"{head}.{payload}.{flip}{sig[1:]}"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--role", default="user", choices=["user", "experimenter", "admin"])
    ap.add_argument("--transport", default="ohttp", choices=["ohttp", "plain"])
    ap.add_argument("--terminal-id", default=config.TERMINAL_ID)
    ap.add_argument("--no-token", action="store_true")
    ap.add_argument("--tamper", action="store_true")
    a = ap.parse_args()
    t = Terminal(experimenter=a.role == "experimenter") if a.role != "admin" else Terminal()
    body = _summary(t).document("D-1001").free_text("짧게 요약해 주세요.").build()
    headers = {"x-n2sf-transport": a.transport, "x-n2sf-terminal-id": a.terminal_id}
    if not a.no_token:
        tok = access_token(a.role)
        headers["authorization"] = f"Bearer {tampered(tok) if a.tamper else tok}"
    r = safe_http.call("POST", f"{config.CORE_URL}/v1/chat/completions", timeout=config.HTTP_TIMEOUT, headers=headers, json=body)
    n = r.json().get("n2sf", {})
    print(json.dumps({"http": r.status_code, "action": n.get("action", "BLOCK"), "codes": n.get("codes", [])}, ensure_ascii=False))


if __name__ == "__main__":
    main()
