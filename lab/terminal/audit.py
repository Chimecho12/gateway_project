"""감사 기록 보기. 게이트웨이가 남긴 최근 판정 기록을 요약해 보여 준다.

판정 기록은 관리망 control(N2SF_CONTROL_URL)을 거쳐 읽는다. core 는 관리자 토큰을 받지 않고 control 의 읽기 위임 주장만 받는다(R2-L3).
관리자 토큰은 N2SF_TOKEN_ADMIN 으로 넘긴다(단말 밖에서 발급).
사용: python -m lab.terminal.audit --last 5
"""
from __future__ import annotations

import argparse
import sys
import time

from backend.common import http as safe_http
from lab import config
from lab.terminal.client import MissingToken, access_token


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--last", type=int, default=5)
    try:
        headers = {"authorization": f"Bearer {access_token('admin')}"}
    except MissingToken as exc:
        print(f"토큰 없음: {exc}", file=sys.stderr)
        sys.exit(2)
    base = config.CONTROL_URL or "http://127.0.0.1:8087"
    response = safe_http.call("GET", f"{base}/v1/verdicts", timeout=config.HTTP_TIMEOUT, params={"limit": ap.parse_args().last}, headers=headers)
    if response.status_code != 200:
        ap.exit(1, f"판정 기록 조회 실패(HTTP {response.status_code})\n")
    listing = response.json()
    for r in reversed(listing["records"]):
        when = time.strftime("%H:%M:%S", time.localtime(r["ts"]))
        print(f"{when}  {r['action']:<5} 등급 {r.get('aggregate_grade') or '-':<2} 경로 {str(r.get('path_mode')):<10} 코드 {', '.join(r['codes'])}")
        detail = r.get("detail", {})
        rules = detail.get("evidence", {})
        for c in detail.get("components", []):
            print(f"    {c['cid']:<4}{c['kind']:<10} 등급 {c['grade']}  결정 주체 {c['basis_kind']}")
        if rules:
            print(f"    정적 근거: 결정 {', '.join(rules.get('decisive_rules', [])) or '-'} / 경보 {', '.join(rules.get('advisory_rules', [])) or '-'}")


if __name__ == "__main__":
    main()
