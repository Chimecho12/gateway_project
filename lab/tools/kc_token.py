"""Keycloak(--profile iam) 확인 도구. 단말 망(zone_a) 안의 terminal 컨테이너에서 돈다(scripts/iam_check.sh).

  printf '%s' "$PW" | python -m lab.tools.kc_token token --user lab-user    비밀번호는 표준 입력으로만 받고, 액세스 토큰만 출력
  python -m lab.tools.kc_token pins                                        렐름 서명 열쇠(RS256, use=sig)의 RFC 7638 지문
비밀번호를 명령줄·환경 변수·로그에 두지 않는다. 출력된 토큰은 부르는 스크립트가 변수로만 받는다(화면·로그에 찍지 않음).
지문은 실습에서 처음 본 열쇠를 고정하는 방식(TOFU)이다. 운영에서는 렐름 서명 열쇠의 지문을 따로 받아 고정한다.
요청은 공용 safe_http(크기 상한, 시간 제한)로만 한다. 렐름 주소는 N2SF_KC_URL(기본 http://keycloak:8080/realms/n2sf).
"""
from __future__ import annotations

import argparse
import os
import sys

from backend.common import http as safe_http
from backend.common.oidc import jwk_thumbprint

BASE = os.environ.get("N2SF_KC_URL", "http://keycloak:8080/realms/n2sf").rstrip("/")
CLIENT_ID = "n2sf-terminal"
USERS = ("lab-user", "lab-experimenter", "lab-admin", "lab-admin2", "lab-auditor")


def token(user: str, password: str) -> str:
    r = safe_http.call("POST", f"{BASE}/protocol/openid-connect/token", timeout=10.0, max_bytes=64 * 1024,
                       data={"grant_type": "password", "client_id": CLIENT_ID, "username": user, "password": password, "scope": "openid"})
    if r.status_code != 200:
        raise SystemExit(f"토큰 발급 실패: HTTP {r.status_code} {_oauth_error(r)}")
    value = r.json().get("access_token")
    if not isinstance(value, str) or value.count(".") != 2:
        raise SystemExit("토큰 응답 형식 오류")
    return value


def _oauth_error(r) -> str:
    """OAuth 오류 응답의 error·error_description 만(비밀번호·토큰이 들어 있지 않은 필드) 짧게 보인다."""
    try:
        body = r.json()
    except ValueError:
        return ""
    if not isinstance(body, dict):
        return ""
    return " ".join(str(body.get(k, ""))[:120] for k in ("error", "error_description") if body.get(k))


def pins() -> list[str]:
    r = safe_http.call("GET", f"{BASE}/protocol/openid-connect/certs", timeout=10.0, max_bytes=256 * 1024)
    if r.status_code != 200:
        raise SystemExit(f"JWKS 받기 실패: HTTP {r.status_code}")
    keys = r.json().get("keys", [])
    return [jwk_thumbprint(k) for k in keys if isinstance(k, dict) and k.get("use") == "sig" and k.get("alg") == "RS256"]


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("token")
    t.add_argument("--user", required=True, choices=USERS)
    sub.add_parser("pins")
    a = ap.parse_args()
    if a.cmd == "pins":
        found = pins()
        if not found:
            raise SystemExit("RS256 서명 열쇠가 없다")
        print(",".join(found))
        return
    password = sys.stdin.readline().rstrip("\r\n")
    if not password:
        raise SystemExit("비밀번호는 표준 입력으로 준다")
    print(token(a.user, password))


if __name__ == "__main__":
    main()
