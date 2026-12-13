"""업무 단말 화면 로그인(FR-OPS-07, IF-UI-01).

사람은 화면에서 Keycloak 계정(lab-user, lab-experimenter)과 비밀번호를 넣는다. termui 서버가 그 자리에서 토큰을 받아
서버 메모리의 세션에만 두고, 브라우저에는 세션 쿠키(HttpOnly, SameSite=Strict, Path=/api)만 준다. 토큰은 화면에 가지 않는다.

  Keycloak 모드(N2SF_LOGIN_URL = 렐름의 token 끝점): 비밀번호 부여(client n2sf-terminal)로 액세스 토큰과 갱신 토큰을 받는다.
      액세스 토큰이 곧 만료되면 갱신 토큰으로 바꾼다(Keycloak 이 갱신 토큰을 회전한다). 갱신이 안 되면 다시 로그인.
  시험 발급자 모드(N2SF_LOGIN_URL 없음, 로컬·Docker·VM 기본): 단말에는 발급자 열쇠가 없으므로(R2-H1) 관리 PC 가 미리 발급해
      넣은 토큰 파일(N2SF_TOKEN_FILE 의 user·experimenter)을 쓴다. 비밀번호는 provision 이 Keycloak 계정과 같게 만든 값의
      scrypt 대조값(state/terminal/login/accounts.json, 원문 없음)과 맞춰 본다. 맞으면 그 계정 종류의 토큰을 세션에 넣는다.

비밀번호·토큰은 로그·응답·파일에 남기지 않는다. 로그인 실패는 계정이 있는지 없는지 가리지 않고 같은 문장으로 답한다.
연속 실패가 많으면 잠시 막는다(LoginLimiter). 세션 수는 MAX_SESSIONS 로 묶고 오래된 것부터 버린다.

  python -m lab.terminal.login check --user lab-user < 비밀번호
      Keycloak 모드 점검(scripts/iam_check.sh): N2SF_LOGIN_URL 로 로그인하고 갱신 토큰으로 한 번 바꾼다. 결과 요약만 찍는다
      (토큰·비밀번호는 찍지 않는다). 실패면 종료 코드 1.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
import sys
from pathlib import Path

import httpx

from backend.common import http as safe_http

ACCOUNTS_FILE = "login/accounts.json"  # state/terminal/ 기준
TERMINAL_ACCOUNTS = {"lab-user": "user", "lab-experimenter": "experimenter"}  # 계정 → 토큰 파일 칸
CLIENT_ID = "n2sf-terminal"
COOKIE = "n2sf_term_sid"
COOKIE_PATH = "/api"
MAX_SESSIONS = 16
MAX_ACCOUNT_CHARS = 64
MAX_PASSWORD_CHARS = 256
REFRESH_BEFORE = 30  # 액세스 토큰 만료 몇 초 전이면 갱신
SCRYPT = {"n": 2**14, "r": 8, "p": 1}
LOGIN_FAILED = "계정 또는 비밀번호를 확인하세요."


class LoginError(Exception):
    def __init__(self, code: str, message: str, status: int = 401) -> None:
        super().__init__(code)
        self.code, self.message, self.status = code, message, status


# 비밀번호 대조값 ---------------------------------------------------------------------------


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def make_verifier(password: str, *, salt: bytes | None = None) -> dict:
    """scrypt(표준 라이브러리 hashlib.scrypt) 대조값. 원문은 남기지 않는다."""
    salt = salt or os.urandom(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, dklen=32, **SCRYPT)
    return {"alg": "scrypt", **SCRYPT, "salt": _b64(salt), "hash": _b64(digest)}


def check_verifier(verifier: dict, password: str) -> bool:
    try:
        if verifier.get("alg") != "scrypt" or {k: verifier.get(k) for k in SCRYPT} != SCRYPT:
            return False
        salt = base64.b64decode(verifier["salt"], validate=True)
        want = base64.b64decode(verifier["hash"], validate=True)
    except (KeyError, ValueError, TypeError, AttributeError):
        return False
    got = hashlib.scrypt(password.encode("utf-8"), salt=salt, dklen=len(want), **SCRYPT)
    return hmac.compare_digest(got, want)


_DUMMY = make_verifier(secrets.token_urlsafe(16))  # 없는 계정도 같은 만큼 계산한다(계정 유무를 시간으로 드러내지 않음)


def jwt_claims(token: str) -> dict:
    """표시·사전 확인용(서명 확인은 게이트웨이가 한다). 형식이 아니면 빈 사전."""
    parts = token.split(".")
    if len(parts) != 3 or not parts[1]:
        return {}
    try:
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (ValueError, TypeError):
        return {}
    return payload if isinstance(payload, dict) else {}


def jwt_exp(token: str) -> int | None:
    exp = jwt_claims(token).get("exp")
    return exp if type(exp) is int else None


def jwt_roles(token: str) -> tuple[str, ...]:
    access = jwt_claims(token).get("realm_access")
    roles = access.get("roles") if isinstance(access, dict) else None
    return tuple(r for r in roles if isinstance(r, str)) if isinstance(roles, list) else ()


# 로그인 수단 ---------------------------------------------------------------------------------


@dataclass
class Grant:
    account: str
    access: str = field(repr=False)
    exp: int
    refresh: str | None = field(default=None, repr=False)


class AccountBook:
    """시험 발급자 모드: 단말 상태의 대조값으로 비밀번호를 맞추고, 토큰 파일에서 그 계정 종류의 토큰을 꺼낸다."""

    mode = "test-issuer"

    def __init__(self, accounts_path, read_token) -> None:
        self.accounts_path = accounts_path  # Path, 또는 Path 를 돌려주는 함수(상태 폴더를 요청 때 정한다)
        self.read_token = read_token  # kind -> TokenState(termui)

    def _accounts(self) -> dict:
        path: Path = self.accounts_path() if callable(self.accounts_path) else self.accounts_path
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        accounts = data.get("accounts") if isinstance(data, dict) else None
        return accounts if isinstance(accounts, dict) else {}

    def login(self, account: str, password: str) -> Grant:
        entry = self._accounts().get(account)
        verifier = entry.get("verifier") if isinstance(entry, dict) else None
        matched = check_verifier(verifier if isinstance(verifier, dict) else _DUMMY, password) and isinstance(verifier, dict)
        kind = entry.get("kind") if isinstance(entry, dict) else None
        if not matched or TERMINAL_ACCOUNTS.get(account) != kind:
            raise LoginError("login_failed", LOGIN_FAILED)
        tok = self.read_token(kind)
        if tok.state != "ok" or tok.token is None:
            raise LoginError(f"token_{tok.state}", "이 단말에 발급된 토큰이 없거나 만료됐다. 관리 PC 에서 token 을 다시 넣는다", 503)
        return Grant(account, tok.token, int(tok.exp or 0))

    def refresh(self, grant: Grant) -> Grant | None:
        """토큰 파일을 다시 읽는다(관리 PC 가 새로 넣었으면 그것을 쓴다)."""
        kind = TERMINAL_ACCOUNTS.get(grant.account)
        tok = self.read_token(kind) if kind else None
        if tok is None or tok.state != "ok" or tok.token is None:
            return None
        return Grant(grant.account, tok.token, int(tok.exp or 0))


class KeycloakLogin:
    """Keycloak 모드: 렐름 token 끝점에 비밀번호 부여·갱신 토큰 부여. 요청은 공용 safe_http(크기 상한, 시간 제한)로만."""

    mode = "keycloak"

    def __init__(self, token_url: str, timeout: float = 10.0) -> None:
        if not token_url.startswith(("http://", "https://")):
            raise ValueError("N2SF_LOGIN_URL 은 http(s) 주소여야 한다")
        self.token_url = token_url
        self.timeout = timeout

    def _grant(self, form: dict, account: str) -> Grant:
        try:
            r = safe_http.call("POST", self.token_url, timeout=self.timeout, max_bytes=64 * 1024, data={"client_id": CLIENT_ID, **form})
            data = r.json() if r.status_code == 200 else None
        except (httpx.HTTPError, safe_http.UnsafeResponse, ValueError, OSError) as exc:
            raise LoginError("idp_unreachable", "로그인 서버에 연결할 수 없습니다.", 502) from exc
        if r.status_code in (400, 401):
            raise LoginError("login_failed", LOGIN_FAILED)
        if r.status_code != 200 or not isinstance(data, dict):
            raise LoginError("idp_error", f"로그인 서버 오류(HTTP {r.status_code})", 502)
        access, refresh = data.get("access_token"), data.get("refresh_token")
        if not isinstance(access, str) or access.count(".") != 2 or jwt_exp(access) is None:
            raise LoginError("idp_error", "로그인 서버의 응답을 읽을 수 없습니다.", 502)
        return Grant(account, access, int(jwt_exp(access) or 0), refresh if isinstance(refresh, str) else None)

    def login(self, account: str, password: str) -> Grant:
        if account not in TERMINAL_ACCOUNTS:  # 관리자 계정은 업무 단말에 로그인하지 않는다
            raise LoginError("login_failed", LOGIN_FAILED)
        return self._grant({"grant_type": "password", "username": account, "password": password, "scope": "openid"}, account)

    def refresh(self, grant: Grant) -> Grant | None:
        if not grant.refresh:
            return None
        try:
            return self._grant({"grant_type": "refresh_token", "refresh_token": grant.refresh}, grant.account)
        except LoginError:
            return None


# 실패 제한·세션 -------------------------------------------------------------------------------


class LoginLimiter:
    """창(window 초) 안의 실패가 limit 번에 이르면 그 창이 지날 때까지 로그인을 받지 않는다(이 화면 서버 전체 기준)."""

    def __init__(self, limit: int = 10, window: float = 60.0) -> None:
        self.limit, self.window = limit, window
        self._fails: deque[float] = deque()
        self._lock = threading.Lock()

    def _trim(self, now: float) -> None:
        while self._fails and self._fails[0] < now - self.window:
            self._fails.popleft()

    def blocked(self, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        with self._lock:
            self._trim(now)
            return len(self._fails) >= self.limit

    def failed(self, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        with self._lock:
            self._trim(now)
            self._fails.append(now)


@dataclass
class Session:
    grant: Grant
    created: float

    def view(self) -> dict:
        roles = jwt_roles(self.grant.access)
        return {"state": "ok", "account": self.grant.account, "expires_at": self.grant.exp,
                "experimenter": "n2sf-experimenter" in roles}


class Sessions:
    def __init__(self, provider, *, max_sessions: int = MAX_SESSIONS, clock=time.time) -> None:
        self.provider = provider
        self.max_sessions = max_sessions
        self.clock = clock
        self._items: OrderedDict[str, Session] = OrderedDict()
        self._lock = threading.Lock()

    @staticmethod
    def _id_hash(sid: str) -> str:
        return hashlib.sha256(sid.encode("ascii", "replace")).hexdigest()  # 메모리에도 쿠키 값 그대로 두지 않는다

    def open(self, grant: Grant) -> str:
        sid = secrets.token_urlsafe(32)
        with self._lock:
            self._items[self._id_hash(sid)] = Session(grant, self.clock())
            while len(self._items) > self.max_sessions:
                self._items.popitem(last=False)
        return sid

    def close(self, sid: str | None) -> None:
        if not sid:
            return
        with self._lock:
            self._items.pop(self._id_hash(sid), None)

    def get(self, sid: str | None) -> Session | None:
        """세션이 있으면 돌려준다. 액세스 토큰이 곧 만료되면 갱신하고, 갱신이 안 되면 세션을 닫고 None."""
        if not sid or len(sid) > 128:
            return None
        key = self._id_hash(sid)
        with self._lock:
            session = self._items.get(key)
        if session is None:
            return None
        if session.grant.exp > self.clock() + REFRESH_BEFORE:
            return session
        fresh = self.provider.refresh(session.grant)
        with self._lock:
            if fresh is None or fresh.exp <= self.clock() + 5:
                self._items.pop(key, None)
                return None
            session.grant = fresh
            return session

    def clear(self) -> None:
        with self._lock:
            self._items.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)


def main(argv: list[str] | None = None) -> int:
    import argparse

    ap = argparse.ArgumentParser(description="업무 단말 화면 로그인 점검(Keycloak 모드)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("--user", required=True)
    a = ap.parse_args(argv)
    url = os.environ.get("N2SF_LOGIN_URL", "").strip()
    if not url:
        print(json.dumps({"login": "error", "code": "no_login_url"}))
        return 2
    password = sys.stdin.readline().rstrip("\r\n")
    kc = KeycloakLogin(url)
    try:
        grant = kc.login(a.user, password)
    except LoginError as exc:
        print(json.dumps({"login": "refused", "code": exc.code}))
        return 1
    fresh = kc.refresh(grant)
    roles = jwt_roles(grant.access)
    print(json.dumps({"login": "ok", "account": grant.account, "experimenter": "n2sf-experimenter" in roles,
                      "has_refresh": grant.refresh is not None, "refreshed": fresh is not None and fresh.access != grant.access,
                      "tid": jwt_claims(grant.access).get("n2sf_tid") is not None}))
    return 0 if fresh is not None else 1


if __name__ == "__main__":
    raise SystemExit(main())
