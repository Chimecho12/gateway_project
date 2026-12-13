"""OIDC 액세스 토큰 검증(TokenVerifier, FR-GW-03 인증 단계, control 의 관리자 확인).

core 와 control 이 같은 검증기를 쓴다(NFR-MAI-02). backend/gateway/core/auth.py 는 이 모듈을 다시 내보낸다.

표준 OIDC 액세스 토큰(JWT)의 서명(JWKS), 발급자(iss), 대상(aud), 만료(exp)를 검증하고 역할 클레임을 읽는다.
토큰이 없거나, 만료·변조됐거나, 허용 역할이 없으면 AuthError -> B-AUT(시나리오 AU01).

- 서명 알고리즘은 허용 목록으로만 받는다(헤더의 alg 를 그대로 믿지 않는다). JWK 에 alg 가 있으면 헤더와 같아야 한다.
- JWKS 는 실제 Keycloak 에서는 N2SF_OIDC_JWKS_URL(/realms/{realm}/protocol/openid-connect/certs)로 받고,
  시험에서는 provision 이 만든 시험 발급자의 JWKS 파일을 읽는다.
  URL 로 받을 때는 공용 safe_http(identity, 크기 상한, 시간 제한)로 받는다. https 가 기본이고, 경계 내부의
  http 주소(예: http://keycloak:8080)는 명시 설정(N2SF_OIDC_JWKS_HTTP=1)과 고정 열쇠 지문(N2SF_OIDC_JWKS_PINS,
  RFC 7638 JWK 지문 SHA-256 base64url)이 모두 있을 때만 받는다. 지문을 주면 그 지문의 열쇠만 쓴다(R1-L9).
- 역할 클레임 위치 기본값은 Keycloak 의 realm_access.roles 다.
- 실습 발급자와 Keycloak 은 access token 의 typ=Bearer, azp=허용 클라이언트를 함께 검증한다.
- core 의 verify_terminal 은 n2sf_tid 클레임과 단말 ID 헤더가 모두 있고 같을 때만 인증한다.
"""
from __future__ import annotations

import base64
import hashlib
import json
import threading
import time
from dataclasses import dataclass, field

import jwt

from . import http as safe_http

REQUIRED_CLAIMS = ["exp", "iat", "iss", "aud", "sub"]
ADMIN_ROLE = "n2sf-admin"
AUDITOR_ROLE = "n2sf-auditor"  # 사후 표본 감사 열람(NFR-DPS-02). 관리자와 따로 준다
EXPERIMENTER_ROLE = "n2sf-experimenter"
TERMINAL_CLAIM = "n2sf_tid"
MAX_JWKS_BYTES = 256 * 1024


@dataclass(frozen=True)
class OidcConfig:
    issuer: str
    audience: str
    algorithms: tuple[str, ...] = ("EdDSA", "RS256")
    allowed_roles: tuple[str, ...] = ("n2sf-user",)
    jwks_url: str | None = None
    jwks: dict | None = None
    leeway_seconds: int = 0
    role_claim: str = "realm_access.roles"
    jwks_pins: tuple[str, ...] = ()
    jwks_allow_http: bool = False
    authorized_parties: tuple[str, ...] = ("n2sf-terminal",)


class AuthError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason  # missing | expired | invalid | role | terminal


@dataclass(frozen=True)
class Principal:
    sub: str
    role: str
    roles: tuple[str, ...] = field(default_factory=tuple)
    terminal: str | None = None  # 토큰의 n2sf_tid 클레임(없으면 None)
    issued_at: int | None = None  # 토큰의 iat(단말 정책 '세션 종료' 시각과 비교, FR-OPS-05)


def jwk_thumbprint(jwk: dict) -> str:
    """RFC 7638 JWK 지문: 필수 멤버만 사전순 JSON(공백 없음)으로 SHA-256, base64url."""
    members = {"OKP": ("crv", "kty", "x"), "EC": ("crv", "kty", "x", "y"), "RSA": ("e", "kty", "n")}.get(jwk.get("kty", ""))
    if members is None or any(not isinstance(jwk.get(m), str) for m in members):
        raise ValueError("지문을 만들 수 없는 JWK")
    raw = json.dumps({m: jwk[m] for m in members}, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode("ascii")


class JwksFetcher:
    """JWKS URL 에서 열쇠를 받아 둔다. safe_http 만 쓰고, 지문 고정이 있으면 그 열쇠만 남긴다."""

    def __init__(self, url: str, *, pins: tuple[str, ...] = (), allow_http: bool = False, lifespan: float = 300.0, timeout: float = 3.0) -> None:
        scheme = url.split(":", 1)[0].lower()
        if scheme == "http":
            if not allow_http or not pins:
                raise ValueError("http JWKS 는 명시 설정(N2SF_OIDC_JWKS_HTTP=1)과 고정 열쇠 지문(N2SF_OIDC_JWKS_PINS)이 있을 때만 받는다")
        elif scheme != "https":
            raise ValueError("JWKS URL 은 https(또는 명시 설정한 내부 http)여야 한다")
        self.url = url
        self.pins = frozenset(pins)
        self.lifespan = lifespan
        self.timeout = timeout
        self._set: jwt.PyJWKSet | None = None
        self._at = 0.0
        self._lock = threading.Lock()

    def _fetch(self) -> jwt.PyJWKSet:
        r = safe_http.call("GET", self.url, timeout=self.timeout, max_bytes=MAX_JWKS_BYTES)
        if r.status_code != 200:
            raise AuthError("invalid")
        doc = r.json()
        keys = [k for k in doc.get("keys", []) if isinstance(k, dict)] if isinstance(doc, dict) else []
        if self.pins:
            keys = [k for k in keys if _pin_ok(k, self.pins)]
        if not keys:
            raise AuthError("invalid")
        return jwt.PyJWKSet.from_dict({"keys": keys})

    def keys(self, *, refresh: bool = False) -> jwt.PyJWKSet:
        with self._lock:
            now = time.monotonic()
            if self._set is None or now - self._at > self.lifespan or (refresh and now - self._at > 30):
                self._set, self._at = self._fetch(), now
            return self._set


def _pin_ok(jwk: dict, pins: frozenset[str]) -> bool:
    try:
        return jwk_thumbprint(jwk) in pins
    except ValueError:
        return False


class TokenVerifier:
    def __init__(self, config: OidcConfig) -> None:
        if not config.algorithms or any(a.upper().startswith("HS") or a == "none" for a in config.algorithms):
            raise ValueError("공개키 서명 알고리즘만 허용한다")
        self.config = config
        self._set = jwt.PyJWKSet.from_dict(config.jwks) if config.jwks else None
        self._fetcher = (JwksFetcher(config.jwks_url, pins=config.jwks_pins, allow_http=config.jwks_allow_http)
                         if (config.jwks_url and not config.jwks) else None)
        if self._set is None and self._fetcher is None:
            raise ValueError("JWKS 파일이나 JWKS URL 이 필요하다")

    def _find(self, kid: str, refresh: bool = False) -> jwt.PyJWK | None:
        if self._set is not None:
            return next((k for k in self._set.keys if k.key_id == kid), None)
        assert self._fetcher is not None
        try:
            return next((k for k in self._fetcher.keys(refresh=refresh).keys if k.key_id == kid), None)
        except (safe_http.UnsafeResponse, ValueError, OSError, jwt.PyJWTError) as exc:
            raise AuthError("invalid") from exc
        except Exception as exc:  # httpx 오류 등: 열쇠를 못 받으면 막는다
            raise AuthError("invalid") from exc

    def _signing_key(self, token: str) -> jwt.PyJWK:
        header = jwt.get_unverified_header(token)
        alg, kid = header.get("alg"), header.get("kid")
        if alg not in self.config.algorithms or not isinstance(kid, str) or header.get("typ") != "JWT":
            raise AuthError("invalid")
        key = self._find(kid) or (self._find(kid, refresh=True) if self._fetcher is not None else None)
        if key is None or (key.algorithm_name and key.algorithm_name != alg):
            raise AuthError("invalid")
        return key

    def verify(self, authorization: str | None, *, required_roles: tuple[str, ...] | None = None) -> Principal:
        if not authorization or not authorization.startswith("Bearer "):
            raise AuthError("missing")
        token = authorization[len("Bearer ") :].strip()
        try:
            key = self._signing_key(token)
            claims = jwt.decode(
                token,
                key.key,
                algorithms=list(self.config.algorithms),
                audience=self.config.audience,
                issuer=self.config.issuer,
                leeway=self.config.leeway_seconds,
                options={"require": REQUIRED_CLAIMS},
            )
        except jwt.ExpiredSignatureError as exc:
            raise AuthError("expired") from exc
        except AuthError:
            raise
        except (jwt.PyJWTError, ValueError, TypeError, KeyError) as exc:
            raise AuthError("invalid") from exc
        if claims.get("typ") != "Bearer" or claims.get("azp") not in self.config.authorized_parties:
            raise AuthError("invalid")
        roles = self._roles(claims)
        allowed_roles = self.config.allowed_roles if required_roles is None else required_roles
        allowed = [r for r in roles if r in allowed_roles]
        if not allowed or not isinstance(claims.get("sub"), str):
            raise AuthError("role")
        terminal = claims.get(TERMINAL_CLAIM)
        if terminal is not None and (not isinstance(terminal, str) or not 0 < len(terminal) <= 128):
            raise AuthError("invalid")
        iat = claims.get("iat")
        return Principal(claims["sub"], allowed[0], tuple(roles), terminal, int(iat) if isinstance(iat, (int, float)) and not isinstance(iat, bool) else None)

    def verify_terminal(self, authorization: str | None, terminal_id: str | None) -> Principal:
        principal = self.verify(authorization)
        if principal.terminal is None or principal.terminal != terminal_id:
            raise AuthError("terminal")
        return principal

    def _roles(self, claims: dict) -> list[str]:
        node: object = claims
        for part in self.config.role_claim.split("."):
            node = node.get(part) if isinstance(node, dict) else None
        return [r for r in node if isinstance(r, str)] if isinstance(node, list) else []
