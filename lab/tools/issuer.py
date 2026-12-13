"""시험 발급자(OIDC 액세스 토큰 모사, FR-GW-03 시험용).

실제 Keycloak 대신 provision 이 만든 시험 열쇠(Ed25519, JWK)로 표준 JWT 액세스 토큰을 만든다.
core 는 같은 발급자의 공개 JWKS 로만 검증하므로, 실제 Keycloak 으로 바꿀 때는
N2SF_OIDC_ISSUER, N2SF_OIDC_AUDIENCE, N2SF_OIDC_JWKS_URL 만 바꾸면 된다.

토큰 받기(호스트·관리 쪽에서만. 단말에는 이 열쇠를 두지 않는다, R2-H1)
  python -m lab.tools.issuer token --sub user-001 --role n2sf-user            (state/issuer 의 열쇠 사용)
  python -m lab.tools.issuer token --sub user-001 --role n2sf-user --ttl -60  (만료 토큰, AU01 시험)
시나리오 역할별 토큰은 lab.tools.token 이 만든다.
"""
from __future__ import annotations

import argparse
import time
from pathlib import Path

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jwt.algorithms import OKPAlgorithm

from backend.common.oidc import EXPERIMENTER_ROLE, TERMINAL_CLAIM
from lab import config
from lab.store import read_json

ISSUER = "https://issuer.n2sf.test/realms/n2sf"
AUDIENCE = "n2sf-gateway"
ALGORITHM = "EdDSA"
ROLES = ("n2sf-user", "n2sf-admin", "n2sf-auditor")
KEY_FILE = "issuer_key.json"


def generate(kid: str = "TEST-ISSUER-01") -> tuple[dict, dict]:
    """(비밀 JWK, 공개 JWKS)."""
    key = Ed25519PrivateKey.generate()
    meta = {"kid": kid, "alg": ALGORITHM, "use": "sig"}
    private = {**OKPAlgorithm.to_jwk(key, as_dict=True), **meta}
    public = {**OKPAlgorithm.to_jwk(key.public_key(), as_dict=True), **meta}
    return private, {"keys": [public]}


def mint(
    private_jwk: dict,
    sub: str,
    roles: list[str] | tuple[str, ...] = ("n2sf-user",),
    *,
    ttl: int = 300,
    issuer: str = ISSUER,
    audience: str = AUDIENCE,
    now: float | None = None,
    extra: dict | None = None,
) -> str:
    iat = int(now if now is not None else time.time())
    claims = {
        "iss": issuer,
        "aud": audience,
        "sub": sub,
        "iat": iat,
        "exp": iat + ttl,
        "typ": "Bearer",
        "azp": "n2sf-terminal",
        "realm_access": {"roles": list(roles)},
        **(extra or {}),
    }
    return jwt.encode(claims, jwt.PyJWK(private_jwk).key, algorithm=ALGORITHM, headers={"kid": private_jwk["kid"]})


def load_private(state: Path) -> dict:
    return read_json(state / KEY_FILE)


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("token")
    t.add_argument("--state", default="state/issuer")
    t.add_argument("--sub", default="user-001")
    t.add_argument("--role", action="append", default=None)
    t.add_argument("--ttl", type=int, default=300)
    t.add_argument("--terminal-id", default=config.TERMINAL_ID)
    a = ap.parse_args()
    roles = a.role or ["n2sf-user"]
    extra = {TERMINAL_CLAIM: a.terminal_id} if {"n2sf-user", EXPERIMENTER_ROLE}.intersection(roles) else None
    print(mint(load_private(Path(a.state)), a.sub, roles, ttl=a.ttl, extra=extra))


if __name__ == "__main__":
    main()
