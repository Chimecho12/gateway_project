"""단말 밖(호스트·관리 쪽)에서 시험 토큰을 발급한다(R2-H1).

단말(lab/terminal, terminal 컨테이너, 단말 VM)은 발급자 비밀 JWK 를 갖지 않는다. 이 도구는 provision 이 호스트에 남긴
state/issuer/issuer_key.json 으로 시나리오가 요구하는 역할의 짧은 수명 토큰을 만들고, 스크립트는 실행 때만 넘긴다.
  local 모드  : 환경 변수(N2SF_TOKEN 등)
  docker 모드 : docker compose exec -e N2SF_TOKEN terminal ... (환경 변수 이름만 전달)
실제 Keycloak 을 쓸 때는 이 도구 대신 Keycloak 에서 받은 토큰을 같은 환경 변수에 넣는다.

역할(kind)
  user          user-001, n2sf-user                         (단말 결속 클레임 n2sf_tid 포함)
  experimenter  user-001, n2sf-user + n2sf-experimenter     (단말 결속 클레임 포함)
  admin         admin-001, n2sf-admin                       (control 관리 API)
  admin-author  user-001, n2sf-admin                        (같은 계정이면 역할이 달라도 승인 거부 확인용)
  user-noagent  user-001, n2sf-user                         (에이전트 없는 시험 단말 TERM-LAB-900 에 결속, B-DEV 시나리오 DV01)
  auditor       auditor-001, n2sf-auditor                   (사후 표본 감사 열람, control /admin/dp-audit/*)

사용
  python -m lab.tools.token --role user                     토큰 한 줄
  python -m lab.tools.token env [--ttl 900]                 export 줄(eval "$(...)")
  python -m lab.tools.token file --out PATH                 {"user": ..., ...} JSON(마운트한 토큰 파일, N2SF_TOKEN_FILE)
한계(로컬 모드): 단말·서비스·발급자 열쇠가 한 호스트에 있으므로 역할 통제는 호스트 사용자에 대한 보호가 아니다.
"""
from __future__ import annotations

import argparse
import json
import os
import shlex
from pathlib import Path

from backend.common.oidc import ADMIN_ROLE, AUDITOR_ROLE, EXPERIMENTER_ROLE, TERMINAL_CLAIM
from lab import config
from lab.tools import issuer

KINDS: dict[str, tuple[str, tuple[str, ...], bool]] = {
    "user": ("user-001", ("n2sf-user",), True),
    "experimenter": ("user-001", ("n2sf-user", EXPERIMENTER_ROLE), True),
    "admin": ("admin-001", (ADMIN_ROLE,), False),
    "admin-author": ("user-001", (ADMIN_ROLE,), False),
    "user-noagent": ("user-001", ("n2sf-user",), True),
    "auditor": ("auditor-001", (AUDITOR_ROLE,), False),
}
FIXED_TERMINAL = {"user-noagent": config.NOAGENT_TERMINAL_ID}  # 단말 결속 클레임을 늘 이 단말로
DEFAULT_TTL = 900


def mint_kind(private_jwk: dict, kind: str, *, ttl: int = DEFAULT_TTL, terminal_id: str | None = None) -> str:
    sub, roles, bound = KINDS[kind]
    extra = {TERMINAL_CLAIM: FIXED_TERMINAL.get(kind) or terminal_id or config.TERMINAL_ID} if bound else None
    return issuer.mint(private_jwk, sub, roles, ttl=ttl, extra=extra)


def mint_all(issuer_state: Path, *, ttl: int = DEFAULT_TTL, terminal_id: str | None = None) -> dict[str, str]:
    private = issuer.load_private(issuer_state)
    return {kind: mint_kind(private, kind, ttl=ttl, terminal_id=terminal_id) for kind in KINDS}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", nargs="?", default="token", choices=["token", "env", "file"])
    ap.add_argument("--role", default="user", choices=sorted(KINDS))
    ap.add_argument("--issuer-state", default=os.environ.get("N2SF_ISSUER_STATE", "state/issuer"))
    ap.add_argument("--ttl", type=int, default=DEFAULT_TTL)
    ap.add_argument("--terminal-id", default=None)
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    state = Path(a.issuer_state)
    if a.cmd == "token":
        print(mint_kind(issuer.load_private(state), a.role, ttl=a.ttl, terminal_id=a.terminal_id))
        return
    tokens = mint_all(state, ttl=a.ttl, terminal_id=a.terminal_id)
    if a.cmd == "env":
        for kind, value in tokens.items():
            print(f"export {config.TOKEN_ENV[kind]}={shlex.quote(value)}")
        return
    if not a.out:
        ap.error("file 은 --out 이 필요하다")
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(tokens, indent=1), encoding="utf-8", newline="\n")
    print(f"토큰 {len(tokens)}개를 {out} 에 썼다(수명 {a.ttl}초)")


if __name__ == "__main__":
    main()
