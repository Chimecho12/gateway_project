#!/usr/bin/env bash
# 단말 토큰을 단말 밖(호스트·관리 쪽)에서 발급해 이 셸에만 둔다(R2-H1). source 해서 쓴다.
# 발급자 비밀 JWK 는 state/issuer(호스트)에만 있고 terminal 컨테이너·단말 VM 에는 붙이지 않는다.
#   issue_tokens            N2SF_TOKEN, N2SF_TOKEN_EXPERIMENTER, N2SF_TOKEN_ADMIN, N2SF_TOKEN_ADMIN_AUTHOR 를 export
#   term_env_args           docker compose exec 에 붙일 -e 인자(단말 시나리오가 쓰는 토큰만: 사용자·실험자·에이전트 없는 시험 단말). 값은 명령줄에 쓰지 않고
#                           이름만 넘겨 docker 가 이 셸의 환경에서 읽게 한다(프로세스 목록에 토큰이 보이지 않게)
# 실제 Keycloak 을 쓸 때는 미리 같은 이름의 환경 변수를 채워 두면 발급하지 않는다(N2SF_TOKEN_SOURCE=env, scripts/iam_check.sh).
# 한계(로컬 모드): 단말·서비스·발급자 열쇠가 한 호스트에 있으므로 역할 통제는 호스트 사용자에 대한 보호가 아니다.
issue_tokens() {
  if [ "${N2SF_TOKEN_SOURCE:-issuer}" = "env" ]; then
    [ -n "${N2SF_TOKEN:-}" ] || { echo "N2SF_TOKEN_SOURCE=env 인데 N2SF_TOKEN 이 없다" >&2; return 2; }
    return 0
  fi
  local out
  out="$("${PY:-python3}" -m lab.tools.token env --issuer-state "${N2SF_ISSUER_STATE:-state/issuer}" --ttl "${N2SF_TOKEN_TTL:-900}")" \
    || { echo "토큰 발급 실패(호스트의 ${N2SF_ISSUER_STATE:-state/issuer} 확인)" >&2; return 2; }
  eval "$out"
}
term_env_args() {
  printf -- '-e N2SF_TOKEN -e N2SF_TOKEN_EXPERIMENTER -e N2SF_TOKEN_NOAGENT'
}
