#!/usr/bin/env bash
# Keycloak 실검증(--profile iam). core·control 이 Keycloak 을 발급자로 쓰게 띄우고, 단말 망(zone_a) 안에서 계정별 토큰을 받아 확인한다.
#   lab-user A01 PASS / 토큰 없음·변조 B-AUT / 단말 결속(R1-L2: 같은 단말 PASS, 다른 단말 B-AUT)
#   판정 기록 조회: lab-user 403, lab-admin 200 / 서명된 실험 정책(plain_allowed)에서 lab-experimenter C02 평문 PASS, lab-user 평문 B-PTH
#   정지된 목적지 재개: lab-admin 요청, lab-admin 자기 승인 거부, lab-admin2 승인 → active
#   업무 단말 화면 로그인(Keycloak 모드, lab.terminal.login): 비밀번호 부여·갱신 토큰, 실험자 역할, 관리자 계정·틀린 비밀번호 거부
#   조작·조회 기록(/v1/audit)과 증적 내보내기(/v1/evidence/export): lab-admin 200·사슬 이상 없음, lab-user 403
# 사용: bash scripts/iam_check.sh   (비대화식. 상태는 .run/iam_check/ 에 새로 만들고 끝나면 지운다)
# 중단된 검증 정리: bash scripts/iam_check.sh --down
# 비밀번호는 provision 이 만든 state/iam/keycloak.env 에서 읽어 표준 입력으로만 넘기고, 토큰은 셸 변수로만 둔다(화면·로그에 찍지 않음).
# JWKS 는 경계 내부 http 라서 명시 설정(N2SF_OIDC_JWKS_HTTP=1)과 지문 고정(N2SF_OIDC_JWKS_PINS)으로만 받는다.
# N2SF_EXPECTED_JWKS_PINS 가 있으면 독립적으로 확보한 지문과 대조한다. 비워 두면 새 실습 렐름에서 읽은 지문을 쓴다.
set -uo pipefail
cd "$(dirname "$0")/.."
export PYTHONIOENCODING=utf-8 MSYS_NO_PATHCONV=1
export N2SF_LAB_ONLY=1  # 시험 조립 명시: lab-admin 초안 → lab-admin2 승인을 한 실행기가 한다(lab.tools.policy apply, W4 A-H2)
if [ -z "${PYTHON:-}" ]; then
  if [ -x .venv/Scripts/python.exe ]; then PYTHON=.venv/Scripts/python; elif [ -x .venv/bin/python ]; then PYTHON=.venv/bin/python; else PYTHON=python3; fi
fi
export PYTHON
PY="$PYTHON"
WORK=.run/iam_check
export N2SF_STATE_ROOT="./$WORK/state" S_STORE="./$WORK/audit" COMPOSE_PROJECT_NAME=n2sf-iam-check
DC="docker compose -f docker-compose.yml --profile iam"
CTL=http://127.0.0.1:8087
FAIL=0
T0=$(date +%s)
step() { local name="$1" rc="$2"; if [ "$rc" -eq 0 ]; then echo "[통과] $name"; else echo "[실패] $name"; FAIL=$((FAIL+1)); fi; }
elapsed() { echo "$(( $(date +%s) - T0 ))s"; }
source scripts/check_cleanup.sh
PROJECT_FILTER="label=com.docker.compose.project=$COMPOSE_PROJECT_NAME"
cleanup() {
  unset N2SF_TOKEN N2SF_TOKEN_EXPERIMENTER N2SF_TOKEN_ADMIN N2SF_TOKEN_ADMIN_AUTHOR N2SF_TOKEN_NOAGENT
  check_cleanup_owned "$PROJECT_FILTER" "$PROJECT_FILTER"
}
if [ "${1:-}" = "--down" ]; then
  cleanup
  exit $?
fi

echo "=== iam_check 시작 $(date -u +%Y-%m-%dT%H:%M:%SZ)"
docker info --format '{{.ServerVersion}}' >/dev/null 2>&1 || { echo "[실패] Docker 엔진에 닿지 않는다"; echo "=== iam_check 결과 fail=1"; exit 1; }
containers=$(docker ps -aq --filter "$PROJECT_FILTER") || exit 1
networks=$(docker network ls -q --filter "$PROJECT_FILTER") || exit 1
if [ -n "$containers$networks" ] || [ -e "$WORK" ]; then
  echo "[실패] 이전 검증 잔재: 실행을 종료한 뒤 bash scripts/iam_check.sh --down 으로 정리한다"
  echo "=== iam_check 결과 fail=1"; exit 1
fi
if curl -s --max-time 2 "$CTL/healthz" >/dev/null; then
  echo "[실패] 127.0.0.1:8087 이 쓰이고 있다"
  echo "=== iam_check 결과 fail=1"; exit 1
fi
mkdir -p .run
mkdir "$WORK" || exit 1
check_owner_init || exit 1
trap 'finish_check "$?" iam_check' EXIT
mkdir "$WORK/audit" || exit 1

"$PY" -m lab.tools.provision --out "$WORK/state" >/dev/null; step "provision(새 상태, lab 계정 비밀번호 무작위 생성)" $?
mkdir -p "$WORK/state/control_data" "$WORK/state/obs"
for s in core egress pathmon node node_int agent; do mkdir -p "$WORK/state/runtime/$s"; done
mkdir -p "$WORK/state/terminals"
KCENV="$WORK/state/iam/keycloak.env"
pw() { grep "^$1=" "$KCENV" | head -1 | cut -d= -f2-; }  # 값은 변수로만 쓴다

# 비밀번호 주입이 없으면 Keycloak 이 기동을 거부하는지(자리표시자 글자가 비밀번호가 되는 것을 막음)
docker run --rm --network none --entrypoint /bin/sh quay.io/keycloak/keycloak:26.8.2@sha256:7e66a96e4739239070aeaf72e4c5decf0f7f682cfc725b9f7ea2b336eaba38b3 \
  -c "$($PY -c "import yaml,sys; d=yaml.safe_load(open('docker-compose.yml',encoding='utf-8')); print(d['services']['keycloak']['entrypoint'][2].replace('\$\$','\$'))")" kc start-dev >/dev/null 2>&1
[ $? -eq 64 ]; step "비밀번호 주입 없는 Keycloak 기동 거부(종료 코드 64)" $?

# 1) Keycloak 과 단말 먼저 띄워 서명 열쇠 지문을 얻는다
$DC up -d --build keycloak terminal >/dev/null 2>&1; step "keycloak·terminal 기동" $?
pins=""
KC_ID=$($DC ps -q keycloak); TERM_ID=$($DC ps -q terminal)
for _ in $(seq 1 90); do
  pins=$(docker exec "$TERM_ID" python3 -m lab.tools.kc_token pins 2>/dev/null) && [ -n "$pins" ] && break
  [ "$(docker inspect -f '{{.State.Running}}' "$KC_ID" 2>/dev/null)" = true ] || { docker logs --tail 3 "$KC_ID" 2>&1 | sed 's/^/  keycloak: /'; break; }
  sleep 2
done
[ -n "$pins" ]; rc=$?
step "Keycloak 렐름 준비와 서명 열쇠 지문 확인 ($(elapsed))" "$rc"
if [ "$rc" -ne 0 ]; then exit 1; fi
if [ -n "${N2SF_EXPECTED_JWKS_PINS:-}" ]; then
  [ "$pins" = "$N2SF_EXPECTED_JWKS_PINS" ] || { step "독립 설정 지문과 렐름 지문 대조" 1; exit 1; }
  pins="$N2SF_EXPECTED_JWKS_PINS"
fi
export N2SF_OIDC_ISSUER=http://keycloak:8080/realms/n2sf N2SF_OIDC_AUDIENCE=n2sf-gateway N2SF_OIDC_ALGORITHMS=RS256 \
  N2SF_OIDC_JWKS_URL=http://keycloak:8080/realms/n2sf/protocol/openid-connect/certs N2SF_OIDC_JWKS_HTTP=1 N2SF_OIDC_JWKS_PINS="$pins"

# 2) 나머지 서비스(core·control 이 Keycloak 을 발급자로)
$DC up -d --build --wait --wait-timeout 240 >/dev/null 2>&1; rc=$?
step "서비스 기동(core·control 발급자 = Keycloak, 단말 클레임 필수) ($(elapsed))" "$rc"
if [ "$rc" -ne 0 ]; then exit 1; fi
CORE_ID=$($DC ps -q gateway_core)

kc() { pw "$2" | docker exec -i "$TERM_ID" python3 -m lab.tools.kc_token token --user "$1" 2>/dev/null; }
tokens() {
  T_USER=$(kc lab-user N2SF_KC_PW_LAB_USER); T_EXP=$(kc lab-experimenter N2SF_KC_PW_LAB_EXPERIMENTER)
  T_ADM=$(kc lab-admin N2SF_KC_PW_LAB_ADMIN); T_ADM2=$(kc lab-admin2 N2SF_KC_PW_LAB_ADMIN2)
  [ -n "$T_USER" ] && [ -n "$T_EXP" ] && [ -n "$T_ADM" ] && [ -n "$T_ADM2" ]
}
tokens; step "단말 망 안에서 네 계정 토큰 받기(비밀번호는 표준 입력)" $?
wrong=$(printf 'x%.0s' $(seq 1 20) | docker exec -i "$TERM_ID" python3 -m lab.tools.kc_token token --user lab-user >/dev/null 2>&1; echo $?)
[ "$wrong" != 0 ]; step "틀린 비밀번호는 토큰을 받지 못함" $?

# 2b) 업무 단말 화면 로그인(Keycloak 모드). 단말 컨테이너 안에서 화면 서버와 같은 코드로 로그인·갱신한다(토큰은 찍지 않는다)
LOGIN_URL=http://keycloak:8080/realms/n2sf/protocol/openid-connect/token
login_check() { docker exec -i -e N2SF_LOGIN_URL="$LOGIN_URL" "$TERM_ID" python3 -m lab.terminal.login check --user "$1" 2>/dev/null; }
r=$(pw N2SF_KC_PW_LAB_USER | login_check lab-user); echo "  단말 화면 로그인 lab-user: $r"
echo "$r" | grep -q '"refreshed": true' && echo "$r" | grep -q '"experimenter": false' && echo "$r" | grep -q '"tid": true'
step "단말 화면 로그인 lab-user(비밀번호 부여, 갱신 토큰으로 교체, 단말 클레임)" $?
r=$(pw N2SF_KC_PW_LAB_EXPERIMENTER | login_check lab-experimenter); echo "$r" | grep -q '"experimenter": true'
step "단말 화면 로그인 lab-experimenter 는 실험자 역할" $?
r=$(pw N2SF_KC_PW_LAB_ADMIN | login_check lab-admin); echo "  관리자 계정: $r"; echo "$r" | grep -q '"login": "refused"'
step "관리자 계정은 업무 단말 화면에 로그인하지 않음" $?
r=$(printf 'x%.0s' $(seq 1 20) | login_check lab-user); echo "$r" | grep -q '"code": "login_failed"'
step "단말 화면 로그인 틀린 비밀번호 거부" $?
N2SF_TOKEN="$T_USER" N2SF_TOKEN_EXPERIMENTER="$T_EXP" N2SF_TOKEN_ADMIN="$T_ADM" "$PY" - <<'EOF'
import base64, json, os, sys
def claims(t):
    p = t.split(".")[1]; return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
tokens = [os.environ[k] for k in ("N2SF_TOKEN", "N2SF_TOKEN_EXPERIMENTER", "N2SF_TOKEN_ADMIN")]
if not all(t.count(".") == 2 for t in tokens):
    print("  토큰 없음"); sys.exit(1)
u, e, a = (claims(t) for t in tokens)
ok = all("n2sf-gateway" in (c.get("aud") if isinstance(c.get("aud"), list) else [c.get("aud")]) for c in (u, e, a))
ok &= all(c.get("typ") == "Bearer" and c.get("azp") == "n2sf-terminal" for c in (u, e, a))
ok &= u.get("iss") == "http://keycloak:8080/realms/n2sf" and bool(u.get("sub"))
ok &= "n2sf-user" in u["realm_access"]["roles"] and "n2sf-admin" not in u["realm_access"]["roles"]
ok &= "n2sf-experimenter" in e["realm_access"]["roles"] and "n2sf-admin" in a["realm_access"]["roles"]
ok &= u.get("n2sf_tid") == "TERM-LAB-001" and e.get("n2sf_tid") == "TERM-LAB-001" and "n2sf_tid" not in a
print("  토큰 클레임: aud n2sf-gateway, iss keycloak, 역할(user/experimenter/admin), n2sf_tid(사용자·실험자만) 확인" if ok else "  토큰 클레임 불일치")
sys.exit(0 if ok else 1)
EOF
step "토큰 용도·클라이언트·대상·역할·단말 클레임 확인" $?
printf '%s\n' "$T_USER" | docker exec -i "$CORE_ID" python3 -c '
from dataclasses import replace
import sys
from backend.common.oidc import AuthError, TokenVerifier
from lab import config
from lab.services.runtime import oidc_config
authorization = "Bearer " + sys.stdin.readline().strip()
trusted = oidc_config(config.STATE_DIR)
assert trusted.issuer == "http://keycloak:8080/realms/n2sf"
TokenVerifier(trusted).verify_terminal(authorization, config.TERMINAL_ID)
try:
    TokenVerifier(replace(trusted, jwks_pins=("A" * 43,))).verify_terminal(authorization, config.TERMINAL_ID)
except AuthError as exc:
    sys.exit(0 if exc.reason == "invalid" else 1)
sys.exit(1)'
step "실제 서명 토큰이 맞는 지문으로 통과하고 다른 지문으로 거부됨" $?

# 3) 게이트웨이 판정
term() { docker exec -e N2SF_TOKEN -e N2SF_TOKEN_EXPERIMENTER "$TERM_ID" python3 "$@"; }
export N2SF_TOKEN="$T_USER" N2SF_TOKEN_EXPERIMENTER="$T_EXP"
term -m lab.terminal.run A01 >/dev/null 2>&1; step "lab-user A01 PASS" $?
probe() { term -m lab.terminal.probe "$@" 2>/dev/null; }
has() { echo "$1" | "$PY" -c "import json,sys; t=sys.stdin.read().strip(); d=json.loads(t) if t.startswith('{') else {}; sys.exit(0 if d.get('action')=='$2' and '$3' in d.get('codes',[]) else 1)"; }
r=$(probe --no-token); echo "  토큰 없음: $r"; has "$r" BLOCK B-AUT; step "토큰 없음 B-AUT" $?
r=$(probe --tamper); echo "  변조 토큰: $r"; has "$r" BLOCK B-AUT; step "변조 토큰 B-AUT" $?
r=$(probe --terminal-id TERM-LAB-001); has "$r" PASS PASS; step "단말 결속: 토큰 n2sf_tid 와 같은 단말 PASS(R1-L2)" $?
r=$(probe --terminal-id TERM-LAB-999); echo "  다른 단말: $r"; has "$r" BLOCK B-AUT; step "단말 결속: 다른 단말 ID B-AUT(R1-L2)" $?
r=$(N2SF_TOKEN="$T_ADM" probe); echo "  단말 클레임 없는 토큰: $r"; has "$r" BLOCK B-AUT; step "단말 클레임 없는 토큰 B-AUT" $?

# 4) 관리 API(control, 127.0.0.1:8087). 토큰은 표준 입력 헤더로만
api() { printf 'authorization: Bearer %s\n' "$1" | curl -s -o "$WORK/api.json" -w '%{http_code}' --max-time 10 -H @- "${@:3}" "$CTL$2"; }
c=$(api "$T_USER" "/v1/verdicts?limit=5"); echo "  lab-user 판정 기록 조회 $c"; [ "$c" = 403 ]; step "lab-user 판정 기록 조회 403" $?
c=$(api "$T_ADM" "/v1/verdicts?limit=5"); n=$("$PY" -c "import json,sys; print(json.load(open(sys.argv[1],encoding='utf-8')).get('count',0))" "$WORK/api.json" 2>/dev/null)
echo "  lab-admin 판정 기록 조회 $c (${n}건)"; [ "$c" = 200 ] && [ "${n:-0}" -gt 0 ]; step "lab-admin 판정 기록 조회 성공" $?
"$PY" -c "
import json, sys
raw = open(sys.argv[1], encoding='utf-8').read()
bad = [w for w in ('TERM-LAB-001', '짧게 요약해 주세요') if w in raw]
sys.exit(1 if bad else 0)" "$WORK/api.json"; step "판정 기록 응답에 단말 ID 원값·요청 원문 없음" $?
c=$(api "$T_USER" "/v1/audit?limit=5"); [ "$c" = 403 ]; step "lab-user 조작 기록 열람 403" $?
c=$(api "$T_ADM" "/v1/evidence/export?format=csv"); echo "  lab-admin 증적 내보내기(CSV) $c"
[ "$c" = 200 ] && head -1 "$WORK/api.json" | grep -q control_id; step "lab-admin 증적 내보내기 CSV" $?
c=$(api "$T_ADM" "/v1/audit?limit=50"); "$PY" -c "
import json, sys
d = json.load(open(sys.argv[1], encoding='utf-8'))
kinds = {r['kind'] for r in d['rows']}
ok = d['trail']['verify']['ok'] and {'verdict_query', 'access_denied', 'evidence_export'} <= kinds
sys.exit(0 if ok else 1)" "$WORK/api.json"; rc=$?
echo "  lab-admin 조작 기록 열람 $c"; [ "$c" = 200 ] && [ "$rc" = 0 ]; step "조작·조회 기록: 조회·권한 없음·내보내기가 사슬(이상 없음)에 남음" $?

# 5) 서명된 실험 정책 구간(plain_allowed): 실험자 평문 PASS, 일반 사용자 평문 B-PTH
tokens >/dev/null; export N2SF_TOKEN="$T_USER" N2SF_TOKEN_EXPERIMENTER="$T_EXP"
# 정책 판은 control 초안(lab-admin) → 승인(lab-admin2) → 관리 PC 서명(결정 4). 토큰은 Keycloak 에서 받은 것만 넘긴다
padm() { N2SF_TOKEN_ADMIN_AUTHOR="$T_ADM" N2SF_TOKEN_ADMIN="$T_ADM2" N2SF_CONTROL_URL="$CTL" "$PY" -m lab.tools.policy "$@" --state "$WORK/state" --live "$WORK/state/policy_live"; }
padm apply plain_allowed >/dev/null; step "실험 정책 plain_allowed: lab-admin 초안 → lab-admin2 승인 → 관리 PC 서명·적용" $?
sleep 3
term -m lab.terminal.run C02 --experimenter >/dev/null 2>&1; step "lab-experimenter C02 평문 PASS" $?
r=$(probe --transport plain); echo "  lab-user 평문: $r"; has "$r" BLOCK B-PTH; step "lab-user 평문 B-PTH" $?
padm apply default >/dev/null; step "기본 정책으로 복귀(2인 승인)" $?
# GOV-POL-01: 같은 Keycloak 계정의 작성·승인은 거부, 승인 안 된 초안은 관리 PC 도구가 서명하지 않는다
did=$(padm propose ohttp_only --reason iam_check | sed -n 's/^초안 \(D[0-9]*\):.*/\1/p')
c=$(api "$T_ADM" "/admin/policy/drafts/$did/approve" -X POST); echo "  lab-admin 자기 초안 $did 승인 $c"
[ -n "$did" ] && [ "$c" = 403 ]; step "정책 초안: 같은 계정(lab-admin) 승인 403(GOV-POL-01)" $?
padm sign "$did" >/dev/null 2>&1; [ $? -ne 0 ]; step "승인 안 된 초안은 관리 PC 도구가 서명하지 않음" $?
c=$(api "$T_ADM2" "/admin/policy/drafts/$did/reject" -X POST -H 'content-type: application/json' --data '{"reason":"iam_check"}'); [ "$c" = 200 ]; step "lab-admin2 가 초안 거절" $?

# 6) 정지 → lab-admin 재개 요청 → 같은 사람 승인 거부 → lab-admin2 승인
tokens >/dev/null
c=$(api "$T_ADM" "/v1/destinations/ext-ai/suspend" -X POST -H 'content-type: application/json' --data '{"reason":"iam_check"}')
echo "  lab-admin 정지 $c"; [ "$c" = 200 ] || [ "$c" = 202 ]; step "lab-admin 이 ext-ai 정지" $?
out=$(N2SF_TOKEN="$T_ADM" N2SF_TOKEN_ADMIN_AUTHOR="$T_ADM" N2SF_TOKEN_ADMIN="$T_ADM2" N2SF_CONTROL_URL="$CTL" \
  N2SF_STATE="$(pwd)/$WORK/state/terminal" "$PY" -m lab.terminal.attack resume ext-ai 2>&1); rc=$?
echo "$out" | sed 's/^/  /'
step "lab-admin 재개 요청·자기 승인 403·lab-admin2 승인 200·active 복귀" $rc

echo "걸린 시간 $(elapsed)"
[ "$FAIL" -eq 0 ]
