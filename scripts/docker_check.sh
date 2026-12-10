#!/usr/bin/env bash
# Docker Compose 실검증(단일 PC). 새 상태 폴더로 처음부터 띄워 회귀 22건·공격 22건·경로표·관리 화면을 확인하고 정리한다.
#   provision → docker compose build → up -d --wait → 건강·하드닝·단말 사슬 확인 → suite.sh docker(22) → attacks.sh docker(22)
#   → path_table.sh docker(불일치 0) → control 화면(127.0.0.1:8087)·판정 기록 API(관리자 토큰) → 검증 자원 정리
# 사용: bash scripts/docker_check.sh            (Git Bash 또는 Linux, 비대화식)
#       N2SF_KEEP_UP=1 bash scripts/docker_check.sh   검증 뒤 내리지 않고 남겨 둔다(화면 찍기용. 끝나면 bash scripts/docker_check.sh --down)
# 상태는 저장소의 state/ 를 건드리지 않고 .run/docker_check/ 에 새로 만든다(N2SF_STATE_ROOT). 토큰·비밀번호·열쇠 값은 출력하지 않는다.
# 전용 compose 프로젝트 n2sf-check 의 실행 표식이 일치할 때만 내린다.
# 호스트 명령은 PYTHON(기본: .venv 가 있으면 그것, 없으면 python3), 컨테이너 안 명령은 python3 이다(R2-L4).
set -uo pipefail
cd "$(dirname "$0")/.."
export PYTHONIOENCODING=utf-8 MSYS_NO_PATHCONV=1
if [ -z "${PYTHON:-}" ]; then
  if [ -x .venv/Scripts/python.exe ]; then PYTHON=.venv/Scripts/python; elif [ -x .venv/bin/python ]; then PYTHON=.venv/bin/python; else PYTHON=python3; fi
fi
export PYTHON
PY="$PYTHON"
WORK=.run/docker_check
export N2SF_STATE_ROOT="./$WORK/state" S_STORE="./$WORK/audit"
export COMPOSE_PROJECT_NAME=n2sf-check
DC="docker compose -f docker-compose.yml"
FAIL=0
T0=$(date +%s)
step() { local name="$1" rc="$2"; if [ "$rc" -eq 0 ]; then echo "[통과] $name"; else echo "[실패] $name"; FAIL=$((FAIL+1)); fi; }
elapsed() { echo "$(( $(date +%s) - T0 ))s"; }
source scripts/check_cleanup.sh

PROJECT_FILTER="label=com.docker.compose.project=$COMPOSE_PROJECT_NAME"
if [ "${1:-}" = "--down" ]; then
  check_cleanup_owned "$PROJECT_FILTER" "$PROJECT_FILTER"
  exit $?
fi

cleanup() {
  if [ "${N2SF_KEEP_UP:-0}" = "1" ]; then
    echo "N2SF_KEEP_UP=1: 띄운 채로 둔다. 화면 http://127.0.0.1:8087/ui/admin/ , 내리기: bash scripts/docker_check.sh --down"
  else
    check_cleanup_owned "$PROJECT_FILTER" "$PROJECT_FILTER"
  fi
}

echo "=== docker_check 시작 $(date -u +%Y-%m-%dT%H:%M:%SZ)"
docker info --format '{{.ServerVersion}}' >/dev/null 2>&1 || { echo "[실패] Docker 엔진에 닿지 않는다"; echo "=== docker_check 결과 fail=1"; exit 1; }
containers=$(docker ps -aq --filter "$PROJECT_FILTER") || exit 1
networks=$(docker network ls -q --filter "$PROJECT_FILTER") || exit 1
if [ -n "$containers$networks" ] || [ -e "$WORK" ]; then
  echo "[실패] 이전 검증 잔재: 실행을 종료한 뒤 bash scripts/docker_check.sh --down 으로 정리한다"
  echo "=== docker_check 결과 fail=1"; exit 1
fi
if curl -s --max-time 2 http://127.0.0.1:8087/healthz >/dev/null; then
  echo "[실패] 127.0.0.1:8087 을 다른 프로세스가 쓰고 있다(local_up.sh 를 먼저 내린다)"
  echo "=== docker_check 결과 fail=1"; exit 1
fi
mkdir -p .run
mkdir "$WORK" || exit 1
check_owner_init || exit 1
trap 'finish_check "$?" docker_check' EXIT
mkdir "$WORK/audit"

# 1) 새 상태
"$PY" -m lab.tools.provision --out "$WORK/state" >/dev/null; step "provision(새 상태 $WORK/state)" $?
mkdir -p "$WORK/state/control_data" "$WORK/state/obs"
for s in core egress pathmon node node_int agent; do mkdir -p "$WORK/state/runtime/$s"; done
mkdir -p "$WORK/state/terminals"

# 2) 화면 빌드 결과(없으면 만든다. dist 는 커밋하지 않는다)
if [ ! -f frontend/dist/admin/index.html ]; then
  if command -v npm >/dev/null 2>&1; then
    (cd frontend && npm ci --no-audit --no-fund >/dev/null 2>&1 && npm run build >/dev/null 2>&1); step "화면 빌드(frontend/dist)" $?
  else
    step "화면 빌드(npm 없음)" 1
  fi
fi

# 3) 이미지와 기동
$DC build >/dev/null 2>&1; step "docker compose build" $?
$DC up -d --wait --wait-timeout 240 >/dev/null 2>&1; rc=$?
step "docker compose up -d --wait ($(elapsed))" $rc
# compose ps 는 이 PC 에서 한 번에 수 초라 한 번만 읽어 둔다(서비스 상태와 컨테이너 ID)
PS=$($DC ps --format '{{.Service}} {{.State}} {{.Health}} {{.ID}}' | sort)
echo "$PS" | awk '{print "  " $1, $2, (NF==4 ? $3 : "")}'
unhealthy=$(echo "$PS" | awk '$1!="terminal" && $3!="healthy"' | wc -l)
step "건강 확인(terminal 밖 모든 서비스 healthy)" "$unhealthy"
IDS=$(echo "$PS" | awk '{print $NF}')
svc_id() { echo "$PS" | awk -v s="$1" '$1==s {print $NF}'; }
CONTROL_ID=$(svc_id control); TERMINAL_ID=$(svc_id terminal)

# 4) 하드닝·배치 확인(R2-M7, R2-M4)
hard=0
for c in $IDS; do
  name=$(docker inspect -f '{{.Name}}' "$c")
  line=$(docker inspect -f '{{.Config.User}}|{{.HostConfig.ReadonlyRootfs}}|{{.HostConfig.CapDrop}}|{{.HostConfig.SecurityOpt}}' "$c")
  case "$line" in "10001:10001|true|[ALL]|[no-new-privileges:true]") ;; *) echo "  하드닝 위반 $name $line"; hard=1 ;; esac
done
step "모든 앱 컨테이너 uid 10001·read_only·cap_drop ALL·no-new-privileges" $hard
docker exec "$(svc_id gateway_core)" python3 -c "
import errno, tempfile
try:
    with tempfile.TemporaryFile(dir='/policy'):
        pass
except OSError as exc:
    if exc.errno != errno.EROFS:
        raise
else:
    raise SystemExit('core 가 정책 묶음 폴더에 쓸 수 있다')
with tempfile.TemporaryFile(dir='/data/policy-status'):
    pass"
step "core 정책 묶음 읽기 전용 및 정지 상태 폴더 쓰기 확인" $?
# 단말 사슬(D4): 단말 인증서 열쇠는 단말·에이전트에만, 서버 인증서 열쇠는 core·에이전트 수신에만. 등록부는 에이전트 수신만 쓴다
AGENT_ID=$(svc_id terminal_agent); AGENT_IN_ID=$(svc_id control_agent)
tls_keys() { docker exec "$1" python3 -c "import os; print(' '.join(sorted(f for f in os.listdir('/state/tls') if f.endswith('.key'))) if os.path.isdir('/state/tls') else '-')"; }
k_term=$(tls_keys "$TERMINAL_ID"); k_agent=$(tls_keys "$AGENT_ID"); k_core=$(tls_keys "$(svc_id gateway_core)"); k_in=$(tls_keys "$AGENT_IN_ID"); k_ctl=$(tls_keys "$CONTROL_ID")
echo "  tls 열쇠: terminal [$k_term] terminal_agent [$k_agent] gateway_core [$k_core] control_agent [$k_in] control [$k_ctl]"
[ "$k_term" = "device.key noagent.key" ] && [ "$k_agent" = "device.key" ] && [ "$k_core" = "server.key" ] && [ "$k_in" = "server.key" ] && [ "$k_ctl" = "-" ]
step "단말 인증서 열쇠는 단말 영역에만, 서버 인증서 열쇠는 core·에이전트 수신에만" $?
docker exec "$(svc_id gateway_core)" python3 -c "
import errno, tempfile
try:
    with tempfile.TemporaryFile(dir='/data/terminals'):
        pass
except OSError as exc:
    if exc.errno != errno.EROFS:
        raise
else:
    raise SystemExit('core 가 단말 상태 등록부에 쓸 수 있다')"
step "core 는 단말 상태 등록부를 읽기만" $?
docker exec "$AGENT_ID" python3 -m lab.agent check; step "모의 단말 에이전트(osquery 형식) 기동·보고 확인" $?
docker exec "$AGENT_ID" python3 -m lab.agent surface | sed 's/^/  /'; step "업무망 에이전트 수신에는 /agent/* 만(관리 경로 없음)" "${PIPESTATUS[0]}"
nets=$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$AGENT_IN_ID" | xargs -n1 | sed "s/^${COMPOSE_PROJECT_NAME}_//" | sort | xargs)
echo "  control_agent 망: $nets"; [ "$nets" = zone_a ]; step "에이전트 수신은 업무망(zone_a)에만, 관리망 없음" $?
docker exec "$TERMINAL_ID" python3 -c "
import sys, httpx
from backend.common.tls import client_context
try:
    httpx.get('https://gateway_core:8088/healthz', verify=client_context('/state/tls/ca.pem'), timeout=5)
except httpx.HTTPError as exc:
    print('  인증서 없는 단말 수신 연결:', type(exc).__name__); sys.exit(0)
sys.exit(1)"
step "core 단말 수신(8088)은 단말 인증서 없는 연결을 받지 않음(mTLS)" $?
docker exec "$CONTROL_ID" python3 -c "import os,sys; sys.exit(0 if os.getuid()==10001 else 1)"; step "컨테이너 안 실행 사용자 uid 10001" $?
docker exec "$TERMINAL_ID" python3 -c "
import os, sys
bad = [p for p in ('state', 'secure', '.venv', 'node_modules', 'frontend', '.git', '.run') if os.path.exists('/app/' + p)]
print('  이미지 안 금지 폴더:', bad or '없음'); sys.exit(1 if bad else 0)"; step "이미지에 state·secure·.venv·node_modules 없음(.dockerignore)" $?
admin_mounts=$(for c in $IDS; do docker inspect -f '{{range .Mounts}}{{.Source}} {{end}}' "$c"; done | tr ' ' '\n' | grep -c '/admin$\|/issuer$')
step "정책 묶음 서명 열쇠·발급자 열쇠를 붙인 컨테이너 없음($admin_mounts)" "$admin_mounts"
docker exec "$CONTROL_ID" python3 -c "
import os, sys
sys.exit(0 if all(os.path.exists('/state/keys/' + k) for k in ('resume_signing.json', 'policy_approval_signing.json'))
         and not os.path.exists('/state/keys/policy_signing.json') else 1)"
step "control 은 재개·승인서 전용 열쇠만 가짐(정책 묶음 서명 열쇠 없음, 결정 4)" $?
docker exec "$CONTROL_ID" python3 -c "
from pathlib import Path
assert not any(Path('/app', name).exists() for name in (
    'testkit', 'lab/terminal', 'lab/tools/issuer.py', 'lab/tools/token.py', 'lab/tools/provision.py', 'lab/tools/bypass.py',
))"
step "서비스 이미지에 시험 도구·발급 도구 없음" $?
ports=$(docker ps --filter "label=com.docker.compose.project=$COMPOSE_PROJECT_NAME" --format '{{.Ports}}' | grep -o '[0-9.]*:[0-9]*->' | sort -u | tr '\n' ' ')
[ "$ports" = "127.0.0.1:8087-> " ]; step "호스트에 연 포트는 127.0.0.1:8087 하나($ports)" $?
docker exec "$CONTROL_ID" python3 -c "
import socket, sys
for host, port in (('1.1.1.1', 443), ('8.8.8.8', 53)):
    s = socket.socket(); s.settimeout(3)
    try:
        s.connect((host, port)); print('  control →', host, '닿음'); sys.exit(1)
    except OSError:
        print('  control →', host, '막힘')
    finally:
        s.close()"; step "control(관리망 internal)에서 외부로 나가지 못함" $?

# 5) 회귀 22건
out=$(bash scripts/suite.sh docker 2>&1); rc=$?
printf '%s\n' "$out" | awk '/^시나리오  결과$/{show=1} show' | sed 's/^/  /'
grep -qx '합계: 22 일치, 0 불일치' <<< "$out" || rc=1
step "suite.sh docker 22건 ($(elapsed))" "$rc"

# 6) 공격·관제 22건(단말 상태 B-DEV 4건 DV01~DV04 포함)
export N2SF_ATTACK_RESULTS="$WORK/attacks.jsonl"
out=$(bash scripts/attacks.sh docker 2>&1); rc=$?
printf '%s\n' "$out" | awk '/^시나리오  결과$/{show=1} show' | sed 's/^/  /'
grep -qx '합계: 22 일치, 0 불일치' <<< "$out" || rc=1
step "attacks.sh docker 22건 ($(elapsed))" "$rc"

# 7) 경로 비교표
out=$(N2SF_PATH_TABLE_OUT="$WORK/path_comparison.md" bash scripts/path_table.sh docker 2>&1); rc=$?
printf '%s\n' "$out" | sed -n '/^|/p; /^불일치 [0-9][0-9]* 건$/p'
grep -qx '불일치 0 건' <<< "$out" || rc=1
step "path_table.sh docker 불일치 0 ($(elapsed))" "$rc"

# 8) 관리 화면과 판정 기록 API(관리자 토큰. 토큰은 표준 입력 헤더로만 curl 에 넘긴다)
eval "$("$PY" -m lab.tools.token env --issuer-state "$WORK/state/issuer" --ttl 300)"
hdr=$(curl -s -D - -o /dev/null --max-time 5 http://127.0.0.1:8087/ui/admin/)
echo "$hdr" | grep -qi '^HTTP/1.1 200' && echo "$hdr" | grep -qi "^content-security-policy: .*frame-ancestors 'none'" \
  && echo "$hdr" | grep -qi '^x-content-type-options: nosniff' && echo "$hdr" | grep -qi '^referrer-policy: no-referrer'
step "control 화면 /ui/admin/ 200 과 CSP·nosniff·Referrer-Policy·frame-ancestors" $?
code() { printf 'authorization: Bearer %s\n' "$1" | curl -s -o "$WORK/api.json" -w '%{http_code}' --max-time 10 -H @- "http://127.0.0.1:8087$2"; }
c_admin=$(code "$N2SF_TOKEN_ADMIN" "/v1/verdicts?limit=5")
n=$("$PY" -c "import json,sys; d=json.load(open(sys.argv[1],encoding='utf-8')); r=d.get('records', d.get('verdicts', d)); print(len(r) if isinstance(r, list) else -1)" "$WORK/api.json" 2>/dev/null)
c_user=$(code "$N2SF_TOKEN" "/v1/verdicts?limit=5")
c_none=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "http://127.0.0.1:8087/v1/verdicts?limit=5")
echo "  판정 기록 API: 관리자 $c_admin(${n}건), 사용자 $c_user, 토큰 없음 $c_none"
[ "$c_admin" = 200 ] && [ "${n:-0}" -gt 0 ] && [ "$c_user" = 403 ] && [ "$c_none" = 401 ]; step "판정 기록 API(관리자 200·사용자 403·토큰 없음 401)" $?
c_term=$(code "$N2SF_TOKEN_ADMIN" "/v1/terminals")
tv=$("$PY" -c "
import json, sys
d = json.load(open(sys.argv[1], encoding='utf-8'))
raw = open(sys.argv[1], encoding='utf-8').read()
print(d['counts']['allowed'], d['settings']['enforce'], 'TERM-LAB' in raw)" "$WORK/api.json" 2>/dev/null)
echo "  단말 목록 API: 관리자 $c_term (허용·강제·원값 노출: $tv)"
[ "$c_term" = 200 ] && [ "$tv" = "1 True False" ]; step "단말 목록 API: 허용 1대, B-DEV 강제 켬, 단말 ID 원값 없음" $?
unset N2SF_TOKEN N2SF_TOKEN_EXPERIMENTER N2SF_TOKEN_ADMIN N2SF_TOKEN_ADMIN_AUTHOR N2SF_TOKEN_NOAGENT

echo "걸린 시간 $(elapsed)"
[ "$FAIL" -eq 0 ]
