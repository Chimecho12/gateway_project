#!/usr/bin/env bash
# 경로 비교표(FR-TST-03): R01~R03, C06, C07 을 경로 ②(OHTTP 단독)와 경로 ③(OHTTP + 게이트웨이)에서 실행해
# docs/path_comparison.md 를 만든다. 실행하는 동안만 실험 정책 ohttp_only 와 노드의 확인서 없는 요청 처리를 켠다.
# 사용: bash scripts/path_table.sh local | docker
# 토큰은 호스트에서 발급해 실행 때만 넘긴다(scripts/tokens.sh, R2-H1). docker 모드의 전송은 terminal 컨테이너 안에서,
# 정지 확인·재개는 호스트에서 control(127.0.0.1:8087)로 한다. 컨테이너 안 명령은 늘 python3 이다(R2-L4).
# 환경 변수(선택): N2SF_STATE_ROOT, N2SF_POLICY_LIVE_DIR, N2SF_ATTACK_RESULTS, N2SF_PATH_TABLE_OUT(표 파일, 기본 docs/path_comparison.md)
set -uo pipefail
cd "$(dirname "$0")/.."
MODE="${1:-local}"
export PYTHONIOENCODING=utf-8  # 호스트(Windows) Python 이 파이프에 콘솔 코드 페이지(cp949)로 쓰면 결과 줄의 "일치" 를 못 읽는다
export N2SF_LAB_ONLY=1  # 시험 조립 명시: 경로 ② 판을 시험용 자동 2인 승인으로 바꾼다(lab.tools.policy, W4 A-H2)
PY="${PYTHON:-python3}"
ST="${N2SF_STATE_ROOT:-state}"
export N2SF_ISSUER_STATE="${N2SF_ISSUER_STATE:-$ST/issuer}"
. scripts/tokens.sh
issue_tokens || exit 2
export N2SF_CORE_URL="${N2SF_CORE_URL:-http://127.0.0.1:8080}" N2SF_CONTROL_URL="${N2SF_CONTROL_URL:-http://127.0.0.1:8087}"
export N2SF_STATE="$(pwd)/$ST/terminal"
export N2SF_TERMINAL_CORE_URL="${N2SF_TERMINAL_CORE_URL:-https://127.0.0.1:8088}"  # local: 단말 인증서(mTLS) 수신
export N2SF_ATTACK_RESULTS="${N2SF_ATTACK_RESULTS:-.run/attacks/results.jsonl}"
mkdir -p "$(dirname "$N2SF_ATTACK_RESULTS")"
LIVE="${N2SF_POLICY_LIVE_DIR:-$ST/policy_live}"
# 서비스의 컨테이너 ID(compose 명령으로 한 번만 찾고, 실행은 docker exec 로. compose exec 보다 호출마다 몇 초 빠르다)
cid() { local id; id=$($2 ps -q "$1" 2>/dev/null | head -1); [ -n "$id" ] || { echo "컨테이너 없음: $1 ($2)" >&2; return 1; }; echo "$id"; }
DC="${N2SF_DC:-docker compose}"
if [ "$MODE" = "docker" ]; then
  TID=$(cid terminal "${N2SF_DC_TERM:-$DC}") && NID=$(cid node "${N2SF_DC_NODE:-$DC}") || exit 2
  N="docker exec $NID"; XPY=python3
  tsend() {
    local out rc
    out="$(docker exec $(term_env_args) -e N2SF_ATTACK_RESULTS=- "$TID" python3 -m lab.terminal.attack "$@")"; rc=$?
    printf '%s\n' "$out" | grep -v '^N2SF-RESULT ' || true
    printf '%s\n' "$out" | sed -n 's/^N2SF-RESULT //p' >> "$N2SF_ATTACK_RESULTS"
    return $rc
  }
else
  N=""; XPY="$PY"
  tsend() { "$PY" -m lab.terminal.attack "$@"; }
fi
FAIL=0
ctl() { $N "$XPY" -m lab.tools.ctl node "$@" >/dev/null; }
run() { if [ "$1" = send ]; then tsend "$@" || FAIL=$((FAIL+1)); else "$PY" -m lab.terminal.attack "$@" || FAIL=$((FAIL+1)); fi; }
"$PY" -m lab.tools.policy apply ohttp_only --state "$ST" --live "$LIVE"
ctl uncertified on
for pair in R01:model_swap R02:stale_replay R03:foreign_key C06:tamper_body C07:swap_response; do
  aid="${pair%%:*}"; hook="${pair##*:}"
  ctl mode "$hook"
  run send "$aid" --path ohttp-only --tag path-table
  run send "$aid" --path ohttp --tag path-table
  ctl mode normal
  if [ "$aid" = R01 ] || [ "$aid" = R03 ]; then run wait ext-ai suspended; run resume ext-ai; fi
done
ctl uncertified off
"$PY" -m lab.tools.policy apply default --state "$ST" --live "$LIVE"
"$PY" -m lab.terminal.attack table --out "${N2SF_PATH_TABLE_OUT:-docs/path_comparison.md}"
echo "불일치 $FAIL 건"
# 회차 기록(FR-TST-09, run/archive). 결과 요약 줄과 종료 코드는 바꾸지 않는다(기록 실패는 경고만)
"$PY" -m lab.tools.run_archive record --script path_table --mode "$MODE" --pass 0 --fail "$FAIL" >&2 || echo "회차 기록 못 함" >&2
[ "$FAIL" -eq 0 ]
