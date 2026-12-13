#!/usr/bin/env bash
# 전체 시나리오(A01, B01~B13, C01~C08)를 순서대로 실행하고 결과표를 출력한다.
# 사용: bash scripts/suite.sh docker   (Docker Compose 환경, 기본값)
#       bash scripts/suite.sh local    (scripts/local_up.sh 환경)
# 토큰은 호스트에서 발급해 실행 때만 넘긴다(scripts/tokens.sh, R2-H1). 단말에는 발급자 열쇠가 없다.
# 단말 요청은 단말 인증서(mTLS)로 core 단말 수신(8088)에 보낸다. 단말 상태가 허용(모의 에이전트 보고)이어야 통과한다(결정 6).
# 호스트 명령(토큰 발급, 정책 판 서명)은 PYTHON(기본 python3)으로, 컨테이너 안 명령은 늘 python3 으로 돈다(R2-L4).
# 정책 판은 control 초안 → 2인 승인(시험용 관리자 두 명 자동) → 관리 PC 서명을 거친다(결정 4). control 주소는 N2SF_CONTROL_URL
# (기본 http://127.0.0.1:8087, 다중 VM 모의는 관리 PC 자리 중계 18087).
# 환경 변수(선택): N2SF_STATE_ROOT(호스트 상태 폴더, 기본 state), N2SF_POLICY_LIVE_DIR(운영 중 정책 폴더),
#   N2SF_DC_TERM·N2SF_DC_RELAY·N2SF_DC_NODE(서비스별 compose 명령, 기본 "docker compose". 다중 VM 모의가 VM 별 프로젝트로 바꾼다)
set -uo pipefail
cd "$(dirname "$0")/.."
MODE="${1:-docker}"
export PYTHONIOENCODING=utf-8  # 호스트(Windows) Python 이 파이프에 콘솔 코드 페이지(cp949)로 쓰면 결과 줄의 "일치" 를 못 읽는다
export N2SF_LAB_ONLY=1  # 시험 조립 명시: 정책 판 전환을 시험용 자동 2인 승인으로 한다(lab.tools.policy apply, W4 A-H2)
PY="${PYTHON:-python3}"
ST="${N2SF_STATE_ROOT:-state}"
export N2SF_ISSUER_STATE="${N2SF_ISSUER_STATE:-$ST/issuer}"
. scripts/tokens.sh
issue_tokens || exit 2
# 서비스의 컨테이너 ID(compose 명령으로 한 번만 찾고, 실행은 docker exec 로. compose exec 보다 호출마다 몇 초 빠르다)
cid() { local id; id=$($2 ps -q "$1" 2>/dev/null | head -1); [ -n "$id" ] || { echo "컨테이너 없음: $1 ($2)" >&2; return 1; }; echo "$id"; }
if [ "$MODE" = "docker" ]; then
  DC="${N2SF_DC:-docker compose}"
  TID=$(cid terminal "${N2SF_DC_TERM:-$DC}") && RID=$(cid relay "${N2SF_DC_RELAY:-$DC}") && NID=$(cid node "${N2SF_DC_NODE:-$DC}") || exit 2
  T="docker exec $(term_env_args) $TID"; R="docker exec $RID"; N="docker exec $NID"
  TPY=python3; XPY=python3  # 컨테이너 안(호스트 PYTHON 을 쓰지 않는다)
else
  export N2SF_CORE_URL=http://127.0.0.1:8080 N2SF_NODE_URL=http://127.0.0.1:8083
  export N2SF_TERMINAL_CORE_URL="${N2SF_TERMINAL_CORE_URL:-https://127.0.0.1:8088}"  # 단말 인증서(mTLS) 수신
  T="env N2SF_STATE=$(pwd)/$ST/terminal"; R=""; N=""
  TPY="$PY"; XPY="$PY"
fi
PASS=0; FAIL=0; ROWS=""
row() { if [ "$2" -eq 0 ]; then PASS=$((PASS+1)); ROWS="$ROWS\n$1  일치"; else FAIL=$((FAIL+1)); ROWS="$ROWS\n$1  불일치"; fi; }
scenario() { local name="$1"; shift; $T "$TPY" -m lab.terminal.run "$name" "$@" >/dev/null 2>&1; row "$name" $?; }
# 여러 건을 단말 프로세스 하나로(사전 설정이 같은 구간). 각 건의 일치 여부는 'ID 일치|불일치' 줄로 받는다
batch() {
  local out id res
  out=$($T "$TPY" -m lab.terminal.run "$@" 2>/dev/null)
  for id in "$@"; do
    res=$(printf '%s
' "$out" | awk -v i="$id" '$1==i {print $2}')
    if [ "$res" = "일치" ]; then row "$id" 0; else row "$id" 1; fi
  done
}
policy() { "$PY" -m lab.tools.policy apply "$@" --state "$ST" --live "${N2SF_POLICY_LIVE_DIR:-$ST/policy_live}"; }
relay_mode() { $R "$XPY" -m lab.tools.ctl relay mode "$1" >/dev/null; }
node_mode() { $N "$XPY" -m lab.tools.ctl node mode "$1" >/dev/null; }

relay_mode normal; node_mode normal
batch A01 B01 B02 B03 B04 B05 B06 B07 B08 B09 B10 B11 B12 B13 C01
policy plain_allowed || exit 1
trap 'policy default >/dev/null' EXIT
scenario C02 --experimenter
relay_mode tamper_request; scenario C03; scenario C06 --experimenter
policy default || exit 1
trap - EXIT
relay_mode tamper_response; scenario C04
relay_mode replay;          scenario C05
relay_mode normal
node_mode swap_response;    scenario C07
node_mode normal
$R "$XPY" -m lab.tools.bypass >/dev/null 2>&1; row C08 $?
echo -e "시나리오  결과$ROWS"
echo "합계: $PASS 일치, $FAIL 불일치"
# 회차 기록(FR-TST-09, run/archive). 결과 요약 줄과 종료 코드는 바꾸지 않는다(기록 실패는 경고만)
"$PY" -m lab.tools.run_archive record --script suite --mode "$MODE" --pass "$PASS" --fail "$FAIL" >&2 || echo "회차 기록 못 함" >&2
[ "$FAIL" -eq 0 ]
