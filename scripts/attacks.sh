#!/usr/bin/env bash
# 반입 공격(R01~R04, FR-TST-02)·경로 관제(PC01~PC05, FR-TST-07)·단말 상태(DV01~DV04, B-DEV, 결정 6) 시나리오 25건.
# 22건 회귀(scripts/suite.sh)와 따로 돈다.
# 노드 훅·키 교체는 노드 쪽 실험자 콘솔(lab.tools.ctl)로만, 정책 판·핀은 정책 서명 키를 가진 관리자 도구(lab.tools.policy)로만 바꾼다.
# 정책 판은 모두 control 초안 → 2인 승인 → 관리 PC 서명을 거친다(결정 4). 시험용 관리자 두 명(작성자 admin-author, 승인자 admin)이 자동 승인한다.
# PC03 핀 갱신은 경로 관제의 update_pin 제안을 control 초안으로 불러와(작성자) 승인(승인자)한 뒤 서명한다(GOV-POL-03).
# PC03·PC04 줄은 송신 검사 판정(B-KEY·B-IDN)과 같은 요청이 관제 경보(PC03·PC04)로 나오는지까지 본다(FR-PTH-05).
# PC05 줄(FR-PTH-08, GOV-POL-03): 주 릴레이 A 를 멈추면(릴레이 쪽 실험자 콘솔 lab.tools.ctl relay mode drop) T-NET 과 관제 경보 PC05,
# 예비 B 전환 제안은 대기로만 남고(자동 전환 없음), 그 제안을 control 초안(작성자)·승인(승인자) → 관리 PC 서명한 판 뒤에만 B 로 통과.
# DV 줄: 에이전트 없는 시험 단말 → B-DEV, 에이전트 보고 중단 + 짧은 시한 판 → B-DEV(stale), 규칙 불일치 → B-DEV, 복구 뒤 PASS.
# 에이전트 모드는 단말 쪽 모의 에이전트 조작(python -m lab.agent ctl mode, docker 모드는 terminal_agent 컨테이너 안)으로만 바꾼다.
# 사용: bash scripts/attacks.sh local    (scripts/local_up.sh 환경)
#       bash scripts/attacks.sh docker   (Docker Compose. 요청은 terminal 컨테이너 안에서 보내고, control 은 호스트 127.0.0.1:8087)
# 토큰(사용자·실험자·관리자·같은 계정 관리자)은 호스트에서 발급해 실행 때만 넘긴다(scripts/tokens.sh, R2-H1).
# 호스트 명령은 PYTHON(기본 python3), 컨테이너 안 명령은 늘 python3 이다(R2-L4).
# 환경 변수(선택): N2SF_STATE_ROOT, N2SF_POLICY_LIVE_DIR, N2SF_ATTACK_RESULTS(결과 JSONL, 기본 .run/attacks/results.jsonl), N2SF_DC_TERM·N2SF_DC_NODE·N2SF_DC_RELAY
# 릴레이 A·B: docker 모드는 relay·relay_b 컨테이너 안(8082), local 모드는 호스트 127.0.0.1:8082(A)·8091(B, N2SF_RELAY_B_PORT)
# 단말 요청은 단말 인증서(mTLS)로 core 단말 수신에 보낸다: local 은 https://127.0.0.1:8088(N2SF_TERMINAL_CORE_URL)
set -uo pipefail
cd "$(dirname "$0")/.."
MODE="${1:-local}"
export PYTHONIOENCODING=utf-8  # 호스트(Windows) Python 이 파이프에 콘솔 코드 페이지(cp949)로 쓰면 결과 줄의 "일치" 를 못 읽는다
export N2SF_LAB_ONLY=1  # 시험 조립 명시: 정책 판·핀·릴레이 전환을 시험용 자동 2인 승인으로 바꾼다(lab.tools.policy, W4 A-H2)
PY="${PYTHON:-python3}"
ST="${N2SF_STATE_ROOT:-state}"
export N2SF_ISSUER_STATE="${N2SF_ISSUER_STATE:-$ST/issuer}"
. scripts/tokens.sh
issue_tokens || exit 2
export N2SF_CORE_URL="${N2SF_CORE_URL:-http://127.0.0.1:8080}" N2SF_CONTROL_URL="${N2SF_CONTROL_URL:-http://127.0.0.1:8087}"
export N2SF_STATE="$(pwd)/$ST/terminal"
export N2SF_TERMINAL_CORE_URL="${N2SF_TERMINAL_CORE_URL:-https://127.0.0.1:8088}"
export N2SF_ATTACK_RESULTS="${N2SF_ATTACK_RESULTS:-.run/attacks/results.jsonl}"
mkdir -p "$(dirname "$N2SF_ATTACK_RESULTS")"
# 서비스의 컨테이너 ID(compose 명령으로 한 번만 찾고, 실행은 docker exec 로. compose exec 보다 호출마다 몇 초 빠르다)
cid() { local id; id=$($2 ps -q "$1" 2>/dev/null | head -1); [ -n "$id" ] || { echo "컨테이너 없음: $1 ($2)" >&2; return 1; }; echo "$id"; }
DC="${N2SF_DC:-docker compose}"
if [ "$MODE" = "docker" ]; then
  TID=$(cid terminal "${N2SF_DC_TERM:-$DC}") && NID=$(cid node "${N2SF_DC_NODE:-$DC}") && AID=$(cid terminal_agent "${N2SF_DC_TERM:-$DC}") || exit 2
  RAID=$(cid relay "${N2SF_DC_RELAY:-$DC}") && RBID=$(cid relay_b "${N2SF_DC_RELAY:-$DC}") || exit 2
  N="docker exec $NID"; AG="docker exec $AID"; XPY=python3
  RA="docker exec $RAID"; RB="docker exec $RBID"
  # 단말 쪽 전송은 terminal 컨테이너 안에서(읽기 전용이라 결과 줄은 표준 출력으로 받아 호스트 파일에 덧붙인다)
  tsend() {
    local out rc
    out="$(docker exec $(term_env_args) -e N2SF_ATTACK_RESULTS=- "$TID" python3 -m lab.terminal.attack "$@")"; rc=$?
    printf '%s\n' "$out" | grep -v '^N2SF-RESULT ' || true
    printf '%s\n' "$out" | sed -n 's/^N2SF-RESULT //p' >> "$N2SF_ATTACK_RESULTS"
    return $rc
  }
  pc01() { tsend pc01 --phase send && "$PY" -m lab.terminal.attack pc01 --phase check; }
else
  N=""; AG="env N2SF_AGENT_RUNTIME=$(pwd)/$ST/runtime/agent"; XPY="$PY"
  RA="env N2SF_RELAY_PORT=8082"; RB="env N2SF_RELAY_PORT=${N2SF_RELAY_B_PORT:-8091}"
  tsend() { "$PY" -m lab.terminal.attack "$@"; }
  pc01() { "$PY" -m lab.terminal.attack pc01; }
fi
PASS=0; FAIL=0; ROWS=""
row() { if [ "$2" -eq 0 ]; then PASS=$((PASS+1)); ROWS="$ROWS\n$1  일치"; else FAIL=$((FAIL+1)); ROWS="$ROWS\n$1  불일치"; fi; }
node_mode() { $N "$XPY" -m lab.tools.ctl node mode "$1" >/dev/null; }
relay_a_mode() { $RA "$XPY" -m lab.tools.ctl relay mode "$1" >/dev/null; }  # 릴레이 쪽 실험자 콘솔(자기 자신 127.0.0.1 에만)
relay_b_mode() { $RB "$XPY" -m lab.tools.ctl relay mode "$1" >/dev/null; }
step() {
  local name="$1"; shift
  case "$1" in
    send) tsend "$@" ;;
    pc01) pc01 ;;
    rule) shift; tsend send "$2" && "$PY" -m lab.terminal.attack alert "$1" "$2" ;;  # 보내기는 단말, 경보 확인은 호스트(control)
    *) "$PY" -m lab.terminal.attack "$@" ;;  # wait·resume: 호스트에서 control(관리망)로
  esac
  row "$name" $?
}
policy() { "$PY" -m lab.tools.policy apply "$@" --state "$ST" --live "${N2SF_POLICY_LIVE_DIR:-$ST/policy_live}"; }
# 경로 관제 핀 갱신 제안 → control 초안(작성자) → 2인 승인(승인자) → 관리 PC 서명. 노드 콘솔이 출력한 값과 제안 값을 맞대 본다
pin_policy() { "$PY" -m lab.tools.policy pin-proposal --dest ext-ai --expect "$1" --state "$ST" --live "${N2SF_POLICY_LIVE_DIR:-$ST/policy_live}"; }
# 경로 관제 릴레이 전환 제안 → control 초안(작성자) → 2인 승인(승인자) → 관리 PC 서명(GOV-POL-03)
relay_policy() { "$PY" -m lab.tools.policy relay-proposal --to "$1" --state "$ST" --live "${N2SF_POLICY_LIVE_DIR:-$ST/policy_live}"; }
node_keys() { $N "$XPY" -m lab.tools.ctl node keys "$1"; }
agent_mode() { $AG "$XPY" -m lab.agent ctl mode "$1" --wait; }  # 단말 쪽 모의 에이전트(normal | stopped | tamper)
# 노드 콘솔 출력(key_id=N config_sha256=<hex>, 공개 값)을 정책 도구의 --pin 값(목적지:key_id:sha256)으로
pin_of() { sed -n 's/^key_id=\([0-9]*\) config_sha256=\([0-9a-f]\{64\}\)$/ext-ai:\1:\2/p' <<< "${1//$'\r'/}"; }  # Windows Python 의 CR 을 뗀다

node_mode normal
node_mode model_swap;      step R01 send R01; node_mode normal
step R01-정지 wait ext-ai suspended; step R01-재개 resume ext-ai
node_mode stale_replay;    step R02 send R02
node_mode replay_verbatim; step R02b send R02b; node_mode normal
node_mode foreign_key;     step R03 send R03; node_mode normal
step R03-정지 wait ext-ai suspended; step R03-재개 resume ext-ai
node_mode skip_precheck;   step R04 send R04; node_mode normal
policy ohttp_required;     step PC01 pc01; policy default
node_mode model_swap;      step PC02-1 send R01; node_mode normal
step PC02-2 wait ext-ai suspended
step PC02-3 send APV
step PC02-4 resume ext-ai
step PC02-5 send OK
# PC03 키 설정 불일치: 노드가 키 설정을 바꾸면 옛 핀 정책에서는 B-KEY(경로 관제가 핀 갱신 제안을 남김), 그 제안으로 만든 초안을
# 2인 승인·서명한 판에서는 통과. 끝나면 되돌린다
KEYS="$(node_keys rotate)"; echo "노드 키 설정 교체: $KEYS"
step PC03-1 rule PC03 KEY
pin_policy "$(pin_of "$KEYS")"; step PC03-2 send PIN
node_keys reset >/dev/null; policy default
# PC04 식별 정보 포함: 캡슐 안에 기관 API 키 헤더를 넣으려는 실험 판에서 B-IDN
policy api_key_in_capsule; step PC04 rule PC04 IDN; policy default
# PC05 릴레이 이상: 주 릴레이 A 를 멈추면 T-NET(예비로 스스로 바꾸지 않음)과 관제 경보 PC05, 예비 B 로의 전환 제안은 대기로만 남는다.
# 제안을 초안 → 2인 승인 → 관리 PC 서명한 판 뒤에만 B 로 통과한다. 끝나면 A 를 되돌리고 기본 판(주 A)으로
relay_b_mode normal; relay_a_mode drop
step PC05-1 rule PC05 NET
step PC05-2 proposal switch_relay relay-b
relay_policy relay-b; step PC05-3 send SWB
relay_a_mode normal; policy default
# 단말 상태(B-DEV, 결정 6·NFR-AVL-04·FR-ICN-02): 에이전트 없음 → 시한 초과(짧은 시한 판 + 보고 중단) → 규칙 불일치 → 복구
agent_mode normal
step DV01 send DV01
policy short_heartbeat; agent_mode stopped; sleep 4; step DV02 send DV02
agent_mode normal; policy default
agent_mode tamper; step DV03 send DV03
agent_mode normal; step DV04 send DV04
echo -e "시나리오  결과$ROWS"
echo "합계: $PASS 일치, $FAIL 불일치"
# 회차 기록(FR-TST-09, run/archive). 결과 요약 줄과 종료 코드는 바꾸지 않는다(기록 실패는 경고만)
"$PY" -m lab.tools.run_archive record --script attacks --mode "$MODE" --pass "$PASS" --fail "$FAIL" >&2 || echo "회차 기록 못 함" >&2
[ "$FAIL" -eq 0 ]
