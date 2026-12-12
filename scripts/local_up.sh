#!/usr/bin/env bash
# Docker 없이 한 컴퓨터에서 여덟 서비스와 업무 단말 화면, 단말 에이전트 사슬을 바로 띄운다(기능 확인용, 영역 격리는 없음).
#   8080 core(평문: 경계 안 읽기·건강), 8088 core 단말 수신(mTLS, 단말 인증서 필수), 8081 egress, 8082 relay, 8083 node,
#   8084 node_int, 8085 dlp, 8086 pathmon, 8087 control, 8089 에이전트 수신(mTLS, /agent/* 만, 8189 는 루프백 건강 확인),
#   8090 termui(업무 단말 화면), 8091 relay B(예비 릴레이, FR-LAB-08), 모의 단말 에이전트(UEM 모사, 포트 없음, 8089 로 상태 보고)
# egress 는 정책의 주 릴레이 주소를 N2SF_RELAY_URLS(relay-a=8082, relay-b=8091)에서 찾는다. 릴레이 B 제어는 N2SF_RELAY_PORT=8091 로
# (python -m lab.tools.ctl relay mode drop). 관측 기록은 .run/obs/relay-a.jsonl·relay-b.jsonl
# 단말 상태 등록부는 state/terminals(에이전트 수신만 씀), 모의 에이전트의 모드·상태 파일은 state/runtime/agent 에 둔다.
# core·egress 는 텔레메트리를 pathmon 으로 보낸다. 실험 정책 판은 state/policy_live, 정지·재개는 state/policy_status,
# relay·node 의 시험 관측 기록은 .run/obs, control 의 승인 이력·시험 관측 보관은 .run/control 에 둔다.
# 재전송 장부(텔레메트리 서명·반입·노드·봉투·위임 nonce, R2-L1)는 서비스마다 .run/runtime/<이름> 에 둔다.
# 단말 토큰은 이 스크립트가 만들지 않는다. 시나리오 스크립트가 호스트에서 발급해 실행 때만 넘긴다(scripts/tokens.sh).
# 한계: 한 호스트라서 역할 통제는 호스트 사용자에 대한 보호가 아니다(README '로컬 모드의 한계').
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
RUN="$ROOT/.run"
PY="${PYTHON:-python3}"
mkdir -p "$RUN/audit" "$RUN/obs" "$RUN/control" "$ROOT/state"
# 이전 판 상태 폴더(저장소 열쇠 또는 정책 초안 승인 전용 열쇠 없음)면 다시 만든다
# 새 열쇠로 다시 만들면 옛 판의 운영 중 정책 묶음·발행 번호 하한·조작 기록 사슬은 새 열쇠로 확인할 수 없다(control 이 기동하지 않거나
# 새 판을 롤백으로 거부한다). 지우지 않고 옆으로 옮겨 둔다
if [ ! -f "$ROOT/state/core/keys/store_key.json" ] || [ ! -f "$ROOT/state/control/keys/policy_approval_signing.json" ] \
   || [ ! -f "$ROOT/state/core/tls/server.key" ] || [ ! -f "$ROOT/state/agent/tls/device.key" ]; then
  stamp=$(date +%Y%m%d%H%M%S)
  for old in "$ROOT/state/policy_live" "$RUN/control"; do
    if [ -n "$(ls -A "$old" 2>/dev/null)" ]; then mv "$old" "$old.before-$stamp" && echo "옛 판 자료를 옮겨 둠: $old.before-$stamp"; fi
  done
  "$PY" -m lab.tools.provision --out "$ROOT/state"
fi
mkdir -p "$ROOT/state/policy_live" "$ROOT/state/policy_status" "$RUN/control" "$ROOT/state/terminals" "$ROOT/state/runtime/agent" "$RUN/runtime/control_agent" "$ROOT/state/terminal_policy_live"
rm -f "$ROOT/state/runtime/agent/mode.json" "$ROOT/state/runtime/agent/status.json"  # 모의 에이전트는 normal 로 시작
export N2SF_CORE_URL=http://127.0.0.1:8080 N2SF_EGRESS_URL=http://127.0.0.1:8081 N2SF_RELAY_URL=http://127.0.0.1:8082
export N2SF_RELAY_URLS="relay-a=http://127.0.0.1:8082,relay-b=http://127.0.0.1:8091"
export N2SF_NODE_URL=http://127.0.0.1:8083 N2SF_INTERNAL_NODE_URL=http://127.0.0.1:8084 N2SF_DLP_URL=http://127.0.0.1:8085
export N2SF_AUDIT_DIR="$RUN/audit" N2SF_PATHMON_URL="${N2SF_PATHMON_URL:-http://127.0.0.1:8086}"
export N2SF_POLICY_LIVE_DIR="$ROOT/state/policy_live" N2SF_POLICY_STATUS_DIR="$ROOT/state/policy_status" \
  N2SF_OBS_DIR="$RUN/obs" N2SF_CONTROL_DATA="$RUN/control" N2SF_TERMINALS_DIR="$ROOT/state/terminals" \
  N2SF_TERMINAL_POLICY_DIR="$ROOT/state/terminal_policy_live"  # 서명 단말 정책(관리 PC 도구 lab.tools.terminal_ctl 이 씀)
export N2SF_TERMINAL_CORE_URL=https://127.0.0.1:8088 N2SF_AGENT_URL=https://127.0.0.1:8089
start() { # 이름 상태폴더 앱 포트 [역할]
  mkdir -p "$RUN/runtime/$1"
  N2SF_STATE="$ROOT/state/$2" N2SF_NODE_ROLE="${5:-ext}" N2SF_RUNTIME_DIR="$RUN/runtime/$1" nohup "$PY" -m uvicorn "$3" --host 127.0.0.1 --port "$4" --log-level warning >"$RUN/$1.log" 2>&1 &
  echo $! >"$RUN/$1.pid"
}
start pathmon pathmon lab.services.pathmon_app:app 8086
start control control lab.services.control_app:app 8087
start dlp dlp lab.services.dlp_app:app 8085
# core 는 평문 8080 과 단말 mTLS 8088 을 한 프로세스로(lab.services.serve)
mkdir -p "$RUN/runtime/core"
N2SF_STATE="$ROOT/state/core" N2SF_RUNTIME_DIR="$RUN/runtime/core" nohup "$PY" -m lab.services.serve lab.services.core_app:app --host 127.0.0.1 --port 8080 \
  --tls-port 8088 --tls-dir "$ROOT/state/core/tls" >"$RUN/core.log" 2>&1 &
echo $! >"$RUN/core.pid"
# 에이전트 수신(업무망 /agent/* 만): mTLS 8089, 건강 확인은 루프백 평문 8189
N2SF_STATE="$ROOT/state/control_agent" N2SF_RUNTIME_DIR="$RUN/runtime/control_agent" nohup "$PY" -m lab.services.serve lab.services.agent_app:app --host 127.0.0.1 --port 8189 \
  --tls-port 8089 --tls-dir "$ROOT/state/control_agent/tls" >"$RUN/control_agent.log" 2>&1 &
echo $! >"$RUN/control_agent.pid"
# 모의 단말 에이전트(UEM 모사): 단말 인증서로 8089 에 상태를 보고한다. 모드는 python -m lab.agent ctl mode ... 로 바꾼다
N2SF_STATE="$ROOT/state/agent" N2SF_AGENT_RUNTIME="$ROOT/state/runtime/agent" nohup "$PY" -m lab.agent run >"$RUN/agent.log" 2>&1 &
echo $! >"$RUN/agent.pid"
start egress egress lab.services.egress_app:app 8081
N2SF_OBSERVER_ID=relay-a N2SF_RELAY_OPERATOR=relay-co-a start relay relay lab.services.relay_app:app 8082
N2SF_OBSERVER_ID=relay-b N2SF_RELAY_OPERATOR=relay-co-b start relay_b relay lab.services.relay_app:app 8091
start node node lab.services.node_app:app 8083 ext
start node_int node_int lab.services.node_app:app 8084 int
# 업무 단말 화면(termui, 127.0.0.1:8090). 단말 상태(state/terminal)로 질문을 만들어 단말 인증서로 core(8088)에만 보낸다.
# 토큰은 이 스크립트가 넣지 않는다. 호스트에서 .run/ui/token.json 에 넣고 화면에서 lab-user 로 로그인한다(비밀번호는
# state/iam/keycloak.env, 단말 상태에는 대조값만. docs/demo_runbook.md 1-1절).
mkdir -p "$RUN/ui"
N2SF_STATE="$ROOT/state/terminal" N2SF_TOKEN_FILE="$RUN/ui/token.json" nohup "$PY" -m lab.terminal.termui --host 127.0.0.1 --port 8090 >"$RUN/termui.log" 2>&1 &
echo $! >"$RUN/termui.pid"
ready() {
  case "$1" in
    8080) "$PY" -m lab.tools.healthcheck "$1" >/dev/null 2>&1 ;;
    8088) "$PY" -m lab.tools.healthcheck "$1" --tls "$ROOT/state/terminal/tls" >/dev/null 2>&1 ;;  # 단말 인증서로
    8189) "$PY" -m lab.tools.healthcheck "$1" >/dev/null 2>&1 ;;
    agent) N2SF_AGENT_RUNTIME="$ROOT/state/runtime/agent" "$PY" -m lab.agent check >/dev/null 2>&1 ;;  # 에이전트 보고 성공
    8082|8091) curl -fs "http://127.0.0.1:$1/admin/state" >/dev/null 2>&1 ;;
    *) curl -fs "http://127.0.0.1:$1/healthz" >/dev/null 2>&1 ;;
  esac
}
for port in 8086 8087 8085 8080 8088 8189 agent 8081 8082 8091 8083 8084 8090; do
  healthy=0
  for _ in $(seq 1 75); do
    if ready "$port"; then healthy=1; break; fi
    sleep 0.2
  done
  if [ "$healthy" -eq 0 ]; then
    echo "서비스 건강 확인 실패($port). $RUN/*.log 확인 후 bash scripts/local_down.sh" >&2
    if [ "$port" = 8080 ]; then
      echo "직전 종료의 잠금이 잠시 남았을 수 있다. 서비스를 내린 뒤 몇 초 기다렸다가 bash scripts/local_up.sh 를 다시 실행한다" >&2
    fi
    exit 1
  fi
done
echo "여덟 서비스를 띄웠습니다(dlp 8085, pathmon 8086, control 8087 포함). 로그: $RUN/*.log"
echo "단말 사슬: core 단말 수신 https://127.0.0.1:8088(단말 인증서 필수), 에이전트 수신 8089, 모의 에이전트 보고 확인됨(python -m lab.agent status)"
echo "업무 단말 화면: http://127.0.0.1:8090/ (토큰 파일 .run/ui/token.json 을 넣고 화면에서 로그인, docs/demo_runbook.md 1-1절)"
if ! curl -fs http://127.0.0.1:8090/healthz | grep -q '"ui":true'; then
  echo "주의: 업무 단말 화면 자산이 없습니다. cd frontend && npm ci && npm run build 뒤 새로 고칩니다(서버는 다시 띄우지 않아도 됩니다)" >&2
fi
