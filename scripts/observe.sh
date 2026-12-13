#!/usr/bin/env bash
# 관측 시나리오와 비식별 축소 실험(FR-TST-04 O01, FR-TST-05 축소판)을 돌려 docs/observation/ 에 결과를 남긴다.
#   1) AT01 축소판(H 대 O0, N = 2)과 AN01: 스택 없이 in-process(실제 BHTTP·HPKE 캡슐 코드)
#   2) O01·O01+: 로컬 스택이 떠 있어야 한다(bash scripts/local_up.sh). 경로 ②는 도는 동안만 실험 정책을 켠다.
#   3) 경로 비교 JSON: scripts/path_table.sh 결과(.run/attacks/results.jsonl)가 있으면 변환
#   4) 시험 관측 기록을 control 에 올린다(시험 관측 탭의 '릴레이·노드가 본 것')
# 2판은 1판의 경로 ③ 미충족 결과를 본 뒤 정의를 바꿨다(docs/observation/criteria.md).
# 사용: bash scripts/observe.sh local [--offline]
set -uo pipefail
cd "$(dirname "$0")/.."
MODE="${1:-local}"
OFFLINE="${2:-}"
PY="${PYTHON:-python3}"
export N2SF_CORE_URL="${N2SF_CORE_URL:-http://127.0.0.1:8080}" N2SF_CONTROL_URL="${N2SF_CONTROL_URL:-http://127.0.0.1:8087}"
export N2SF_STATE="$(pwd)/state/terminal"
if [ "$MODE" != "local" ]; then
  echo "지금은 local 만 지원한다(VM 은 수집기로 기록을 모은 뒤 control 의 시험 관측 탭에서 본다)." >&2
  exit 2
fi
FAIL=0
"$PY" -m testkit.observation.experiment || FAIL=$((FAIL+1))
if [ "$OFFLINE" != "--offline" ]; then
  . scripts/tokens.sh  # 토큰은 호스트에서 발급해 실행 때만 넘긴다(R2-H1)
  issue_tokens || exit 2
  "$PY" -m testkit.observation.live --obs-dir .run/obs --live state/policy_live || FAIL=$((FAIL+1))
  "$PY" -m lab.tools.collect_observations --mode local --obs-dir .run/obs --control "$N2SF_CONTROL_URL" || FAIL=$((FAIL+1))
fi
if [ -f .run/attacks/results.jsonl ]; then
  "$PY" -m testkit.observation.paths || FAIL=$((FAIL+1))
fi
echo "실패 $FAIL 건"
[ "$FAIL" -eq 0 ]
