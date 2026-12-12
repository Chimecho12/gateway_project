# 팀 PC 꾸러미 공통(다른 스크립트가 source 한다). WSL Ubuntu 24.04 bash 기준.
# 경로는 모두 환경 변수로 바꿀 수 있다. 팀 PC 에서는 기본값(가이드 Phase 2·3 배치)을 그대로 쓴다.
#   DP_PLAIN      암호화 작업 공간(gocryptfs 마운트)            /srv/dp/plain
#   DP_PROVER     증명자 dp 폴더(models, keys, records)        /home/dpprove/dp
#   DP_VERIFIER   검증자 dp 폴더(keys, records)                /home/dpverify/dp
#   DP_BIN        DeepProve 실행 파일 폴더                     /opt/dp/bin   (DP_WORKER_BIN·DP_CLI_BIN·DP_EXTRACT_BIN·DP_BENCH_BIN 로 하나씩도)
#   DP_TIME       최대 메모리·시간 재는 명령                   /usr/bin/time -v
#   DP_XFER       관리자 전달 폴더(Windows 쪽 %USERPROFILE%\dp-xfer 를 WSL 에서 본 경로). to-teampc·from-teampc 하위 폴더
#   DP_OUT        관리자에게 넘길 공개 자료(등록부 항목, 공개키) $DP_XFER/from-teampc
#   DP_PY         파이썬(기본: 각 계정의 ~/dp/venv/bin/python, 없으면 python3)
#   DP_SINGLE     1 이면 계정 분리 없이 같은 사용자로 돈다(이 PC 의 모의 시험 전용. 팀 PC 에서는 0)
#   DP_PROVE_TIMEOUT_SEC 증명 시간 상한(기본 3600, config/audit/audit.json prove_timeout_min 60)
#   DP_VERIFY_LIMIT_SEC  검증 시간 기준(기본 10, verify_limit_sec)   DP_PROOF_DAYS 증명 파일 보관 일수(기본 30)
# 비밀값(RNG_SEED, 전달 개인키, 결과 서명 열쇠, 작업 공간 비밀번호)은 화면·기록에 쓰지 않는다.
set -uo pipefail
# Git Bash(이 PC 의 모의 시험)에서는 Windows 파이썬이 읽을 수 있게 C:/ 형식 경로를 쓴다(pwd -W). 리눅스는 pwd
KIT=$(cd "$(dirname "${BASH_SOURCE[0]}")" && { pwd -W 2>/dev/null || pwd; })
: "${DP_PLAIN:=/srv/dp/plain}"
: "${DP_PROVER:=/home/dpprove/dp}"
: "${DP_VERIFIER:=/home/dpverify/dp}"
: "${DP_BIN:=/opt/dp/bin}"
: "${DP_WORKER_BIN:=$DP_BIN/deep-prove-worker}"
: "${DP_CLI_BIN:=$DP_BIN/deep-prove-cli}"
: "${DP_EXTRACT_BIN:=$DP_BIN/extract-logits}"
: "${DP_BENCH_BIN:=$DP_BIN/bench-llm}"
: "${DP_TIME:=/usr/bin/time -v}"
: "${DP_COMMIT_FILE:=/opt/dp/BUILD-COMMIT.txt}"
: "${DP_XFER:=}"
: "${DP_OUT:=${DP_XFER:+$DP_XFER/from-teampc}}"
: "${DP_SINGLE:=0}"
: "${DP_PROVE_TIMEOUT_SEC:=3600}"
: "${DP_VERIFY_LIMIT_SEC:=10}"
: "${DP_PROOF_DAYS:=30}"
: "${DP_BIT_LEN:=12}"
if [ -z "${DP_PY:-}" ]; then
  if [ -x "$HOME/dp/venv/bin/python" ]; then DP_PY="$HOME/dp/venv/bin/python"; else DP_PY=python3; fi
fi
export DP_COMMIT_FILE PYTHONIOENCODING=utf-8
[ -n "${DP_MODELS:-}" ] && export DP_MODELS
[ -n "${DP_NOW:-}" ] && export DP_NOW
read -r -a TIMECMD <<< "$DP_TIME"
# sudo 로 다른 계정을 부를 때 넘길 환경 변수(경로·시간 기준만. 비밀값은 넘기지 않는다)
DP_ENV_LIST="DP_STEP,DP_REG_STATUS,DP_SKIP_PK,DP_NO_AUX,DP_PLAIN,DP_PROVER,DP_VERIFIER,DP_BIN,DP_WORKER_BIN,DP_CLI_BIN,DP_EXTRACT_BIN,DP_BENCH_BIN,DP_TIME,DP_COMMIT_FILE,DP_MODELS,DP_PROVE_TIMEOUT_SEC,DP_VERIFY_LIMIT_SEC,DP_PROOF_DAYS,DP_BIT_LEN,DP_DIAG"

P_INBOX="$DP_PLAIN/prover/inbox"
P_WORK="$DP_PLAIN/prover/work"
P_TMP="$DP_PLAIN/prover/tmp"
HANDOFF="$DP_PLAIN/handoff"
V_DIR="$DP_PLAIN/verifier"
RESULTS="$DP_PLAIN/results"

say() { printf '%s\n' "$*"; }
ok() { printf '[통과] %s\n' "$*"; }
bad() { printf '[실패] %s\n' "$*"; }
skip() { printf '[건너뜀] %s\n' "$*"; }
die() { printf 'dp: %s\n' "$*" >&2; exit 2; }
py() { "$DP_PY" "$KIT/dptools.py" "$@"; }
# 모델 키의 칸 하나(models.json)
mfield() { "$DP_PY" "$KIT/dptools.py" models --key "$1" | "$DP_PY" -c "import json,sys; v=json.load(sys.stdin)[sys.argv[1]]; print(v if not isinstance(v,(list,dict)) else json.dumps(v))" "$2"; }
# 이 스크립트를 돌릴 계정. DP_SINGLE=1(모의 시험)에서는 보지 않는다
need_user() { [ "$DP_SINGLE" = 1 ] || [ "$(id -un)" = "$1" ] || die "이 단계는 $1 계정에서 돌린다(지금 $(id -un)). 관리자는 dp_round.sh 로 부른다"; }
# 역할 계정으로 꾸러미 스크립트 하나: as prover dp_prove.sh ...
as() {
  local role="$1" script="$2"; shift 2
  local user=dpprove; [ "$role" = verifier ] && user=dpverify
  if [ "$DP_SINGLE" = 1 ]; then bash "$KIT/$script" "$@"; else sudo -u "$user" -H --preserve-env="$DP_ENV_LIST" bash "$KIT/$script" "$@"; fi
}
# 관리자가 계정 사이로 파일을 옮긴다: put <계정> <모드> <원본> <대상>
put() {
  local user="$1" mode="$2" src="$3" dst="$4"
  if [ "$DP_SINGLE" = 1 ]; then cp "$src" "$dst" && chmod "$mode" "$dst" 2>/dev/null; return 0; fi
  sudo install -o "$user" -g "$user" -m "$mode" "$src" "$dst"
}
# 작업 공간이 열려 있어야 원문을 다룬다(가이드 10-2). 모의 시험은 보지 않는다
need_plain() {
  [ "$DP_SINGLE" = 1 ] && return 0
  mountpoint -q "$DP_PLAIN" || die "$DP_PLAIN 이 마운트 지점이 아니다(작업 공간이 닫혀 있다). 가이드 10-2 로 연다"
}
sid_of() { local b; b=$(basename "$1"); printf '%s\n' "${b%%.*}"; }
