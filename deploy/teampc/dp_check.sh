#!/usr/bin/env bash
# [admin] 팀 PC 점검(가이드 Phase 1-3·2-4·3-3, NFR-DPR-01·03, FR-DPR-05, NFR-DPS-02, NFR-DPM-01·02). 결과는 records/check-<날짜>.json
#   bash dp_check.sh env      자원(메모리 110GB 안팎, swap 32, nproc 16 이상, Ubuntu 24.04, 디스크 80GB), 작업 공간 마운트,
#                             계정 분리 네 줄(모두 Permission denied), 폴더 소유자·권한 목록
#   bash dp_check.sh build    DeepProve 무수정 빌드 기록: 커밋 cc1e8e5, 수정 0건, 바이너리 4 + LICENSE 해시 5줄, --version
#                             (DP_SRC=~/src/deep-prove. 바이너리·소스는 팀 PC 밖으로 내보내지 않는다)
# DP_SINGLE=1(이 PC 의 모의 시험)에서는 팀 PC 전용 항목을 [건너뜀] 으로 적는다.
source "$(dirname "$0")/lib.sh"
PIN=cc1e8e5a46b66070d9214bad9831f90645e36a4c
REC="${DP_RECORDS:-$HOME/dp-check}"
mkdir -p "$REC"
OUTJ="$REC/check-$(date +%Y%m%d-%H%M%S).json"
ITEMS=()
add() { ITEMS+=("$1|$2|$3"); case "$2" in pass) ok "$1: $3" ;; fail) bad "$1: $3" ;; *) skip "$1: $3" ;; esac; }
write_json() {
  printf '%s\n' "${ITEMS[@]}" | "$DP_PY" -c "
import json, sys
rows = [dict(zip(('item', 'result', 'detail'), l.rstrip('\n').split('|', 2))) for l in sys.stdin if l.strip()]
json.dump({'kind': sys.argv[1], 'items': rows, 'fail': sum(r['result'] == 'fail' for r in rows)}, open(sys.argv[2], 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
" "$1" "$OUTJ"
  say "기록: $OUTJ"
}

case "${1:-env}" in
  env)
    if [ "$DP_SINGLE" = 1 ]; then
      add "자원(free·nproc·lsb_release)" skip "팀 PC 전용"
      add "작업 공간 마운트" skip "팀 PC 전용"
      add "계정 분리 네 줄" skip "팀 PC 전용(이 PC 는 한 사용자로 흉내)"
    else
      mem=$(free -g | awk '/^Mem:/ {print $2}'); swp=$(free -g | awk '/^Swap:/ {print $2}'); cpu=$(nproc); os=$(lsb_release -ds 2>/dev/null)
      disk=$(df -BG --output=avail / | tail -1 | tr -dc 0-9)
      [ "${mem:-0}" -ge 100 ] && add "메모리" pass "${mem}GB(110 안팎 기대)" || add "메모리" fail "${mem}GB: .wslconfig memory=112GB 적용 확인(가이드 1-2)"
      [ "${swp:-0}" -ge 30 ] && add "swap" pass "${swp}GB" || add "swap" fail "${swp}GB(32 기대)"
      [ "$cpu" -ge 16 ] && add "프로세서" pass "$cpu" || add "프로세서" fail "$cpu(16 이상 기대)"
      case "$os" in "Ubuntu 24.04"*) add "배포판" pass "$os" ;; *) add "배포판" fail "${os:-알 수 없음}(Ubuntu 24.04 기대)" ;; esac
      [ "${disk:-0}" -ge 80 ] && add "디스크 여유" pass "${disk}GB" || add "디스크 여유" fail "${disk}GB(80 이상 기대)"
      if mountpoint -q "$DP_PLAIN"; then add "작업 공간 마운트" pass "$DP_PLAIN is a mountpoint"; else add "작업 공간 마운트" fail "$DP_PLAIN 이 열려 있지 않다(가이드 10-2)"; fi
      i=0
      for c in "dpverify ls /home/dpprove" "dpverify ls $DP_PLAIN/prover" "dpverify touch $DP_PLAIN/handoff/x" "dpprove ls $DP_PLAIN/verifier"; do
        i=$((i + 1)); u=${c%% *}; cmd=${c#* }
        line=$(sudo -u "$u" $cmd 2>&1 | head -1)
        case "$line" in *"Permission denied"*) add "분리 확인 $i" pass "$u: $cmd → Permission denied" ;; *) add "분리 확인 $i" fail "$u: $cmd → ${line:-허용됨}" ;; esac
      done
      for d in prover:dpprove:dpprove:700 prover/tmp:dpprove:dpprove:700 prover/work:dpprove:dpprove:700 prover/inbox:dpprove:dpprove:700 \
               handoff:dpprove:dpaudit:2750 verifier:dpverify:dpverify:700 results:dpverify:dpaudit:2750; do
        IFS=: read -r p o g m <<< "$d"
        got=$(sudo stat -c '%U:%G:%a' "$DP_PLAIN/$p" 2>/dev/null)
        [ "$got" = "$o:$g:$m" ] && add "폴더 $p" pass "$got" || add "폴더 $p" fail "${got:-없음}($o:$g:$m 기대)"
      done
      for u in dpprove dpverify; do
        h=$(sudo stat -c '%a' "/home/$u" 2>/dev/null); [ "$h" = 700 ] && add "/home/$u" pass 700 || add "/home/$u" fail "${h:-없음}(700 기대)"
      done
      if sudo -u dpverify test -e /home/dpverify/dp/venv/lib && ! sudo -u dpverify "$DP_VERIFIER/venv/bin/python" -c "import torch" 2>/dev/null; then
        add "검증자 torch 없음" pass "dpverify 에 torch·가중치 없음"
      else add "검증자 torch 없음" fail "dpverify venv 에 torch 가 있거나 venv 가 없다"; fi
    fi
    write_json env ;;
  build)
    if [ -n "${DP_SRC:-}" ] && [ -d "$DP_SRC/.git" ]; then
      head=$(git -C "$DP_SRC" rev-parse HEAD); dirty=$(git -C "$DP_SRC" status --porcelain | wc -l)
      [ "$head" = "$PIN" ] && add "커밋" pass "$head" || add "커밋" fail "$head($PIN 기대)"
      [ "$dirty" -eq 0 ] && add "수정 없음" pass "git status --porcelain 0" || add "수정 없음" fail "$dirty개 바뀜"
      tc=$(grep -o 'nightly-[0-9-]*' "$DP_SRC/rust-toolchain.toml" 2>/dev/null | head -1)
      [ "$tc" = nightly-2026-01-27 ] && add "툴체인" pass "$tc" || add "툴체인" fail "${tc:-없음}(nightly-2026-01-27 기대)"
      lic="$DP_SRC/LICENSE"
    else
      add "소스 커밋·수정 없음" skip "DP_SRC 없음(팀 PC 전용)"
      lic=""
    fi
    bins=("$DP_WORKER_BIN" "$DP_CLI_BIN" "$DP_EXTRACT_BIN" "$DP_BENCH_BIN")
    n=0
    for b in "${bins[@]}"; do [ -s "$b" ] && n=$((n + 1)); done
    [ "$n" -eq 4 ] && add "실행 파일" pass "4개" || add "실행 파일" fail "$n개(4 기대)"
    [ -s "$DP_COMMIT_FILE" ] && case "$(cat "$DP_COMMIT_FILE")" in cc1e8e5*) add "BUILD-COMMIT" pass "$(cut -c1-12 "$DP_COMMIT_FILE")" ;; *) add "BUILD-COMMIT" fail "$(cut -c1-12 "$DP_COMMIT_FILE")" ;; esac \
      || add "BUILD-COMMIT" fail "$DP_COMMIT_FILE 없음"
    sha256sum "${bins[@]}" ${lic:+"$lic"} > "$REC/BUILD-SHA256.txt" 2>/dev/null
    add "해시 기록" pass "$(wc -l < "$REC/BUILD-SHA256.txt")줄 → $REC/BUILD-SHA256.txt"
    v=$("$DP_CLI_BIN" --version 2>&1 | head -1); [ -n "$v" ] && add "버전" pass "$v" || add "버전" fail "--version 출력 없음"
    write_json build ;;
  *) die "사용: dp_check.sh env|build" ;;
esac
"$DP_PY" -c "import json,sys; sys.exit(1 if json.load(open(sys.argv[1],encoding='utf-8'))['fail'] else 0)" "$OUTJ"
