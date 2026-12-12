#!/usr/bin/env bash
# [admin] 표본 감사 한 바퀴. 매체(USB 등)로 옮겨 온 묶음을 받아 증명·검증·보조 판정·결과 서명을 각 계정으로 돌리고 결과를 내보낸다.
#   bash dp_round.sh [all|intake|prove|verify|aux|result|outtake|cleanup]   (기본 all)
# 전달 폴더(DP_XFER, Windows 의 %USERPROFILE%\dp-xfer 를 WSL 에서 본 경로):
#   to-teampc/    발표 PC 의 n2sf.ps1 audit pull 이 받은 <sid>.bundle.age + .sha256(age 암호문). intake 가 prover/inbox 로 옮기고 지운다
#   from-teampc/  outtake 가 서명한 <sid>.result.json 과 xfer-manifest.sha256 을 둔다. 발표 PC 의 n2sf.ps1 audit push 가 gw 로 보낸다
# 결과에는 원문이 없다(코드·해시·시간만). 내보낸 표본의 평문 묶음(작업 폴더·handoff 의 .bundle.json)은 cleanup 이 지운다.
source "$(dirname "$0")/lib.sh"
STEP="${1:-all}"
[ -n "$DP_XFER" ] || [ "$STEP" = prove ] || [ "$STEP" = verify ] || [ "$STEP" = aux ] || [ "$STEP" = result ] || [ "$STEP" = cleanup ] \
  || die "DP_XFER(전달 폴더)를 정한다. 예: export DP_XFER=/mnt/c/Users/<Windows사용자이름>/dp-xfer"
IN="$DP_XFER/to-teampc"
OUT="$DP_XFER/from-teampc"
SENT="$DP_PLAIN/results/sent.list"

intake() {
  need_plain
  mkdir -p "$IN"
  local n=0 f sid
  for f in "$IN"/smp-*.bundle.age; do
    [ -e "$f" ] || continue
    sid=$(sid_of "$f")
    [ -e "$f.sha256" ] || { bad "$sid 해시 파일이 없다(.sha256 도 함께 옮긴다)"; continue; }
    if grep -qx "$sid.result.json" "$SENT" 2>/dev/null || [ -e "$RESULTS/$sid.result.json" ]; then
      skip "$sid 는 이미 결과를 만들었다(다시 받은 묶음은 지움)"; rm -f "$f" "$f.sha256"; continue
    fi
    put dpprove 600 "$f" "$P_INBOX/$(basename "$f")" && put dpprove 600 "$f.sha256" "$P_INBOX/$(basename "$f").sha256" \
      && rm -f "$f" "$f.sha256" && n=$((n + 1))
  done
  ok "받은 묶음 $n개를 prover/inbox 로 옮겼다(전달 폴더에서는 지움)"
}

outtake() {
  mkdir -p "$OUT"
  [ -e "$SENT" ] || : > "$SENT" 2>/dev/null || sudo touch "$SENT"
  local n=0 f name
  # 새로 만든 결과만(이미 내보낸 것은 sent.list)
  for f in "$RESULTS"/smp-*.result.json; do
    [ -e "$f" ] || continue
    name=$(basename "$f")
    grep -qx "$name" "$SENT" 2>/dev/null && continue
    if [ "$DP_SINGLE" = 1 ]; then cp "$f" "$OUT/"; else sudo cp "$f" "$OUT/"; fi
    if [ "$DP_SINGLE" = 1 ]; then echo "$name" >> "$SENT"; else echo "$name" | sudo tee -a "$SENT" > /dev/null; fi
    n=$((n + 1))
  done
  "$DP_PY" "$KIT/dptools.py" manifest --dir "$OUT" > /dev/null
  ok "결과 $n개와 해시 목록을 $OUT 에 두었다. 매체로 발표 PC 의 dp-xfer\\from-teampc 로 옮긴 뒤 n2sf.ps1 audit push"
  (cd "$OUT" && sha256sum -c xfer-manifest.sha256 | sed 's/^/    /')
}

cleanup() {
  # 결과를 내보낸 표본의 평문 묶음을 지운다(증명 파일은 DP_PROOF_DAYS 동안 둔다: dp_purge.sh)
  local n=0 name sid
  [ -e "$SENT" ] || { skip "내보낸 결과가 없다"; return 0; }
  while IFS= read -r name <&3; do
    sid="${name%%.*}"
    [ -n "$sid" ] || continue
    if [ "$DP_SINGLE" = 1 ]; then rm -rf "$P_WORK/$sid" "$HANDOFF/$sid.bundle.json" "$HANDOFF/$sid.aux.json"
    else sudo rm -rf "$P_WORK/$sid" "$HANDOFF/$sid.bundle.json" "$HANDOFF/$sid.aux.json"; fi
    n=$((n + 1))
  done 3< "$SENT"
  ok "내보낸 표본 $n개의 평문 묶음을 지웠다"
}

case "$STEP" in
  intake) intake ;;
  prove) as prover dp_prove.sh ;;
  verify) as verifier dp_verify.sh ;;
  aux) as prover dp_aux.sh ;;
  result) as verifier dp_result.sh ;;
  outtake) outtake ;;
  cleanup) cleanup ;;
  all)
    intake
    as prover dp_prove.sh
    as verifier dp_verify.sh
    as prover dp_aux.sh
    as verifier dp_result.sh
    outtake
    cleanup ;;
  *) die "사용: dp_round.sh [all|intake|prove|verify|aux|result|outtake|cleanup]" ;;
esac
