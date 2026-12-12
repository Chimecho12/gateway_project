#!/usr/bin/env bash
# [admin] 성능 실측(가이드 Phase 6, NFR-DPP-01·02, FR-DPS-05). bench-llm 스윕 → 실제 감사 조건 3회(용량 안에서 가장 긴 프롬프트 +
# 출력 64) 증명 → 검증 3회 → 중앙값과 하루 표본 상한 floor(480 ÷ 중앙값(분) ÷ 3). 결과: 증명자 records/perf-<모델>/perf.md
#   bash dp_perf.sh <모델 키> [--runs 3] [--sequence 64,128,256,512]
# 상한이 config/audit/audit.json 의 daily_cap(기본 5)보다 작으면 daily_cap 을 그 값으로 낮춘다(사람이 고친다).
source "$(dirname "$0")/lib.sh"
MODEL="${1:-}"; shift || true
[ -n "$MODEL" ] || die "사용: dp_perf.sh <gpt2|gemma3>"
RUNS=3 SEQ=64,128,256,512
while [ $# -gt 0 ]; do case "$1" in --runs) RUNS="$2"; shift 2 ;; --sequence) SEQ="$2"; shift 2 ;; *) die "모르는 인자: $1" ;; esac; done
REG=$(mfield "$MODEL" dp_reg_id); DIR=$(mfield "$MODEL" dir); CAP=$(mfield "$MODEL" capacity)
NEW=64
PD="$P_WORK/perf-$MODEL"
if [ "${DP_STEP:-}" = prover-perf ]; then
  need_user dpprove; need_plain
  M="$DP_PROVER/models/$DIR"; K="$DP_PROVER/keys"; R="$DP_PROVER/records/perf-$MODEL"; mkdir -p "$R" "$PD"
  ( cd "$R" && "$DP_BENCH_BIN" --model "$MODEL" --hf "$(mfield "$MODEL" repo)" --sequence "$SEQ" > bench.log 2>&1 ); rc=$?
  [ "$rc" -eq 0 ] && ok "bench-llm exit=0, bench.csv $(($(wc -l < "$R/bench.csv") - 1))행" || bad "bench-llm exit=$rc ($(tail -1 "$R/bench.log"))"
  # 용량 - 출력 64 를 넘지 않는 가장 긴 프롬프트(같은 문장을 되풀이, 토큰 수는 DeepProve 처럼 센다)
  "$DP_PY" - "$KIT" "$M/tokenizer.json" $((CAP - NEW)) "$PD/long_prompt.txt" <<'PY' || exit 1
import sys
sys.path.insert(0, sys.argv[1])
import dptools
tok, limit = dptools.load_tokenizer(sys.argv[2]), int(sys.argv[3])
unit = "The ministry published its annual report on how public data was used."
n = 1
while len(dptools.dp_encode(tok, " ".join([unit] * (n + 1)))) <= limit:
    n += 1
text = " ".join([unit] * n)
open(sys.argv[4], "w", encoding="utf-8", newline="").write(text)
print(f"    프롬프트 {len(dptools.dp_encode(tok, text))}토큰 + 출력 {64} ≤ 용량 {limit + 64}")
PY
  export TMPDIR="$P_TMP" RNG_SEED; RNG_SEED=$(cat "$K/rng_seed"); export ZKML_BIT_LEN="$DP_BIT_LEN"
  for i in $(seq 1 "$RUNS"); do
    rm -f "$PD"/llm-proof-*.bin
    ( cd "$PD" && "${TIMECMD[@]}" "$DP_WORKER_BIN" --tensor-store temporary one-shot --model "$M/model.safetensors" --model-format safetensors \
        --tokenizer "$M/tokenizer.json" --config "$M/config.json" --prompt "$(cat long_prompt.txt)" --max-new-tokens "$NEW" \
        --params "$K/$REG" > "$R/run$i.log" 2>&1 ); rc=$?
    P=$(ls -t "$PD"/llm-proof-*.bin 2>/dev/null | head -1)
    [ "$rc" -eq 0 ] && [ -n "$P" ] || { bad "실측 $i 증명 exit=$rc"; continue; }
    mv "$P" "$HANDOFF/perf-$MODEL-$i.bin" && chmod 640 "$HANDOFF/perf-$MODEL-$i.bin"
    say "    run$i: $(grep -E 'Elapsed' "$R/run$i.log" | sed 's/^[[:space:]]*//')"
  done
  unset RNG_SEED
  exit 0
fi
if [ "${DP_STEP:-}" = verifier-perf ]; then
  need_user dpverify; need_plain
  K="$DP_VERIFIER/keys"; R="$DP_VERIFIER/records/perf-$MODEL"; mkdir -p "$R"
  for i in $(seq 1 "$RUNS"); do
    [ -e "$HANDOFF/perf-$MODEL-$i.bin" ] || continue
    W=$("$DP_PY" "$KIT/dptools.py" head "$HANDOFF/perf-$MODEL-$i.bin" --full | "$DP_PY" -c "import json,sys; print(len(json.load(sys.stdin)['tokens']) + $NEW)")
    "${TIMECMD[@]}" "$DP_CLI_BIN" verify "$HANDOFF/perf-$MODEL-$i.bin" --vk "$K/$REG.vk" --max-context "$W" --ignore-eos false > "$R/verify$i.log" 2>&1
    say "    verify$i exit=$? $(grep -E 'Elapsed' "$R/verify$i.log" | sed 's/^[[:space:]]*//')"
  done
  exit 0
fi
say "== $MODEL 성능 실측(용량 $CAP, $RUNS회) =="
DP_STEP=prover-perf as prover dp_perf.sh "$MODEL" --runs "$RUNS" --sequence "$SEQ" || exit 1
DP_STEP=verifier-perf as verifier dp_perf.sh "$MODEL" --runs "$RUNS" --sequence "$SEQ" || exit 1
# 두 계정의 기록을 증명자 records 에 모아 집계한다
R="$DP_PROVER/records/perf-$MODEL"
if [ "$DP_SINGLE" = 1 ]; then cp "$DP_VERIFIER/records/perf-$MODEL"/verify*.log "$R/" 2>/dev/null
else sudo sh -c "cp /home/dpverify/dp/records/perf-$MODEL/verify*.log '$R/' && chown dpprove:dpprove '$R'/verify*.log"; fi
if [ "$DP_SINGLE" = 1 ]; then py perf --dir "$R" --capacity "$CAP" --verify-limit "$DP_VERIFY_LIMIT_SEC" --md "$R/perf.md"
else sudo -u dpprove -H "$DP_PY" "$KIT/dptools.py" perf --dir "$R" --capacity "$CAP" --verify-limit "$DP_VERIFY_LIMIT_SEC" --md "$R/perf.md"; fi
rm -f "$HANDOFF/perf-$MODEL-"*.bin 2>/dev/null || sudo rm -f "$HANDOFF/perf-$MODEL-"*.bin
ok "실측표 줄과 하루 상한: $R/perf.md (README 의 실측표에 옮긴다)"
