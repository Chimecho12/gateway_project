#!/usr/bin/env bash
# 검증 키 등록과 자기 일치 시험(가이드 Phase 5, FR-DPR-02~05, 인수 시나리오 DP-01·02). 관리자가 부른다.
#   bash dp_register.sh <모델 키: gpt2|gemma3> [--capacity N]
# 순서: [prover] 모델 파일 해시 대조 → setup(용량) → [admin] .vk·tokenizer.json 만 검증자에게 → [prover] 자기 일치 증명
#      → [verifier] 검증(exit 0, Proof verified successfully) → 거부 두 가지(창 +1, 키 없음) → [prover] 등록부 항목
# 결과: 증명자 records/dp_registry-<모델>.json(게이트웨이 등록부 항목, 모두 맞으면 status active), DP_OUT 에 같은 파일 사본.
# 같은 등록 ID 를 다시 만들면 이전 키로 만든 증명은 이전 .vk 로만 검증된다(가이드 10-5). 이전 .vk 는 지우지 않는다.
source "$(dirname "$0")/lib.sh"
MODEL="${1:-}"; shift || true
[ -n "$MODEL" ] || die "사용: dp_register.sh <gpt2|gemma3>"
CAP=""
while [ $# -gt 0 ]; do case "$1" in --capacity) CAP="$2"; shift 2 ;; *) die "모르는 인자: $1" ;; esac; done
REG=$(mfield "$MODEL" dp_reg_id) || die "승인 모델 표에 없는 모델: $MODEL"
DIR=$(mfield "$MODEL" dir)
[ -n "$CAP" ] || CAP=$(mfield "$MODEL" capacity)
FAIL=0

# 각 역할 단계는 이 파일을 다른 계정으로 다시 부른다(step 인자)
if [ "${DP_STEP:-}" = prover-setup ]; then
  need_user dpprove; need_plain
  M="$DP_PROVER/models/$DIR"; K="$DP_PROVER/keys"; R="$DP_PROVER/records"; mkdir -p "$R"
  py model --key "$MODEL" --model-dir "$M" --records "$R" || exit 5
  [ -s "$K/rng_seed" ] || die "RNG_SEED 가 없다. dp_keys.sh prover 를 먼저"
  export RNG_SEED; RNG_SEED=$(cat "$K/rng_seed"); export ZKML_BIT_LEN="$DP_BIT_LEN"
  "${TIMECMD[@]}" "$DP_WORKER_BIN" setup --model "$M/model.safetensors" --model-format safetensors \
    --tokenizer "$M/tokenizer.json" --config "$M/config.json" --max-context "$CAP" --out "$K/$REG" > "$R/setup-$REG.log" 2>&1
  rc=$?; unset RNG_SEED
  grep -E "Wrote proving key|Elapsed|Maximum resident" "$R/setup-$REG.log" | sed 's/^/    /'
  [ "$rc" -eq 0 ] && [ -s "$K/$REG.vk" ] || { bad "setup exit=$rc (로그 $R/setup-$REG.log)"; exit 1; }
  ok "setup exit=0, 키 $REG.pk·$REG.vk"
  exit 0
fi
if [ "${DP_STEP:-}" = prover-selftest ]; then
  need_user dpprove; need_plain
  M="$DP_PROVER/models/$DIR"; K="$DP_PROVER/keys"; W="$P_WORK/selftest-$MODEL"; mkdir -p "$W"
  export TMPDIR="$P_TMP" RNG_SEED; RNG_SEED=$(cat "$K/rng_seed"); export ZKML_BIT_LEN="$DP_BIT_LEN"
  PROMPT=$(mfield "$MODEL" selftest_prompt); NEW=$(mfield "$MODEL" selftest_new)
  ( cd "$W" && rm -f llm-proof-*.bin && "${TIMECMD[@]}" "$DP_WORKER_BIN" --tensor-store temporary one-shot \
      --model "$M/model.safetensors" --model-format safetensors --tokenizer "$M/tokenizer.json" --config "$M/config.json" \
      --prompt "$PROMPT" --max-new-tokens "$NEW" --params "$K/$REG" > selftest-prove.log 2>&1 )
  rc=$?; unset RNG_SEED
  grep -E "Successfully generated|does not carry|Elapsed|Maximum resident" "$W/selftest-prove.log" | sed 's/^/    /'
  P=$(ls -t "$W"/llm-proof-*.bin 2>/dev/null | head -1)
  [ "$rc" -eq 0 ] && [ -n "$P" ] || { bad "자기 일치 증명 exit=$rc"; exit 1; }
  cp "$P" "$HANDOFF/selftest-$MODEL.bin" && chmod 640 "$HANDOFF/selftest-$MODEL.bin" && rm -f "$P"
  ok "자기 일치 증명 exit=0 → handoff/selftest-$MODEL.bin"
  exit 0
fi
if [ "${DP_STEP:-}" = verifier-selftest ]; then
  need_user dpverify; need_plain
  K="$DP_VERIFIER/keys"; mkdir -p "$V_DIR"
  PROMPT=$(mfield "$MODEL" selftest_prompt); NEW=$(mfield "$MODEL" selftest_new)
  W=$(py window --tokenizer "$K/tokenizer-$MODEL.json" --prompt "$PROMPT" --new "$NEW") || exit 1
  "${TIMECMD[@]}" "$DP_CLI_BIN" verify "$HANDOFF/selftest-$MODEL.bin" --vk "$K/$REG.vk" --max-context "$W" --ignore-eos false \
    > "$V_DIR/selftest-$MODEL-verify.log" 2>&1
  rc=$?
  grep -E "with prompt|verified successfully|Elapsed|Maximum resident" "$V_DIR/selftest-$MODEL-verify.log" | sed 's/^/    /'
  if [ "$rc" -eq 0 ] && grep -q "Proof verified successfully" "$V_DIR/selftest-$MODEL-verify.log"; then ok "검증 exit=0 (창 $W)"; else bad "검증 exit=$rc"; FAIL=1; fi
  out=$("$DP_CLI_BIN" verify "$HANDOFF/selftest-$MODEL.bin" --vk "$K/$REG.vk" --max-context $((W + 1)) --ignore-eos false 2>&1); rc=$?
  if [ "$rc" -ne 0 ] && grep -q "proof claims a context window of" <<< "$out"; then ok "거부: 창 +1 → $(tail -1 <<< "$out")"; else bad "창 +1 이 거부되지 않았다"; FAIL=1; fi
  out=$("$DP_CLI_BIN" verify "$HANDOFF/selftest-$MODEL.bin" --max-context "$W" --ignore-eos false 2>&1); rc=$?
  if [ "$rc" -ne 0 ] && grep -q "does not carry a verifying key" <<< "$out"; then ok "거부: 키 없음 → $(tail -1 <<< "$out")"; else bad "키 없는 검증이 거부되지 않았다"; FAIL=1; fi
  "$DP_PY" "$KIT/dptools.py" head "$HANDOFF/selftest-$MODEL.bin" --no-text | sed 's/^/    /'
  exit "$FAIL"
fi
if [ "${DP_STEP:-}" = prover-registry ]; then
  need_user dpprove
  R="$DP_PROVER/records"
  py registry --key "$MODEL" --model-dir "$DP_PROVER/models/$DIR" --keys "$DP_PROVER/keys/$REG" --records "$R" \
    --status "${DP_REG_STATUS:-pending}" --out "$R/dp_registry-$MODEL.json" --record "$R/dp_record-$MODEL.json" ${DP_SKIP_PK:+--skip-pk} || exit 1
  exit 0
fi

# 관리자 흐름
say "== $MODEL 등록($REG, 용량 $CAP) =="
DP_STEP=prover-setup as prover dp_register.sh "$MODEL" --capacity "$CAP" || exit 1
# .vk 와 tokenizer.json 만 검증자에게(가이드 5-2). 가중치·.pk·RNG_SEED 는 넘기지 않는다
if [ "$DP_SINGLE" = 1 ]; then
  put dpverify 600 "$DP_PROVER/keys/$REG.vk" "$DP_VERIFIER/keys/$REG.vk"
  put dpverify 644 "$DP_PROVER/models/$DIR/tokenizer.json" "$DP_VERIFIER/keys/tokenizer-$MODEL.json"
else
  sudo install -o dpverify -g dpverify -m 600 "/home/dpprove/dp/keys/$REG.vk" "/home/dpverify/dp/keys/$REG.vk"
  sudo install -o dpverify -g dpverify -m 644 "/home/dpprove/dp/models/$DIR/tokenizer.json" "/home/dpverify/dp/keys/tokenizer-$MODEL.json"
  [ "$(sudo sha256sum "/home/dpprove/dp/keys/$REG.vk" | cut -d' ' -f1)" = "$(sudo sha256sum "/home/dpverify/dp/keys/$REG.vk" | cut -d' ' -f1)" ] \
    || { bad ".vk 해시가 두 계정에서 다르다"; exit 1; }
fi
ok ".vk·tokenizer.json 을 검증자에게 넘겼다"
DP_STEP=prover-selftest as prover dp_register.sh "$MODEL" || exit 1
if DP_STEP=verifier-selftest as verifier dp_register.sh "$MODEL"; then STATUS=active; else STATUS=pending; FAIL=1; fi
DP_REG_STATUS=$STATUS DP_STEP=prover-registry as prover dp_register.sh "$MODEL" || exit 1
# 검증자도 등록 vk 해시를 갖는다(dp_verify.sh 가 자기 .vk 와 대조)
if [ "$DP_SINGLE" = 1 ]; then put dpverify 644 "$DP_PROVER/records/dp_registry-$MODEL.json" "$DP_VERIFIER/records/dp_registry-$MODEL.json"
else sudo install -o dpverify -g dpverify -m 644 "/home/dpprove/dp/records/dp_registry-$MODEL.json" "/home/dpverify/dp/records/dp_registry-$MODEL.json"; fi
if [ -n "$DP_OUT" ]; then
  mkdir -p "$DP_OUT"
  if [ "$DP_SINGLE" = 1 ]; then cp "$DP_PROVER/records/dp_registry-$MODEL.json" "$DP_OUT/"; else sudo cp "/home/dpprove/dp/records/dp_registry-$MODEL.json" "$DP_OUT/"; fi
  ok "등록부 항목(status $STATUS)을 $DP_OUT/dp_registry-$MODEL.json 에 두었다"
fi
[ "$FAIL" -eq 0 ] && ok "$MODEL 등록 끝: status active" || bad "$MODEL 등록: 자기 일치 시험이 맞지 않아 status pending"
exit "$FAIL"
