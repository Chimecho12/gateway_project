#!/usr/bin/env bash
# [dpprove] 보조 판정(가이드 7-6, FR-DPC-02, L 모드): 검증자가 표시한 불일치 표본(results/<sid>.need-aux)마다 승인 실수 모델로
# 같은 입력 토큰·같은 max_new_tokens 를 순수 탐욕 생성해(결정 7) 서빙 출력과 같은지 handoff/<sid>.aux.json 에 쓴다.
# 같으면 A-QNT(정직한 정수화 차이), 다르면 A-MDL. DP_DIAG=1 이면 extract-logits 진단도 남긴다(판정에는 쓰지 않음, FR-DPB-03).
source "$(dirname "$0")/lib.sh"
need_user dpprove
need_plain
n=0
for mark in "$RESULTS"/smp-*.need-aux; do
  [ -e "$mark" ] || continue
  sid=$(sid_of "$mark")
  [ -e "$HANDOFF/$sid.aux.json" ] && continue
  B="$P_WORK/$sid/$sid.bundle.json"
  [ -s "$B" ] || { bad "$sid 작업 폴더에 묶음이 없다"; continue; }
  REG=$("$DP_PY" -c "import json,sys; print(json.load(open(sys.argv[1],encoding='utf-8'))['bundle']['dp_reg_id'])" "$B")
  MODEL=$(py models | awk -v r="$REG" '$2 == r {print $1}')
  M="$DP_PROVER/models/$(mfield "$MODEL" dir)"
  if py aux --bundle "$B" --model "$M" --out "$HANDOFF/$sid.aux.json" > /dev/null; then
    eq=$("$DP_PY" -c "import json,sys; print(json.load(open(sys.argv[1],encoding='utf-8'))['equal'])" "$HANDOFF/$sid.aux.json")
    say "[보조] $sid 서빙 출력 = 승인 실수 모델 출력: $eq"
  else bad "$sid 보조 판정 실패"; continue; fi
  if [ "${DP_DIAG:-0}" = 1 ]; then
    export RNG_SEED; RNG_SEED=$(cat "$DP_PROVER/keys/rng_seed"); export ZKML_BIT_LEN="$DP_BIT_LEN"
    "$DP_EXTRACT_BIN" --model "$M" --tokens "$(py ids --sample "$B")" > "$P_WORK/$sid/logits.json" 2> "$P_WORK/$sid/logits.log" \
      && py diag --sample "$B" --logits "$P_WORK/$sid/logits.json" > "$P_WORK/$sid/diag.json" \
      && say "    진단: $P_WORK/$sid/diag.json" || say "    진단 실패(판정에는 영향 없음): $(tail -1 "$P_WORK/$sid/logits.log")"
    unset RNG_SEED
  fi
  n=$((n + 1))
done
say "보조 판정 단계: $n개"
