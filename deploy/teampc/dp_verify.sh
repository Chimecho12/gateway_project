#!/usr/bin/env bash
# [dpverify] handoff 의 증명마다: 묶음 서명·수신자 다시 확인 → 자기 .vk 해시 = 등록 vk 해시 → 창을 묶음에서 직접 계산 →
# verify(가이드 5-4·7-4) → 서빙 출력과 증명 출력 토큰 단위 대조(compare). 불일치면 results/<sid>.need-aux 표식(보조 판정 요청).
# 검증자는 가중치·.pk·RNG_SEED 없이 .vk 와 tokenizer.json 만 쓴다. 검증 시간이 DP_VERIFY_LIMIT_SEC 를 넘으면 기록에 남긴다.
source "$(dirname "$0")/lib.sh"
need_user dpverify
need_plain
K="$DP_VERIFIER/keys"
mkdir -p "$V_DIR" "$RESULTS"
n=0
for pj in "$HANDOFF"/smp-*.prove.json; do
  [ -e "$pj" ] || continue
  sid=$(sid_of "$pj")
  out="$V_DIR/$sid.verify.json"
  [ -e "$out" ] && continue
  B="$HANDOFF/$sid.bundle.json"
  status=$("$DP_PY" -c "import json,sys; print(json.load(open(sys.argv[1],encoding='utf-8'))['status'])" "$pj")
  if [ "$status" != ok ]; then
    printf '{"sample_id": "%s", "skipped": "%s"}\n' "$sid" "$status" > "$out"
    skip "$sid 증명 단계 결과 $status (검증 없음)"
    n=$((n + 1)); continue
  fi
  if ! py check "$B" --pub "$K/xfer.pub" --ring "$K/dp_export.json" > /dev/null 2> "$V_DIR/$sid.check.err"; then
    bad "$sid 묶음 서명·수신자 확인 실패: $(tail -1 "$V_DIR/$sid.check.err") (결과를 만들지 않는다)"
    continue
  fi
  REG=$("$DP_PY" -c "import json,sys; print(json.load(open(sys.argv[1],encoding='utf-8'))['bundle']['dp_reg_id'])" "$B")
  MODEL=$(py models | awk -v r="$REG" '$2 == r {print $1}')
  VK="$K/$REG.vk"
  want=$("$DP_PY" -c "import json,sys; print(json.load(open(sys.argv[1],encoding='utf-8'))['vk_sha256'])" "$DP_VERIFIER/records/dp_registry-$MODEL.json" 2>/dev/null)
  have=$(sha256sum "$VK" 2>/dev/null | cut -d' ' -f1)
  if [ -z "$have" ] || [ "$have" != "$want" ]; then
    bad "$sid 검증 키 해시가 등록 vk 해시와 다르다(DP-02). 검증하지 않는다"
    continue
  fi
  W=$(py window --bundle "$B" --tokenizer "$K/tokenizer-$MODEL.json" 2> "$V_DIR/$sid.window.err")
  wrc=$?
  if [ "$wrc" -ne 0 ]; then
    vrc=1; W=0
    echo "창을 정하지 못함: $(tail -1 "$V_DIR/$sid.window.err")" > "$V_DIR/$sid-verify.log"
  else
    "${TIMECMD[@]}" "$DP_CLI_BIN" verify "$HANDOFF/$sid.bin" --vk "$VK" --max-context "$W" --ignore-eos false > "$V_DIR/$sid-verify.log" 2>&1
    vrc=$?
  fi
  if [ "$vrc" -eq 0 ]; then
    py compare --bundle "$B" --proof "$HANDOFF/$sid.bin" --tokenizer "$K/tokenizer-$MODEL.json" > "$V_DIR/$sid.compare.json" || vrc=1
  else
    echo '{}' > "$V_DIR/$sid.compare.json"
  fi
  "$DP_PY" - "$sid" "$vrc" "$V_DIR" "$KIT" "$DP_VERIFY_LIMIT_SEC" <<'PY'
import json, sys
from pathlib import Path
sid, vrc, vdir, kit, limit = sys.argv[1], int(sys.argv[2]), Path(sys.argv[3]), sys.argv[4], float(sys.argv[5])
sys.path.insert(0, kit)
import dptools
t = dptools.parse_timelog(vdir / f"{sid}-verify.log")
c = json.loads((vdir / f"{sid}.compare.json").read_text(encoding="utf-8") or "{}")
doc = {"sample_id": sid, "verify_exit": vrc, "verify_sec": t["sec"], "peak_rss_mib": t["peak_rss_mib"],
       "within_limit": t["sec"] is not None and t["sec"] <= limit}
for k in ("prompt_match", "prompt_tokens_match", "equal", "first_divergence", "match_len", "need_aux"):
    doc[k] = c.get(k)
dptools.write_json(vdir / f"{sid}.verify.json", doc)
PY
  if [ "$vrc" -ne 0 ]; then bad "$sid 검증 exit=$vrc ($(grep -E 'Error|claims|belong|carry' "$V_DIR/$sid-verify.log" | tail -1))"
  elif grep -q '"need_aux": true' "$V_DIR/$sid.compare.json"; then
    echo "$sid" > "$RESULTS/$sid.need-aux"; chmod 640 "$RESULTS/$sid.need-aux" 2>/dev/null
    say "[불일치] $sid 검증 exit=0, 출력이 증명과 다름 → 보조 판정 요청"
  else ok "$sid 검증 exit=0, 대조 일치"; fi
  n=$((n + 1))
done
say "검증 단계: $n개"
