#!/usr/bin/env bash
# [admin] 기준선(가이드 Phase 7, FR-DPB-01~05, DP-03). gw 를 표본 강제 모드(N2SF_AUDIT_FORCE=1)로 두고 정직한 노드 출력 20건 묶음을
# 받아 dp_round.sh 로 돌린 뒤, 그 표본들의 결과로 n·k·Clopper–Pearson 상한 u·m* 를 셈해 등록부 항목에 넣는다.
#   bash dp_baseline.sh <모델 키> <표본 ID 목록 파일> [--method prove-all-20|extract-logits+5|standin]
# 결과: 검증자 records/baseline-<모델>.json, 등록부 항목 records/dp_registry-<모델>.json 의 baseline 칸, DP_OUT 사본.
# 20건 모두 일치해도 u = 0.1391, m* = 6(n=20 창에서 불일치 6건 이상이면 G-ALM).
source "$(dirname "$0")/lib.sh"
MODEL="${1:-}"; LIST="${2:-}"
[ -n "$MODEL" ] && [ -s "$LIST" ] || die "사용: dp_baseline.sh <gpt2|gemma3> <표본 ID 목록 파일>"
METHOD=prove-all-20
[ "${3:-}" = --method ] && METHOD="${4:?}"
REG=$(mfield "$MODEL" dp_reg_id)
DAY=$(date +%Y%m%d)
if [ "${DP_STEP:-}" = verifier-baseline ]; then
  need_user dpverify
  R="$DP_VERIFIER/records"
  py baseline --results "$RESULTS" --reg-id "$REG" --samples "$LIST" --baseline-id "bl-$REG-$DAY" --method "$METHOD" \
    --out "$R/baseline-$MODEL.json" || exit 1
  "$DP_PY" - "$R/dp_registry-$MODEL.json" "$R/baseline-$MODEL.json" <<'PY' || exit 1
import json, sys
entry, base = (json.load(open(p, encoding="utf-8")) for p in sys.argv[1:3])
entry["baseline"] = base
with open(sys.argv[1], "w", encoding="utf-8", newline="\n") as f:
    f.write(json.dumps(entry, ensure_ascii=False, indent=1) + "\n")
PY
  ok "기준선 $REG: 등록부 항목에 넣었다"
  exit 0
fi
DP_STEP=verifier-baseline as verifier dp_baseline.sh "$@" || exit 1
if [ -n "$DP_OUT" ]; then
  mkdir -p "$DP_OUT"
  if [ "$DP_SINGLE" = 1 ]; then cp "$DP_VERIFIER/records/dp_registry-$MODEL.json" "$DP_OUT/"; else sudo cp "/home/dpverify/dp/records/dp_registry-$MODEL.json" "$DP_OUT/"; fi
  ok "기준선을 넣은 등록부 항목을 $DP_OUT/dp_registry-$MODEL.json 에 두었다(발표 PC 에서 n2sf.ps1 audit register 로 gw 에 넣는다)"
fi
