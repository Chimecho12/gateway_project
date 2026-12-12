#!/usr/bin/env bash
# [dpverify] 표본마다 결과 JSON(IF-DP-08 1판)을 만들고 AUDIT-RESULT-01 로 서명해 results/<sid>.result.json 에 쓴다.
# 코드: bind → A-BND, window → A-VRF, oom·timeout·error → A-ERR(재시도 1회 뒤), verify exit≠0·프롬프트 불일치 → A-VRF,
# 일치 → A-OK, 불일치 → 보조 판정 같음 A-QNT / 다름 A-MDL. 보조 판정을 기다리는 표본은 건너뛴다(DP_NO_AUX=1 이면 A-UNK 로 닫음).
# 결과에는 원문·토큰 열이 없다. 해시 목록(xfer-manifest.sha256)은 dp_round.sh 가 내보낼 때 만든다.
source "$(dirname "$0")/lib.sh"
need_user dpverify
need_plain
K="$DP_VERIFIER/keys"
[ -s "$K/result_sign.json" ] || die "결과 서명 열쇠가 없다(dp_keys.sh verifier)"
n=0 wait=0
for pj in "$HANDOFF"/smp-*.prove.json; do
  [ -e "$pj" ] || continue
  sid=$(sid_of "$pj")
  [ -e "$RESULTS/$sid.result.json" ] && continue
  [ -e "$V_DIR/$sid.verify.json" ] || { skip "$sid 아직 검증 전"; continue; }
  REG=$("$DP_PY" -c "import json,sys; print(json.load(open(sys.argv[1],encoding='utf-8'))['bundle']['dp_reg_id'])" "$HANDOFF/$sid.bundle.json")
  BID=$(py models | awk -v r="$REG" '$2 == r {print $1}' | head -1)
  BL=$("$DP_PY" -c "import json,sys; b=(json.load(open(sys.argv[1],encoding='utf-8')).get('baseline') or {}); print(b.get('baseline_id',''))" \
       "$DP_VERIFIER/records/dp_registry-$BID.json" 2>/dev/null)
  out=$(py result --bundle "$HANDOFF/$sid.bundle.json" --prove "$pj" --verify "$V_DIR/$sid.verify.json" --aux "$HANDOFF/$sid.aux.json" \
        --vk "$K/$REG.vk" --key "$K/result_sign.json" --out-dir "$RESULTS" ${BL:+--baseline-id "$BL"} ${DP_NO_AUX:+--no-aux} 2>&1)
  rc=$?
  if [ "$rc" -eq 7 ]; then wait=$((wait + 1)); say "[대기] $sid 보조 판정을 기다린다"; continue; fi
  [ "$rc" -eq 0 ] || { bad "$sid 결과를 만들지 못함: $out"; continue; }
  rm -f "$RESULTS/$sid.need-aux"
  say "[결과] $out"
  n=$((n + 1))
done
say "결과 단계: $n개 서명, 보조 판정 대기 $wait개"
