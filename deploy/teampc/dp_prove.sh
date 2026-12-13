#!/usr/bin/env bash
# [dpprove] inbox 의 묶음마다: 해시·복호화·서명·수신자 확인 → 결속·창 확인 → one-shot 증명(실패하면 한 번 더) → handoff.
# 가이드 7-2 와 같은 one-shot 인자. --max-new-tokens 는 묶음의 gen.max_new_tokens, 프롬프트는 dptools prep 이 만든 글
# (Gemma 3 는 앞의 <bos> 글자를 뺀다). 창은 그 프롬프트 토큰 수 + max_new_tokens 이고 묶음의 window·등록 용량과 같아야 한다.
# handoff/<sid>.prove.json 의 status: ok | bind(토큰 왕복 실패 → A-BND) | window(창·용량 → A-VRF) | oom | timeout | error(→ A-ERR)
# 증명 파일·묶음(서명 봉투)은 handoff 에 640 으로 둔다(검증자가 서명을 다시 확인한다). 원문은 작업 공간 밖으로 나가지 않는다.
source "$(dirname "$0")/lib.sh"
need_user dpprove
need_plain
K="$DP_PROVER/keys"
[ -s "$K/xfer.agekey" ] && [ -s "$K/dp_export.json" ] || die "전달 개인키 또는 게이트웨이 서명 공개키가 없다(dp_keys.sh prover, import-ring)"
mkdir -p "$P_INBOX/rejected" "$P_WORK" "$P_TMP" "$HANDOFF"
n=0
for age in "$P_INBOX"/smp-*.bundle.age; do
  [ -e "$age" ] || continue
  sid=$(sid_of "$age")
  [ -e "$HANDOFF/$sid.prove.json" ] && { skip "$sid 이미 증명함"; continue; }
  W="$P_WORK/$sid"; mkdir -p "$W" && chmod 700 "$W"
  if ! py unpack "$age" --identity "$K/xfer.agekey" --pub "$K/xfer.pub" --ring "$K/dp_export.json" --out "$W" > "$W/unpack.json" 2> "$W/unpack.err"; then
    bad "$sid 묶음 거부: $(tail -1 "$W/unpack.err")"
    mv "$age" "$age.sha256" "$P_INBOX/rejected/" 2>/dev/null
    rm -rf "$W"
    continue
  fi
  B="$W/$sid.bundle.json"
  REG=$("$DP_PY" -c "import json,sys; print(json.load(open(sys.argv[1],encoding='utf-8'))['bundle']['dp_reg_id'])" "$B")
  MODEL=$(py models | awk -v r="$REG" '$2 == r {print $1}')
  [ -n "$MODEL" ] || { bad "$sid 승인 모델 표에 없는 등록 ID $REG"; continue; }
  M="$DP_PROVER/models/$(mfield "$MODEL" dir)"
  py prep --bundle "$B" --tokenizer "$M/tokenizer.json" --prompt-out "$W/prompt.txt" > "$W/prep.json"
  prep_rc=$?
  status=ok attempts=0 proof="" rc=0
  if [ "$prep_rc" -ne 0 ]; then
    status=$("$DP_PY" -c "import json,sys; print(json.load(open(sys.argv[1],encoding='utf-8'))['status'])" "$W/prep.json" 2>/dev/null || echo error)
  else
    NEW=$("$DP_PY" -c "import json,sys; print(json.load(open(sys.argv[1],encoding='utf-8'))['max_new_tokens'])" "$W/prep.json")
    # 끝 줄바꿈을 지키며 읽는다($(cat) 는 끝 줄바꿈을 지워 프롬프트가 달라진다. Gemma 3 모델 입력은 줄바꿈으로 끝난다)
    PROMPT=$(cat "$W/prompt.txt"; printf x); PROMPT=${PROMPT%x}
    export TMPDIR="$P_TMP" RNG_SEED; RNG_SEED=$(cat "$K/rng_seed"); export ZKML_BIT_LEN="$DP_BIT_LEN"
    for attempts in 1 2; do
      rm -f "$W"/llm-proof-*.bin
      ( cd "$W" && "${TIMECMD[@]}" timeout "$DP_PROVE_TIMEOUT_SEC" "$DP_WORKER_BIN" --tensor-store temporary one-shot \
          --model "$M/model.safetensors" --model-format safetensors --tokenizer "$M/tokenizer.json" --config "$M/config.json" \
          --prompt "$PROMPT" --max-new-tokens "$NEW" --params "$K/$REG" > "prove-$attempts.log" 2>&1 )
      rc=$?
      proof=$(ls -t "$W"/llm-proof-*.bin 2>/dev/null | head -1)
      [ "$rc" -eq 0 ] && [ -n "$proof" ] && break
      find "$P_TMP" -mindepth 1 -delete 2>/dev/null  # 끊긴 증명의 임시 텐서(가이드 10-1)
      say "    $sid 증명 실패 exit=$rc (시도 $attempts)"
    done
    unset RNG_SEED
    if [ "$rc" -eq 0 ] && [ -n "$proof" ]; then status=ok
    elif [ "$rc" -eq 137 ]; then status=oom
    elif [ "$rc" -eq 124 ]; then status=timeout
    else status=error; fi
  fi
  if [ "$status" = ok ]; then
    mv "$proof" "$HANDOFF/$sid.bin" && chmod 640 "$HANDOFF/$sid.bin"
  fi
  cp "$B" "$HANDOFF/$sid.bundle.json" && chmod 640 "$HANDOFF/$sid.bundle.json"
  "$DP_PY" - "$W" "$sid" "$status" "$attempts" "$HANDOFF" "$KIT" <<'PY'
import json, sys
from pathlib import Path
w, sid, status, attempts, handoff, kit = Path(sys.argv[1]), *sys.argv[2:]
sys.path.insert(0, kit)
import dptools
log = w / f"prove-{attempts}.log"
t = dptools.parse_timelog(log) if status != "bind" and status != "window" else {"sec": None, "peak_rss_mib": None}
proof = Path(handoff) / f"{sid}.bin"
doc = {"sample_id": sid, "status": status, "attempts": int(attempts) if status not in ("bind", "window") else 0, "prove_sec": t["sec"],
       "peak_rss_mib": t["peak_rss_mib"], "proof_sha256": dptools.sha256_file(proof) if status == "ok" and proof.is_file() else None}
dptools.write_json(Path(handoff) / f"{sid}.prove.json", doc, 0o640)
PY
  rm -f "$age" "$age.sha256"
  n=$((n + 1))
  [ "$status" = ok ] && ok "$sid 증명($MODEL) → handoff/$sid.bin" || bad "$sid 증명 안 됨: $status"
done
say "증명 단계: 묶음 $n개 처리"
