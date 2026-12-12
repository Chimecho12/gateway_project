#!/usr/bin/env bash
# [dpprove] 승인 모델 파일(가이드 Phase 4-2 수정판). 최신 커밋 대신 고정 리비전(models.json)으로 세 파일을 받고 해시를 대조·기록한다.
#   bash dp_model.sh <gpt2|gemma3>            받기 + 대조(인터넷, Gemma 3 는 약관 동의 계정의 로그인 캐시 필요)
#   bash dp_model.sh <gpt2|gemma3> --check    이미 있는 파일만 대조
# 기록: ~/dp/records/model-sha256-<모델>.txt, setup-model-digest-<모델>.txt (FR-DPR-01 승인 모델의 정의)
source "$(dirname "$0")/lib.sh"
need_user dpprove
MODEL="${1:-}"; [ -n "$MODEL" ] || die "사용: dp_model.sh <gpt2|gemma3> [--check]"
DIR="$DP_PROVER/models/$(mfield "$MODEL" dir)"
mkdir -p "$DIR" "$DP_PROVER/records"
if [ "${2:-}" = --check ]; then
  py model --key "$MODEL" --model-dir "$DIR" --records "$DP_PROVER/records" || exit 1
else
  py fetch --key "$MODEL" --dest "$DIR" --records "$DP_PROVER/records" || exit 1
fi
chmod 700 "$DIR" 2>/dev/null
ok "$MODEL 승인 모델 파일 대조 끝($DIR)"
