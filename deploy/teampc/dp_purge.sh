#!/usr/bin/env bash
# [admin] 증명 파일 보관 기한(DP_PROOF_DAYS, 기본 30일, FR-DPL-02)이 지난 handoff/*.bin 을 지우고 해시만 장부에 남긴다.
# 끊긴 증명이 남긴 임시 텐서(prover/tmp)도 비운다(가이드 10-2). 장부: 증명자 records/purge-ledger.txt
#   bash dp_purge.sh [--days N]
source "$(dirname "$0")/lib.sh"
DAYS="$DP_PROOF_DAYS"
[ "${1:-}" = --days ] && DAYS="${2:?}"
need_plain
L="$DP_PROVER/records/purge-ledger.txt"
if [ "$DP_SINGLE" = 1 ]; then
  py purge --dir "$HANDOFF" --days "$DAYS" --ledger "$L"
  find "$P_TMP" -mindepth 1 -delete 2>/dev/null
else
  sudo -u dpprove -H --preserve-env="$DP_ENV_LIST" "$DP_PY" "$KIT/dptools.py" purge --dir "$HANDOFF" --days "$DAYS" --ledger "$L"
  pgrep -f 'deep-prove|extract-logits|bench-llm' > /dev/null && skip "증명이 도는 중이라 임시 폴더는 두었다" || sudo find "$P_TMP" -mindepth 1 -delete
fi
ok "증명 파일 보관 기한 $DAYS일 정리 끝(지운 파일의 해시만 장부에 남음)"
