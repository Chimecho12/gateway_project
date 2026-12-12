#!/usr/bin/env bash
# 팀 PC 열쇠 만들기(한 번). 가이드 5-1(RNG_SEED), 8-1(전달 키), 결과 서명 열쇠(개발 범위, AUDIT-RESULT-01).
#   bash dp_keys.sh prover     [dpprove]  ~/dp/keys/rng_seed(600), xfer.agekey(600)·xfer.pub
#   bash dp_keys.sh verifier   [dpverify] ~/dp/keys/result_sign.json(600), ~/dp/records/dp_result_ring.json(공개)
#   bash dp_keys.sh export     [admin]    공개 자료만 DP_OUT 으로: xfer.pub, dp_result_ring.json (게이트웨이 등록에 쓴다)
#   bash dp_keys.sh import-ring <dp_export.json> [admin]  게이트웨이 묶음 서명 공개키(provision 의 admin/rings/dp_export.json)를
#                                                          두 계정의 keys/ 에 둔다. 검증자에게는 전달 공개키(xfer.pub)도 둔다
# 이미 있는 열쇠는 덮어쓰지 않는다(다시 만들면 등록·전달을 처음부터 다시 해야 한다).
source "$(dirname "$0")/lib.sh"
case "${1:-}" in
  prover)
    need_user dpprove
    K="$DP_PROVER/keys"; mkdir -p "$K" && chmod 700 "$K"
    if [ ! -s "$K/rng_seed" ]; then
      ( umask 077; "$DP_PY" -c "import secrets; print(secrets.randbelow(2**63))" > "$K/rng_seed" ) && [ -s "$K/rng_seed" ] || die "RNG_SEED 를 만들지 못했다"
      ok "RNG_SEED 를 만들었다(값은 출력하지 않음)"
    else skip "RNG_SEED 가 이미 있다"; fi
    if [ ! -s "$K/xfer.agekey" ]; then
      if command -v age-keygen >/dev/null 2>&1; then
        { ( umask 077; age-keygen -o "$K/xfer.agekey" 2>/dev/null ) && age-keygen -y "$K/xfer.agekey" > "$K/xfer.pub"; } || die "전달 키를 만들지 못했다"
      else
        py agekey --out "$K/xfer.agekey" --pub "$K/xfer.pub" >/dev/null || die "전달 키를 만들지 못했다"
      fi
      chmod 600 "$K/xfer.agekey"
      ok "전달 키 쌍: 공개키 $(cat "$K/xfer.pub")"
    else skip "전달 키가 이미 있다: 공개키 $(cat "$K/xfer.pub")"; fi ;;
  verifier)
    need_user dpverify
    K="$DP_VERIFIER/keys"; mkdir -p "$K" "$DP_VERIFIER/records" && chmod 700 "$K"
    if [ ! -s "$K/result_sign.json" ]; then
      py resultkey --out "$K/result_sign.json" --ring "$DP_VERIFIER/records/dp_result_ring.json" || die "결과 서명 열쇠를 만들지 못했다"
    else skip "결과 서명 열쇠가 이미 있다"; fi ;;
  export)
    [ -n "$DP_OUT" ] || die "DP_OUT(또는 DP_XFER)을 정한다"
    mkdir -p "$DP_OUT"
    if [ "$DP_SINGLE" = 1 ]; then
      cp "$DP_PROVER/keys/xfer.pub" "$DP_VERIFIER/records/dp_result_ring.json" "$DP_OUT/" || die "공개 자료가 없다(dp_keys.sh prover·verifier 먼저)"
    else
      sudo cp /home/dpprove/dp/keys/xfer.pub /home/dpverify/dp/records/dp_result_ring.json "$DP_OUT/"
    fi
    ok "공개 자료를 $DP_OUT 에 두었다: xfer.pub, dp_result_ring.json (비밀 열쇠는 계정 밖으로 나가지 않는다)" ;;
  import-ring)
    src="${2:-}"; [ -s "$src" ] || die "사용: dp_keys.sh import-ring <dp_export.json>"
    "$DP_PY" -c "import json,sys; d=json.load(open(sys.argv[1],encoding='utf-8')); assert isinstance(d,list) and d and all(set(r)=={'key_id','public'} for r in d)" "$src" \
      || die "공개키 목록 형식이 아니다(비밀 열쇠 파일을 넘기지 않는다)"
    put dpprove 644 "$src" "$DP_PROVER/keys/dp_export.json"
    put dpverify 644 "$src" "$DP_VERIFIER/keys/dp_export.json"
    if [ "$DP_SINGLE" = 1 ]; then put dpverify 644 "$DP_PROVER/keys/xfer.pub" "$DP_VERIFIER/keys/xfer.pub"
    else sudo install -o dpverify -g dpverify -m 644 /home/dpprove/dp/keys/xfer.pub /home/dpverify/dp/keys/xfer.pub; fi
    ok "게이트웨이 묶음 서명 공개키를 두 계정에 두었다" ;;
  *) die "사용: dp_keys.sh prover|verifier|export|import-ring <파일>" ;;
esac
