#!/usr/bin/env bash
# [admin] 팀 PC 꾸러미 설치(가이드 Phase 2-3·4-1·4-4 를 한 번에). 꾸러미 폴더(lab/tools/teampc_kit.py 로 만든 것)에서 돌린다.
#   sudo -v && bash dp_install.sh
# 하는 일: /opt/dp/kit 에 꾸러미 복사(root 소유, 읽기 전용) → 작업 공간 안 폴더(가이드 2-3 표의 소유자·권한) →
#          dpprove venv(torch CPU, transformers, tokenizers, safetensors, huggingface_hub, cryptography, pyrage)
#          dpverify venv(tokenizers, cryptography: 가중치·torch 없음) → pip freeze 기록
# 계정·그룹·gocryptfs 는 가이드 2-1·2-2 를 사람이 먼저 한다(작업 공간 비밀번호를 다루므로 스크립트로 만들지 않는다).
source "$(dirname "$0")/lib.sh"
[ "$DP_SINGLE" = 1 ] && { mkdir -p "$P_INBOX" "$P_WORK" "$P_TMP" "$HANDOFF" "$V_DIR" "$RESULTS" "$DP_PROVER"/{models,keys,records} "$DP_VERIFIER"/{keys,records}
  ok "모의 시험 폴더를 만들었다(계정·권한·venv 는 팀 PC 전용)"; exit 0; }
id dpprove >/dev/null 2>&1 && id dpverify >/dev/null 2>&1 && getent group dpaudit >/dev/null || die "계정 dpprove·dpverify·그룹 dpaudit 이 없다(가이드 2-1)"
mountpoint -q "$DP_PLAIN" || die "$DP_PLAIN 이 열려 있지 않다(가이드 2-2 또는 10-2)"
sudo install -d -m 755 /opt/dp/kit /opt/dp/kit/lib
sudo cp -r "$KIT"/. /opt/dp/kit/ && sudo chown -R root:root /opt/dp/kit && sudo chmod -R a+rX,go-w /opt/dp/kit
(cd /opt/dp/kit && sha256sum -c SHA256SUMS --quiet) && ok "꾸러미 해시 확인(/opt/dp/kit/SHA256SUMS)" || die "꾸러미 해시가 맞지 않는다"
P="$DP_PLAIN"
sudo install -d -o dpprove -g dpprove -m 700 "$P/prover" "$P/prover/tmp" "$P/prover/work" "$P/prover/inbox"
sudo install -d -o dpprove -g dpaudit -m 2750 "$P/handoff"
sudo install -d -o dpverify -g dpverify -m 700 "$P/verifier"
sudo install -d -o dpverify -g dpaudit -m 2750 "$P/results"
# 검증자가 handoff 에 쓰지 못하고(2750), 증명자는 results 의 표식만 읽는다(그룹 읽기)
sudo -u dpprove mkdir -p /home/dpprove/dp/models /home/dpprove/dp/keys /home/dpprove/dp/records
sudo -u dpverify mkdir -p /home/dpverify/dp/keys /home/dpverify/dp/records
sudo chmod 700 /home/dpprove /home/dpverify /home/dpprove/dp/keys /home/dpverify/dp/keys
ok "작업 공간 폴더와 두 계정의 dp 폴더"
if [ ! -x /home/dpprove/dp/venv/bin/python ]; then
  sudo -iu dpprove bash -c 'python3 -m venv ~/dp/venv && ~/dp/venv/bin/pip install -q --upgrade pip \
    && ~/dp/venv/bin/pip install -q torch==2.15.0 --index-url https://download.pytorch.org/whl/cpu \
    && ~/dp/venv/bin/pip install -q -r /opt/dp/kit/requirements-teampc-prover.txt --extra-index-url https://download.pytorch.org/whl/cpu \
    && ~/dp/venv/bin/pip freeze > ~/dp/records/pip-freeze.txt' || die "증명자 venv 설치 실패"
fi
if [ ! -x /home/dpverify/dp/venv/bin/python ]; then
  sudo -iu dpverify bash -c 'python3 -m venv ~/dp/venv && ~/dp/venv/bin/pip install -q -r /opt/dp/kit/requirements-teampc-verifier.txt \
    && ~/dp/venv/bin/pip freeze > ~/dp/records/pip-freeze.txt' || die "검증자 venv 설치 실패"
fi
ok "두 계정의 venv(검증자에는 torch 없음). 다음: dp_check.sh env"
