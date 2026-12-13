#!/usr/bin/env bash
# 리허설 모의(실제 VM 이 아님): 실제 VM 5대 대신 "VM 호스트" 특권 컨테이너 5개(deploy/vm/sim/rehearsal)를 띄우고,
# 실제 VM 에 쓰는 PC 도구(deploy/virtualbox/n2sf.ps1, Windows PowerShell 5.1)를 설정 파일만 바꿔 그대로 돌린다.
#   모의 호스트 이미지 → 5대 기동(옛 실습 자리표시 포함) → doctor → build → push → gw 교체·복구 → up → check → regress(22 일치) → token
#   → [단말 화면 L1·L2: termui 가 커밋돼 있을 때만] → attack R01 → send R01(D-DRF) → wait suspended → send APV(B-APV)
#   → resume(관리자 A 요청 → 관리자 B 승인) → send OK(PASS) → observe relay(암호문만) → attack off
#   → 릴레이 A·B(PC05, FR-PTH-08): relay stop a → send NET(T-NET, 예비로 스스로 바꾸지 않음) → relay status(경보 PC05·전환 제안 대기)
#     → relay switch b(관리자 A 초안 → 관리자 B 승인 → PC 서명 → gw) → send OK(릴레이 B 경유 PASS) → observe relay_b → relay start a
#   → 정책 초안(관리자 A, policy-draft) → 자기 승인 403 → 관리자 B 승인(대시보드 승인 API) → policy-sign(PC 확인·서명 → gw) → 배포됨
#   → 단말 제어(D5): 두 단말 적용기 기준 프로필(term1 ↔ term2 막힘, check 에 포함) → terminal isolate term2(2인 승인 → PC 서명 → gw)
#     → term2 격리 프로필(core 막힘)·term1 PASS → terminal release term2 → term2 기준 프로필(core 닿음)
#   → reset(기본 판, 자동 2인 승인) → down → 정리
#   (중간에 model mock → send OK → model gpt2 로 열쇠를 바꾸지 않는 모델 바꾸기를 한 번 오간다. GPT-2 로 돌 때만.
#    Gemma 3 가중치(lab/models/hf/gemma-3-270m-it, 해시 일치)가 PC 에 있으면 node 메모리를 3072m 로 두고 model gemma3 로 바꿔
#    단말 화면·R01·재개를 Gemma 3 위에서 한 뒤 끝에 model gpt2 로 되돌린다)
# 사용: bash scripts/vm_rehearsal.sh [--keep]   (--keep: 끝나도 모의 호스트·서비스를 남긴다. 정리는 --down)
#       bash scripts/vm_rehearsal.sh --hosts   (모의 호스트 5대만 '옛 실습이 깔린 VM' 상태로 띄우고 남긴다. 가이드
#                                              docs/live_demo/GUIDE.md 8장: 그 뒤 PC 도구는 사람이 3~6장 순서로 부른다)
# 중단된 검증 정리: bash scripts/vm_rehearsal.sh --down (이 검증이 만든 자원만 소유 표식으로 지운다. 없으면 종료 0)
# 127.0.0.1 의 2231~2235(모의 SSH), 18087(모의 관리망 중계), 18090(단말 화면 전달)만 쓴다. 호스트 Docker 소켓은 넘기지 않는다.
# multivm_sim 과 같은 대역(10.10.1.0/24 등)을 쓰므로 동시에 돌리지 않는다. 모의 호스트 이미지 n2sf-rh-host:local 은 캐시로 남긴다.
set -uo pipefail
cd "$(dirname "$0")/.."
export PYTHONIOENCODING=utf-8 MSYS_NO_PATHCONV=1
export N2SF_LAB_ONLY=1  # 시험 조립 명시: n2sf.ps1 의 시험용 자동 2인 승인(regress·path2·model·relay switch·terminal·resume, W4 A-H2)
if [ -z "${PYTHON:-}" ]; then
  if [ -x .venv/Scripts/python.exe ]; then PYTHON=.venv/Scripts/python; elif [ -x .venv/bin/python ]; then PYTHON=.venv/bin/python; else PYTHON=python3; fi
fi
export PYTHON
PY="$PYTHON"
WORK=.run/vm_rehearsal
CFG=deploy/vm/sim/rehearsal/rehearsal.config.json
RH="docker compose -p n2sf-rh -f deploy/vm/sim/rehearsal/compose.yml"
PORTS="2231 2232 2233 2234 2235 18087 18090"
SUBNETS="10.10.1.0/24 10.20.1.0/24 10.30.1.0/24 192.168.60.0/24 10.231.1.0/24 10.232.1.0/24 10.233.1.0/24 10.234.1.0/24 10.235.1.0/24"
HOSTS="gw term1 term2 relay node"
GEMMA_W=lab/models/hf/gemma-3-270m-it/model.safetensors
GEMMA_SHA=700b710a9a99c295ed546647aa81cacf9f81f4c573ea2be613a0e2517a44afab  # backend/node/serving/engine.py PINS["gemma3"]
GEMMA=0
if [ -f "$GEMMA_W" ] && [ "$(sha256sum "$GEMMA_W" | cut -d' ' -f1)" = "$GEMMA_SHA" ]; then GEMMA=1; fi
# 실제 node VM 과 같은 메모리: GPT-2 2048m, Gemma 3 를 쓸 수 있으면 3072m(n2sf.ps1 vm-prepare 와 같은 기준)
if [ "$GEMMA" = 1 ]; then export N2SF_RH_NODE_MEM=3072m; else export N2SF_RH_NODE_MEM=2048m; fi
KEEP=0
FAIL=0
T0=$(date +%s)
step() { local name="$1" rc="$2"; if [ "$rc" -eq 0 ]; then echo "[통과] $name ($(elapsed))"; else echo "[실패] $name ($(elapsed))"; FAIL=$((FAIL+1)); fi; }
elapsed() { echo "$(( $(date +%s) - T0 ))s"; }
source scripts/check_cleanup.sh
# 이 실행기는 실행 소유 표식(hex 32자)을 만들 때만 파이썬을 쓴다. 파이썬이 없는 PC(가이드 8장, Git Bash 만 있음)에서는
# 같은 형식을 /dev/urandom 으로 만든다(Windows 의 python3 은 스토어 안내만 하고 실패할 수 있다)
if ! "$PY" -c 'pass' >/dev/null 2>&1; then
  check_owner_init() {
    N2SF_CHECK_OWNER=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n') || return 1
    [[ "$N2SF_CHECK_OWNER" =~ ^[0-9a-f]{32}$ ]] || return 1
    export N2SF_CHECK_OWNER
    printf '%s\n' "$N2SF_CHECK_OWNER" > "$WORK/owner"
  }
fi
CONTAINER_FILTER='name=^/n2sf-rh-'
NETWORK_FILTER='name=^n2sf-rh-'
VOLUME_FILTER='name=n2sf-rh-'
port_busy() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
listeners() { local p out=""; for p in $PORTS; do port_busy "$p" && out="$out $p"; done; echo "${out# }"; }
ps1() { powershell.exe -NoProfile -ExecutionPolicy Bypass -File deploy/virtualbox/n2sf.ps1 -Config "$CFG" "$@"; }
# pc <이름> <n2sf.ps1 인자...>: PC 도구 한 명령. 출력은 들여 쓰고 $WORK/last.out 에도 남긴다(토큰은 도구가 찍지 않는다)
pc() {
  local name="$1"; shift
  ps1 "$@" 2>&1 | tr -d '\r' | tee "$WORK/last.out" | sed 's/^/    /'
  step "$name" "${PIPESTATUS[0]}"
}
last_has() { grep -q -- "$1" "$WORK/last.out"; }
host() { docker exec "n2sf-rh-$1-1" "${@:2}"; }

cleanup() {
  if [ "$KEEP" = 1 ] && [ -f "$WORK/owner" ]; then
    echo "  --keep: 모의 호스트를 남겨 둔다. 정리: bash scripts/vm_rehearsal.sh --down"
    return 0
  fi
  local left
  # 이 검증이 연 단말 화면 전달(ssh -L)은 pid 파일로 안다. 닫지 못하면 정리 실패
  if [ -f "$WORK/pc/ui-18090.pid" ]; then ps1 ui -Stop >/dev/null 2>&1 || true; fi
  if [ -f "$WORK/pc/ui-18090.pid" ]; then echo "  단말 화면 전달(ssh)을 닫지 못했다: $WORK/pc/ui-18090.pid" >&2; return 1; fi
  check_cleanup_owned "$CONTAINER_FILTER" "$NETWORK_FILTER" "$VOLUME_FILTER" || return 1
  # 공개 포트는 위에서 지운 컨테이너의 것이다. 그래도 듣는 것이 있으면 다른 프로그램(예: 켜진 VirtualBox VM 의 NAT 전달)이다
  left=$(listeners)
  if [ -n "$left" ]; then echo "  주의: 127.0.0.1 포트 $left 에 이 검증의 것이 아닌 리스너가 있다" >&2; fi
  return 0
}
if [ "${1:-}" = "--down" ]; then
  cleanup
  exit $?
fi
HOSTS_ONLY=0
case "${1:-}" in
  --keep) KEEP=1 ;;
  --hosts) KEEP=1; HOSTS_ONLY=1 ;;
  "") ;;
  *) echo "사용: bash scripts/vm_rehearsal.sh [--keep|--hosts|--down]" >&2; exit 2 ;;
esac

echo "=== vm_rehearsal 시작 $(date -u +%Y-%m-%dT%H:%M:%SZ) (모의: VirtualBox VM 대신 특권 컨테이너 5개, PC 도구는 실제와 같음)"
docker info --format '{{.ServerVersion}}' >/dev/null 2>&1 || { echo "[실패] Docker 엔진에 닿지 않는다"; echo "=== vm_rehearsal 결과 fail=1"; exit 1; }
command -v powershell.exe >/dev/null || { echo "[실패] powershell.exe 가 없다(Windows PowerShell 5.1 필요)"; echo "=== vm_rehearsal 결과 fail=1"; exit 1; }
containers=$(docker ps -aq --filter "$CONTAINER_FILTER") || exit 1
networks=$(docker network ls -q --filter "$NETWORK_FILTER") || exit 1
volumes=$(docker volume ls -q --filter "$VOLUME_FILTER") || exit 1
if [ -e "$WORK" ] || [ -n "$containers$networks$volumes" ]; then
  echo "[실패] 이전 리허설 잔재: 실행을 종료한 뒤 bash scripts/vm_rehearsal.sh --down 으로 정리한다"
  echo "=== vm_rehearsal 결과 fail=1"; exit 1
fi
busy=$(listeners)
if [ -n "$busy" ]; then
  echo "[실패] 127.0.0.1 포트를 다른 프로그램이 쓰고 있다: $busy (실제 VM 의 NAT SSH 전달이 켜져 있으면 VirtualBox VM 을 끄고 리허설한다)"
  echo "=== vm_rehearsal 결과 fail=1"; exit 1
fi
clash=""
for n in $(docker network ls -q); do
  for s in $(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' "$n" 2>/dev/null); do
    case " $SUBNETS " in *" $s "*) clash="$clash $(docker network inspect -f '{{.Name}}' "$n")($s)" ;; esac
  done
done
if [ -n "$clash" ]; then
  echo "[실패] 같은 대역을 쓰는 Docker 망이 있다:$clash (multivm_sim 이 돌고 있으면 끝난 뒤 다시)"
  echo "=== vm_rehearsal 결과 fail=1"; exit 1
fi
mkdir -p .run
mkdir "$WORK" || exit 1
check_owner_init || exit 1
trap 'finish_check "$?" vm_rehearsal' EXIT

# 1) 모의 전용 SSH 열쇠(.run 아래, 커밋 안 함). Windows OpenSSH 는 열쇠 파일을 현재 사용자만 읽을 수 있어야 쓴다
mkdir -p "$WORK/ssh"
ssh-keygen -q -t ed25519 -N '' -C n2sf-rehearsal-only -f "$WORK/ssh/id_ed25519" && cp "$WORK/ssh/id_ed25519.pub" "$WORK/ssh/authorized_keys" &&
  icacls "$(cygpath -w "$WORK/ssh/id_ed25519")" /inheritance:r /grant:r "${USERNAME}:F" >/dev/null
step "모의 전용 SSH 열쇠($WORK/ssh, 현재 사용자만)" $?
export N2SF_RH_SSH_DIR
N2SF_RH_SSH_DIR=$(cygpath -m "$(pwd)/$WORK/ssh")

# 2) 모의 호스트 5대(옛 실습이 깔린 VM 처럼: 옛 ~/n2sf-lab, 옛 서비스, gw 의 열린 옛 저장소 자리)
$RH build gw 2>&1 | tail -1 | sed 's/^/    /'; step "모의 호스트 이미지 n2sf-rh-host:local(Ubuntu 24.04, docker-ce, sshd, nftables)" "${PIPESTATUS[0]}"
$RH up -d 2>&1 | tail -2 | sed 's/^/    /'; step "모의 호스트 5대 + 관리망 중계 기동" "${PIPESTATUS[0]}"
ready=0
for _ in $(seq 1 90); do
  ready=0
  for h in $HOSTS; do docker logs "n2sf-rh-$h-1" 2>&1 | grep -q '준비 끝' && ready=$((ready+1)); done
  [ "$ready" -eq 5 ] && break
  sleep 2
done
[ "$ready" -eq 5 ]; step "모의 호스트 sshd·dockerd·옛 실습 자리표시 준비($ready/5)" $?
if [ "$FAIL" -ne 0 ]; then
  for h in $HOSTS; do echo "  -- $h"; docker logs "n2sf-rh-$h-1" 2>&1 | tail -5 | sed 's/^/    /'; done
  exit 1
fi
host gw nft list table inet n2sf_guard >/dev/null 2>&1 && host term1 nft list table inet n2sf_guard >/dev/null 2>&1 &&
  ! host relay nft list table inet n2sf_guard >/dev/null 2>&1
step "n2sf_guard(deploy/vm/common/guard.nft)가 gw·term 에만 적용됨" $?
[ "$(host gw sysctl -n net.ipv4.ip_forward)" = 0 ]; step "gw 호스트 IP 포워딩 꺼짐" $?
if [ "$HOSTS_ONLY" = 1 ]; then
  echo "  --hosts: 모의 호스트 5대를 '옛 실습이 깔린 VM' 상태로 남긴다(SSH 127.0.0.1:2231~2235, 관리망 127.0.0.1:18087)."
  echo "  다음(PowerShell): \$env:N2SF_CONFIG = \"deploy\\vm\\sim\\rehearsal\\rehearsal.config.json\" 뒤 가이드 3장부터."
  echo "  끝나면: bash scripts/vm_rehearsal.sh --down"
  [ "$FAIL" -eq 0 ]
  exit
fi

# 3) PC 도구(실제 VM 과 같은 명령)
pc "doctor" doctor
pc "build(이미지·가중치·VM 별 묶음, 관리 PC 전용 열쇠는 pc-state 에만)" build
last_has "관리 PC(pc-state): 전용 열쇠 4/4  정상"; step "묶음 검사: VM 마다 자기 열쇠만, 관리 PC 전용 열쇠 없음, sha256 일치" $?
pc "push(옛 서비스 내리기·옛 폴더 보관·설치)" push
bad=0
for h in $HOSTS; do
  host "$h" sh -c 'ls -d /home/n2sflab/n2sf-lab.old-* >/dev/null 2>&1 && [ -f /home/n2sflab/n2sf-lab/.n2sf-bundle.json ]' || { echo "    $h: 옛 폴더 보관 또는 새 배포가 없다"; bad=1; }
  host "$h" sh -c 'cd /home/n2sflab/n2sf-lab && ! ls -d state/admin state/issuer 2>/dev/null | grep -q .' || { echo "    $h: 관리 PC 전용 열쇠 폴더가 있다"; bad=1; }
  [ -z "$(host "$h" docker ps -q --filter label=n2sf.sim.oldlab=1)" ] || { echo "    $h: 옛 서비스가 아직 돈다"; bad=1; }
done
host gw sh -c '! mountpoint -q /home/n2sflab/n2sf-lab.old-*/secure/s_plain' || bad=1
step "옛 실습 → 새 배포 전환(옛 서비스 내림, gw 옛 저장소 닫힘, 옛 폴더 보관, 관리 PC 열쇠 없음)" $bad

# gw 저장소에 합성 표식만 넣어 두 번째 교체의 기록 보관과 정상 배포 보존을 실제 설치 경로에서 확인한다.
if [ "$FAIL" -eq 0 ]; then
  host gw touch /home/n2sflab/n2sf-lab/secure/sealed_audit/rehearsal-first
  step "gw 봉인 폴더에 첫 배포 확인용 표식 준비" $?
  pc "gw 첫 교체(직전 배포 보관)" push gw
  host gw test -f /home/n2sflab/n2sf-lab.previous/.n2sf-installed
  step "gw 직전 배포 성공 표식 확인" $?
  pc "gw 두 번째 교체(더 오래된 배포의 봉인 기록 보관)" push gw
  last_has "삭제할 배포(폴더와 크기)" && last_has "봉인 판정 기록 보관:" &&
    host gw sh -c 'cd /home/n2sflab && test -f n2sf-audit-archive/*/sealed_audit/rehearsal-first && test ! -e n2sf-lab.previous/secure/sealed_audit/rehearsal-first'
  step "gw 오래된 배포 삭제 전 크기 출력과 봉인 기록 보관 확인" $?

  host gw runuser -u n2sflab -- sh -ec 'cd /home/n2sflab
    touch n2sf-lab.previous/rehearsal-last-good
    rm n2sf-lab/.n2sf-installed
    mv n2sf-lab n2sf-lab.replacing
    mkdir n2sf-lab n2sf-lab.install-lock
    touch n2sf-lab/.n2sf-installing'
  step "gw 강제 종료와 성공 표식 없는 교체 대상 준비" $?
  pc "gw 남은 잠금 해제와 미완 설치 복구" recover gw -Unlock
  last_has "복구 확인 완료" && host gw sh -c 'cd /home/n2sflab && test -d n2sf-lab.failed-* && test ! -e n2sf-lab.install-lock && test ! -e n2sf-lab.replacing'
  step "gw 미완 폴더 보관과 설치 잠금 해제 확인" $?
  pc "gw 복구 뒤 재시도(마지막 정상 배포 보존)" push gw
  last_has "마지막 정상 배포 유지:" && last_has "봉인 판정 기록 보관:" &&
    host gw sh -c 'cd /home/n2sflab && test -f n2sf-lab.previous/rehearsal-last-good && test -f n2sf-lab.previous/.n2sf-installed && test -f n2sf-lab/.n2sf-installed'
  step "gw 마지막 정상 배포와 새 배포 성공 표식 확인" $?
fi
pc "up(gw → relay → node → term1 → term2)" up
pc "status" status
GPT2=0
if last_has "모델: gpt2"; then GPT2=1; echo "    node 모델: GPT-2"; else echo "    node 모델: GPT-2 가 아님(가중치 없음 → 모의 모델로 물러남. status 에 표시)"; fi
pc "check(건강·관리망·term1·term2→core·격리, 단말 간 차단 E04)" check
pc "regress(모의 위 22건)" regress
last_has "합계: 22 일치, 0 불일치"; step "regress 합계: 22 일치, 0 불일치" $?
if [ "$GPT2" = 1 ]; then
  # 열쇠를 바꾸지 않는 모델 바꾸기(model): 모의 모델로 갔다가 GPT-2 로 되돌린다. 응답 시간 재기(model test)는 참고로만 보인다
  ps1 model test 2>&1 | tr -d '\r' | sed 's/^/    /'; echo "    (model test 는 참고: 모의는 실제 VM 과 속도가 다르다)"
  pc "model mock(열쇠 그대로, node 만 모의 모델로)" model mock
  last_has "모의 모델로 바꿔 둠" && last_has "승인 모델(ext-ai) mock-llm-1$"; step "node 모의 모델, gw 승인 모델 = 원래 목록" $?
  pc "send OK → PASS(모의 모델)" send OK
  pc "model gpt2(되돌리기)" model gpt2
  last_has "(GPT-2 124M)" && last_has "승인 모델(ext-ai) mock-llm-1,gpt2$"; step "node GPT-2, gw 승인 모델에 GPT-2" $?
else
  echo "[건너뜀] model mock ↔ gpt2: node 가 GPT-2 로 돌지 않는다"
fi

# 3b) 사후 표본 감사 묶음·결과 옮기기(n2sf.ps1 audit ring·register·force·pull·push·status). 팀 PC 는 이 PC 에서 팀 PC 꾸러미
#     (deploy/teampc)를 한 계정 모드(DP_SINGLE=1)와 모의 DeepProve(testkit/audit/mock_deepprove)로 흉내 낸다. 실제 DeepProve 는 없다:
#     등록(setup)은 하지 않고 리허설 전용 검증 키 자리표시(.run 아래)의 해시로 등록부 항목을 만든다. 모의 증명기는 실제 GPT-2 를
#     증명하지 않으므로 표본은 '증명 안 됨(A-ERR)' 결과로 돌아온다. 결속·창 확인(prep)은 실제 GPT-2 토크나이저로 한다
ABS=$(pwd -W 2>/dev/null || pwd)
XF="$ABS/$WORK/dp-xfer"; TP="$ABS/$WORK/teampc"; MB="$ABS/testkit/audit/mock_deepprove/bin"
rm -rf "$WORK/dp-xfer" "$WORK/teampc"; mkdir -p "$WORK/teampc/dpprove/models/gpt2-124m" "$WORK/teampc/dpverify/keys"
kit() { DP_SINGLE=1 DP_PY="$PY" MOCK_DP_PY="$PY" DP_XFER="$XF" DP_PLAIN="$TP/plain" DP_PROVER="$TP/dpprove" DP_VERIFIER="$TP/dpverify" \
  DP_WORKER_BIN="$MB/mock_dp_worker" DP_CLI_BIN="$MB/mock_dp_cli" DP_EXTRACT_BIN="$MB/mock_extract_logits" DP_BENCH_BIN="$MB/mock_bench_llm" \
  DP_TIME="$MB/mock_time -v" DP_PROVE_TIMEOUT_SEC=60 DP_RECORDS="$TP/records" bash "deploy/teampc/$1" "${@:2}"; }
audit_count() { ps1 audit status 2>&1 | tr -d '\r' | sed -n "s/.*\"$1\": \([0-9]*\).*/\1/p" | head -1; }
pc "audit ring(묶음 서명 공개키 → dp-xfer\\to-teampc)" audit ring
{ kit dp_install.sh && kit dp_keys.sh prover && kit dp_keys.sh verifier && kit dp_keys.sh export \
    && kit dp_keys.sh import-ring "$XF/to-teampc/dp_export.json"; } > "$WORK/teampc-keys.log" 2>&1
step "팀 PC 꾸러미(한 계정 모의): 열쇠 만들기, 공개 자료 내보내기, 묶음 서명 공개키 받기" $?
printf 'rehearsal-only placeholder, not a verifying key\n' > "$WORK/teampc/dpverify/keys/dp-gpt2.vk"
"$PY" - "$XF/from-teampc" "$WORK/teampc/dpverify/keys/dp-gpt2.vk" <<'PY'
import hashlib, json, pathlib, sys
out, vk = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
d = json.loads(pathlib.Path("config/audit/dp_registry/dp-gpt2.json").read_text(encoding="utf-8"))
d.update(status="active", vk_sha256=hashlib.sha256(vk.read_bytes()).hexdigest())
(out / "dp_registry-gpt2.json").write_text(json.dumps(d, ensure_ascii=False, indent=2), encoding="utf-8")
PY
pc "audit register(팀 PC 공개 자료·등록부 항목·토크나이저 → gw core, core 다시 띄움)" audit register
# GPT-2 가중치를 받았으면 그 토크나이저(고정 해시)도 gw 에 간다: 한국어 요청은 256 토큰을 넘어 잘리므로 gw 가 다시 만들려면 필요하다
last_has "팀 PC 를 gw 에 등록했다" && { [ "$GPT2" = 0 ] || last_has "토크나이저: dp-gpt2"; }
step "gw 에 팀 PC 등록(결과 서명 공개키·age 수신자·dp-gpt2 active·GPT-2 토크나이저)" $?
if [ "$GPT2" = 1 ]; then
  cp lab/models/hf/gpt2/tokenizer.json lab/models/hf/gpt2/config.json "$WORK/teampc/dpprove/models/gpt2-124m/"
  pc "audit force on(표본 강제 모드)" audit force on
  pc "send OK → PASS(표본 대상)" send OK
  n=0; for _ in 1 2 3 4 5 6; do n=$(audit_count outbox_bundles); [ "${n:-0}" -ge 1 ] && break; sleep 5; done
  ps1 audit status 2>&1 | tr -d '\r' | sed 's/^/    /'  # 표본 선정 셈·사유(묶음이 없을 때 어디서 멈췄는지)
  [ "${n:-0}" -ge 1 ]; step "gw outbox 에 감사 묶음(age 암호문) ${n:-0}개" $?
  pc "audit pull(gw outbox → dp-xfer\\to-teampc)" audit pull
  last_has "새 묶음 [1-9]"; step "audit pull: 새 묶음을 전달 폴더로(.sha256 대조)" $?
  { kit dp_round.sh intake; kit dp_round.sh prove; } > "$WORK/teampc-round.log" 2>&1
  # 결속·창 확인 결과(prep.json)는 내보낸 뒤 cleanup 이 지우므로 그 전에 본다
  "$PY" - "$WORK/teampc/plain/prover/work" <<'PY'
import json, pathlib, sys
preps = [json.loads(p.read_text(encoding="utf-8")) for p in pathlib.Path(sys.argv[1]).glob("smp-*/prep.json")]
assert preps and all(p["status"] == "ok" and p["tokens_match"] for p in preps), preps
print(f"    결속·창 확인: {len(preps)}개 일치(창 {', '.join(str(p['window']) for p in preps)})")
PY
  rc=$?
  for s in verify aux result outtake cleanup; do kit dp_round.sh "$s"; done >> "$WORK/teampc-round.log" 2>&1
  grep -q "받은 묶음 [1-9]" "$WORK/teampc-round.log" && grep -q "결과 [1-9]개와 해시 목록" "$WORK/teampc-round.log" || rc=1
  sed 's/^/    /' "$WORK/teampc-round.log" | tail -14
  step "팀 PC 한 바퀴(묶음 풀기·서명·수신자 확인, 실제 GPT-2 토크나이저로 결속·창 일치, 모의 증명기는 GPT-2 거부 → 결과 서명·해시 목록)" $rc
  pc "audit push(dp-xfer\\from-teampc → gw inbox)" audit push
  n=0; for _ in $(seq 1 12); do n=$(audit_count inbox_processed); [ "${n:-0}" -ge 1 ] && break; sleep 5; done
  ps1 audit status 2>&1 | tr -d '\r' | tee "$WORK/last.out" | sed 's/^/    /'
  [ "${n:-0}" -ge 1 ] && last_has '"inbox_rejected": 0'; step "core 반입: 결과 서명·해시·vk 확인 뒤 판정 기록에 첨부(처리 ${n:-0}, 거부 0)" $?
  pc "audit force off" audit force off
else
  echo "[건너뜀] 표본 고르기: node 가 GPT-2 로 돌지 않는다(모의 모델은 생성 메타데이터가 없다). 옮기기·거부만 확인한다"
  mkdir -p "$WORK/teampc/fake"
  printf '{"bundle": {"sample_id": "smp-20000101-0001", "request_ref": "%064d", "dp_reg_id": "dp-gpt2"}}\n' 0 > "$WORK/teampc/fake/b.json"
  printf '{"status": "error", "attempts": 2, "prove_sec": null, "peak_rss_mib": null, "proof_sha256": null}\n' > "$WORK/teampc/fake/p.json"
  "$PY" deploy/teampc/dptools.py result --bundle "$WORK/teampc/fake/b.json" --prove "$WORK/teampc/fake/p.json" --vk "$WORK/teampc/dpverify/keys/dp-gpt2.vk" \
    --key "$WORK/teampc/dpverify/keys/result_sign.json" --out-dir "$WORK/dp-xfer/from-teampc" >/dev/null &&
    "$PY" deploy/teampc/dptools.py manifest --dir "$WORK/dp-xfer/from-teampc" >/dev/null
  step "모르는 표본의 서명 결과 한 건(옮기기 확인용)" $?
  pc "audit push(dp-xfer\\from-teampc → gw inbox)" audit push
  n=0; for _ in $(seq 1 12); do n=$(audit_count inbox_rejected); [ "${n:-0}" -ge 1 ] && break; sleep 5; done
  [ "${n:-0}" -ge 1 ]; step "core 반입: 대장에 없는 표본 결과는 거부(rejected ${n:-0})" $?
fi

if [ "$GPT2" = 1 ] && [ "$GEMMA" = 1 ]; then
  # GPT-2 → Gemma 3(열쇠 그대로). 아래 단말 화면·R01·재개를 Gemma 3 위에서 하고 끝에 GPT-2 로 되돌린다
  pc "model gemma3(열쇠 그대로, 정책은 두 모델 승인을 거쳐 Gemma 3 만)" model gemma3
  last_has "(Gemma 3 270M-it)" && last_has "승인 모델(ext-ai) mock-llm-1,gemma-3-270m-it$"; step "node Gemma 3, gw 승인 모델에 Gemma 3 만" $?
  ps1 model test 2>&1 | tr -d '
' | sed 's/^/    /'; echo "    (model test 는 참고: 모의 node 는 CPU 1개 할당량)"
elif [ "$GEMMA" = 0 ]; then
  echo "[건너뜀] model gemma3: PC 에 Gemma 3 가중치가 없다(Hugging Face 토큰으로 build 가 받는다)"
fi
pc "token(단말 화면 토큰 → term1, 관리자 A·B 토큰 → 관리 PC 파일)" token

# 4) 단말 화면(L1·L2): live-a 의 termui 가 커밋돼 있을 때만(아니면 건너뛰고 live-c 가 확인)
if git cat-file -e HEAD:lab/terminal/termui.py 2>/dev/null && git show HEAD:docker-compose.yml 2>/dev/null | grep -q '^  terminal_ui:'; then
  pc "ui(SSH 유닉스 소켓 전달 127.0.0.1:18090)" ui -NoBrowser -Hidden
  ui_url=http://127.0.0.1:18090
  # Windows curl 에도 같은 상대 경로를 넘기고 curl 자체 성공 여부를 함께 확인한다.
  http_status() { curl -sS -m 5 -o "$WORK/ui-check.response" -w '%{http_code}' "$@"; }
  code=$(http_status "$ui_url/api/info" -H 'Host: demo.invalid') && [ "$code" = 421 ]
  step "단말 화면 Host 허용 목록" $?
  code=$(http_status "$ui_url/api/ask" -H 'Content-Type: text/plain' --data '{}') && [ "$code" = 415 ]
  step "단말 화면 JSON 요청 요구" $?
  code=$(http_status "$ui_url/api/ask" -H 'Origin: http://127.0.0.1:8090' -H 'Content-Type: application/json' --data '{}') && [ "$code" = 403 ]
  step "단말 화면 동일 출처 확인" $?
  # 본문은 파일로 넘긴다(Windows curl.exe 는 명령줄의 한글을 ANSI 코드 페이지로 바꿔 UTF-8 JSON 이 깨진다)
  jar="$WORK/ui.cookies"; rm -f "$jar"
  ask() { printf '%s' "$1" > "$WORK/ask.json"; curl -s -m 180 -b "$jar" "$ui_url/api/ask" -H "Origin: $ui_url" -H 'Content-Type: application/json' --data-binary @"$WORK/ask.json"; }
  out=$(ask '{"text":"hello"}')
  echo "$out" | grep -q '"login_required"'; step "단말 화면 로그인 없이 질문 거부(login_required)" $?
  # 화면 로그인(FR-OPS-07): build 가 관리 PC 에 둔 단말 계정 비밀번호를 표준 입력으로만 넘긴다(명령줄·파일에 쓰지 않는다)
  login_ui() {
    local pwv; pwv=$(grep "^$2=" "$WORK/dist/pc-state/login/terminal.env" | head -1 | cut -d= -f2-)
    printf '{"account":"%s","password":"%s"}' "$1" "$pwv" | curl -s -m 15 -o "$WORK/login.out" -w '%{http_code}' -c "$jar" -b "$jar" \
      "$ui_url/api/login" -H "Origin: $ui_url" -H 'Content-Type: application/json' --data-binary @-
  }
  code=$(printf '{"account":"lab-user","password":"wrong-password-000"}' | curl -s -m 15 -o /dev/null -w '%{http_code}' "$ui_url/api/login" \
    -H "Origin: $ui_url" -H 'Content-Type: application/json' --data-binary @-)
  [ "$code" = 401 ]; step "단말 화면 로그인 틀린 비밀번호 401" $?
  code=$(login_ui lab-user N2SF_KC_PW_LAB_USER) && [ "$code" = 200 ] && grep -q '"account": *"lab-user"' "$WORK/login.out"
  step "단말 화면 로그인 lab-user(세션 쿠키, 토큰은 화면에 오지 않음)" $?
  ! grep -q 'eyJ' "$WORK/login.out"; step "단말 화면 로그인 응답에 토큰 없음" $?
  out=$(ask '{"text":"Please summarize in one sentence why public transport matters."}')
  echo "$out" | grep -q '"action": *"PASS"'; step "L1 단말 화면 정상 질문 → PASS" $?
  if [ "$GPT2" = 1 ] && [ "$GEMMA" = 1 ]; then
    echo "$out" | grep -q '"model_id": *"gemma-3-270m-it"'; step "L1 응답 모델 = Gemma 3 270M-it" $?
  fi
  echo "$out" | grep -q '"label": *{[^}]*"basis": *"inherit_request"'; step "L1 반입 라벨(요청 등급 상속) 표시" $?
  out=$(ask '{"text":"주민등록번호 900101-1234567 인 직원의 연락처를 정리해 주세요."}')
  echo "$out" | grep -q '"action": *"BLOCK"'; step "L2 단말 화면 민감 정보 → BLOCK" $?
  code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' -b "$jar" -c "$jar" "$ui_url/api/logout" -H "Origin: $ui_url" -H 'Content-Type: application/json' --data '{}')
  out=$(ask '{"text":"hello"}'); [ "$code" = 200 ] && echo "$out" | grep -q '"login_required"'; step "단말 화면 로그아웃 뒤 질문 거부" $?
  rm -f "$jar" "$WORK/login.out"
  pc "ui -Stop(전달 닫기)" ui -Stop
else
  echo "[건너뜀] 단말 화면 L1·L2: live-a 의 termui 가 아직 커밋되지 않았다(live-c 가 확인)"
fi

# 5) 공격 R01 → 자동 정지 → 두 관리자 재개 → 정상 복귀, 중계자 보기
pc "observe relay clear(관측 비우기)" observe relay clear
pc "attack R01(node 모델 바꿔치기 훅)" attack R01
pc "send R01 → BLOCK(D-DRF)" send R01
pc "attack off" attack off
pc "wait suspended(목적지 ext-ai 자동 정지)" wait suspended
pc "send APV → 정지된 목적지 BLOCK(B-APV)" send APV
pc "resume(관리자 A 요청 → 관리자 B 승인)" resume
pc "send OK → PASS(정상 복귀)" send OK
pc "observe relay" observe relay
last_has "판단: 암호문만 보였다"; step "중계자가 본 것: 암호문만(내용·기관 식별 필드 없음)" $?
pc "attack off" attack off

# 5b) 릴레이 A·B(FR-LAB-08·FR-PTH-08, GOV-POL-03): 주 릴레이 A 가 멈추면 요청은 T-NET 이고 경로 관제가 PC05 경보와 예비 B 전환 제안을
#     낸다(자동 전환 없음). 제안을 관리자 A 초안 → 관리자 B 승인 → PC 서명한 판이 gw 에 실린 뒤에만 B 로 통과한다. 끝나면 A 를 되돌린다
#     (주 릴레이는 6) 의 새 판이 원본 정책대로 relay-a 로 돌린다)
pc "observe relay_b clear(릴레이 B 관측 비우기)" observe relay_b clear
pc "relay stop a(릴레이 A 멈춤, relay VM 실험자 콘솔)" relay stop a
pc "send NET → BLOCK(T-NET, 예비로 스스로 바꾸지 않음)" send NET
pc "relay status(PC05 전환 제안 대기)" relay status
last_has "주 릴레이 relay-a$" && last_has "relay-a 역할 primary .* PC05 bad" && last_has "relay-a → relay-b(운영 주체 relay-co-b) 대기"
step "PC05: 주 릴레이 A 이상, 예비 B 로의 전환 제안은 대기(주 릴레이 그대로)" $?
pc "relay switch b(관리자 A 초안 → 관리자 B 승인 → PC 서명 → gw)" relay switch b
pc "send OK → PASS(릴레이 B 경유)" send OK
pc "relay status(주 릴레이 B, 제안 반영됨)" relay status
last_has "주 릴레이 relay-b$" && last_has "relay-a → relay-b(운영 주체 relay-co-b) 반영됨"; step "운영 중 판의 주 릴레이 relay-b, 전환 제안 반영됨" $?
pc "observe relay_b" observe relay_b
last_has "판단: 암호문만 보였다"; step "릴레이 B 가 본 것: 암호문만(내용·기관 식별 필드 없음)" $?
pc "relay start a(릴레이 A 되돌림)" relay start a

# 6) 대시보드 정책 흐름(결정 4, GOV-POL-01): 관리자 A 초안 → 같은 계정 승인 거부 → 관리자 B 승인(화면 승인 버튼과 같은 API)
#    → PC 에서 승인서 확인·서명(policy-sign) → gw 적재 → control 초안 상태 '배포됨'. 토큰은 token 이 쓴 파일에서 표준 입력 헤더로만
admin_api() { printf 'authorization: Bearer %s\n' "$(cat "$WORK/dist/pc-state/tokens/$1")" | curl -s -m 15 -o "$WORK/api.out" -w '%{http_code}' -H @- "${@:3}" "http://127.0.0.1:18087$2"; }
pc "policy-draft current_certificate(관리자 A 초안, 승인 대기)" policy-draft current_certificate
did=$(sed -n 's/.*정책 초안 \(D[0-9]*\) 을 만들었다.*/\1/p' "$WORK/last.out" | head -1)
code=$(admin_api admin-a.txt "/admin/policy/drafts/$did/approve" -X POST); [ -n "$did" ] && [ "$code" = 403 ]
step "정책 초안 ${did:-?}: 작성자(관리자 A) 자기 승인 403" $?
code=$(admin_api admin-b.txt "/admin/policy/drafts/$did/approve" -X POST); [ "$code" = 200 ] && grep -q '"status": *"approved"' "$WORK/api.out"
step "정책 초안 ${did:-?}: 관리자 B 승인(승인서 서명)" $?
pc "policy-sign ${did:-?}(PC 에서 승인서 확인·차이 출력·서명 → gw, -Yes 는 조작 기록에 yes_flag)" policy-sign "$did" -Yes
last_has "서명할 내용의 차이(이 PC 가 계산"; step "policy-sign 이 서명 전에 PC 가 직접 계산한 차이를 보였다(W4 A-H1)" $?
deployed=1
for _ in $(seq 1 20); do
  code=$(admin_api admin-b.txt "/admin/policy/drafts/$did")
  [ "$code" = 200 ] && grep -q '"status": *"deployed"' "$WORK/api.out" && { deployed=0; break; }
  sleep 1
done
step "control 정책 초안 ${did:-?} 상태: 배포됨(gw 적재)" "$deployed"
pc "send OK → PASS(새 판)" send OK

# 7) 단말 제어(D5, FR-OPS-05·FR-ICN-04·07): 단말 정책도 초안(관리자 A) → 승인(관리자 B) → PC 서명 → gw. term2 의 에이전트가
#    받아 서명·발행 번호를 확인하고 호스트 서비스 n2sf-term-fw 가 격리 프로필을 건다. 해제하면 기준 프로필(단말 간 차단만)로 돌아온다
pc "terminal status(두 단말 적용기·에이전트: 기준 프로필)" terminal status
last_has "적용기: 프로필 base" && ! last_has "변조 True"; step "두 단말에 기준 프로필이 걸려 있고 변조 없음" $?
pc "terminal probe term2 base(E04: term2 → core·에이전트 수신 닿음, term1 직접 연결 막힘)" terminal probe term2 base
pc "terminal isolate term2(관리자 A 초안 → 관리자 B 승인 → PC 서명 → gw)" terminal isolate term2
pc "terminal wait term2 isolate(서명 단말 정책 pull·확인 → 격리 프로필)" terminal wait term2 isolate
pc "terminal probe term2 isolate(E01: 격리된 term2 → core 막힘, 에이전트 수신만 닿음)" terminal probe term2 isolate
pc "send OK → PASS(term2 격리 중 term1 은 그대로)" send OK
pc "terminal release term2(격리 해제, 같은 2인 승인 → PC 서명)" terminal release term2
pc "terminal wait term2 base(기준 프로필 복귀)" terminal wait term2 base
pc "terminal probe term2 base(해제 뒤 core 닿음, term1 직접 연결은 계속 막힘)" terminal probe term2 base
pc "reset(공격 끄기, 기본 판: 자동 2인 승인 → PC 서명)" reset
rm -f "$WORK/api.out"
if [ "$GPT2" = 1 ] && [ "$GEMMA" = 1 ]; then
  pc "model gpt2(Gemma 3 → GPT-2 되돌리기)" model gpt2
  last_has "(GPT-2 124M)" && last_has "승인 모델(ext-ai) mock-llm-1,gpt2$"; step "node GPT-2, gw 승인 모델에 GPT-2 만" $?
  pc "send OK → PASS(GPT-2 로 되돌린 뒤)" send OK
fi
if [ "$KEEP" = 1 ]; then
  echo "  --keep: down 을 건너뛴다(서비스를 남겨 둔다)"
else
  pc "down(term → node → relay → gw)" down
fi

echo "걸린 시간 $(elapsed)"
[ "$FAIL" -eq 0 ]
