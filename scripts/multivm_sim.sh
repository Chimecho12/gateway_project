#!/usr/bin/env bash
# 다중 VM 모의(실제 VM 이 아님). VM 하나를 compose 프로젝트 하나로 흉내 낸다: n2sf-sim-gw, -term, -term2, -relay, -node.
#   (term2 는 term 과 같은 덮어쓰기에 deploy/vm/sim/term2.env: 주소 10.10.1.22, 단말 상태 terminal2·agent2 = TERM-LAB-002)
#   각 프로젝트는 docker-compose.yml + deploy/vm/<vm>/compose.override.yml(그대로) + deploy/vm/sim/<vm>.yml(macvlan → 브리지)
#   + --env-file deploy/vm/<vm>/.env.example + deploy/vm/sim/<vm>.env(상태 폴더) 로 띄운다.
#   VM 사이 망은 원래 구성의 대역·고정 IP 를 흉내 낸 internal 브리지다: n2sf-sim-pub 10.10.1.0/24, -ext 10.20.1.0/24,
#   -cloud 10.30.1.0/24, -mgmt 192.168.60.0/24 (Docker Desktop 에서 macvlan 은 호스트 LAN 에 붙지 않아 브리지로 바꿨다).
#   상태는 관리 PC 역할의 master 에서 lab.tools.vm_state 로 VM 별로 나눠, 각 프로젝트에는 그 VM 이 받는 폴더만 붙인다.
# 확인: VM 별 열쇠 배치(다른 VM 열쇠 없음, 단말 인증서 열쇠는 term 에만·서버 인증서 열쇠는 gw 에만·시험 CA 열쇠는 관리 PC 에만),
#       마운트 출처, 망 격리 probe, 단말 사슬(term 의 모의 에이전트 → gw 업무망 에이전트 수신 보고, 그 수신에 관리 경로 없음), 모의 위 회귀 22건,
#       단말 제어(D5: 단말 간 차단 E04 양방향, term-2 격리·해제 E01, term-1 규칙 삭제 → B-DEV → 다시 걸기 E02),
#       릴레이 A·B(PC05: A 멈춤 → T-NET·전환 제안 대기 → 2인 승인·관리 PC 서명 → B 경유 PASS → A 되돌림),
#       guard.nft 문법(nft -c -f)과 gw 호스트 모의(NET_ADMIN 컨테이너, deploy/vm/sim/guard.yml)에 실제 적용한 뒤 허용·금지 흐름 probe.
# 사용: bash scripts/multivm_sim.sh   (비대화식. 끝나면 만든 프로젝트·망·상태를 모두 지운다. n2sf-nettools:local 이미지는 캐시로 남긴다)
# 중단된 검증 정리: bash scripts/multivm_sim.sh --down
set -uo pipefail
cd "$(dirname "$0")/.."
export PYTHONIOENCODING=utf-8 MSYS_NO_PATHCONV=1
export N2SF_LAB_ONLY=1  # 시험 조립 명시: 정책·단말 제어를 시험용 자동 2인 승인으로(lab.tools.policy·terminal_ctl, W4 A-H2)
if [ -z "${PYTHON:-}" ]; then
  if [ -x .venv/Scripts/python.exe ]; then PYTHON=.venv/Scripts/python; elif [ -x .venv/bin/python ]; then PYTHON=.venv/bin/python; else PYTHON=python3; fi
fi
export PYTHON
PY="$PYTHON"
WORK=.run/multivm_sim
VMS="gw term term2 relay node"
NETS="n2sf-sim-pub:10.10.1.0/24 n2sf-sim-ext:10.20.1.0/24 n2sf-sim-cloud:10.30.1.0/24 n2sf-sim-mgmt:192.168.60.0/24 n2sf-sim-nat:10.0.2.0/24 n2sf-sim-new:10.40.1.0/24"
GUARD="docker compose -p n2sf-sim-guard -f deploy/vm/sim/guard.yml"
FAIL=0
T0=$(date +%s)
step() { local name="$1" rc="$2"; if [ "$rc" -eq 0 ]; then echo "[통과] $name"; else echo "[실패] $name"; FAIL=$((FAIL+1)); fi; }
elapsed() { echo "$(( $(date +%s) - T0 ))s"; }
source scripts/check_cleanup.sh
CONTAINER_FILTER='name=^/n2sf-sim-'
NETWORK_FILTER='name=^n2sf-sim-'
# term2 는 term 의 덮어쓰기·모의 망을 같이 쓰고 환경만 deploy/vm/sim/term2.env(주소·단말 상태 폴더)
vmdc() { local d="$1"; [ "$1" = term2 ] && d=term; echo "docker compose -p n2sf-sim-$1 -f docker-compose.yml -f deploy/vm/$d/compose.override.yml -f deploy/vm/sim/$d.yml --env-file deploy/vm/$d/.env.example --env-file deploy/vm/sim/$1.env"; }
declare -A CID GID  # [vm/서비스] → 컨테이너 ID, [모의 서비스] → 컨테이너 ID. compose ps 는 한 번에 수 초라 기동 뒤 한 번만 읽는다
load_ids() { local vm="$1" line; while IFS='=' read -r svc id; do [ -n "$svc" ] && CID[$vm/$svc]=$id; done < <($(vmdc "$vm") ps --format '{{.Service}}={{.ID}}' 2>/dev/null); }
cid() { echo "${CID[$1/$2]:-}"; }
gcid() { echo "${GID[$1]:-}"; }
# pm <컨테이너ID> <이름> <대상=기대>...: 한 컨테이너에서 여러 대상을 한 번에 시도(deploy/vm/common/probe.py), 모두 기대와 같으면 통과
pm() {
  local id="$1" name="$2"; shift 2
  local targets=() wants=() t out line got i=0 bad=0
  for t in "$@"; do targets+=("${t%=*}"); wants+=("${t##*=}"); done
  out=$(docker exec -i "$id" python3 - "${targets[@]}" < deploy/vm/common/probe.py 2>&1)
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    got=$(echo "$line" | awk '{print $2}')
    if [ "$got" = "${wants[$i]:-}" ]; then echo "    $line"; else echo "    $line   (기대 ${wants[$i]:-?})"; bad=1; fi
    i=$((i+1))
  done <<< "$out"
  [ "$i" -eq "${#targets[@]}" ] && [ "$bad" -eq 0 ]; step "$name" $?
}
cleanup() {
  check_cleanup_owned "$CONTAINER_FILTER" "$NETWORK_FILTER"
}
if [ "${1:-}" = "--down" ]; then
  cleanup
  exit $?
fi

echo "=== multivm_sim 시작 $(date -u +%Y-%m-%dT%H:%M:%SZ) (모의: VM 대신 compose 프로젝트, macvlan 대신 internal 브리지)"
docker info --format '{{.ServerVersion}}' >/dev/null 2>&1 || { echo "[실패] Docker 엔진에 닿지 않는다"; echo "=== multivm_sim 결과 fail=1"; exit 1; }
containers=$(docker ps -aq --filter "$CONTAINER_FILTER") || exit 1
networks=$(docker network ls -q --filter "$NETWORK_FILTER") || exit 1
if [ -e "$WORK" ] || [ -n "$containers$networks" ]; then
  echo "[실패] 이전 모의 잔재: 실행을 종료한 뒤 bash scripts/multivm_sim.sh --down 으로 정리한다"
  echo "=== multivm_sim 결과 fail=1"; exit 1
fi
mkdir -p .run
mkdir "$WORK" || exit 1
check_owner_init || exit 1
trap 'finish_check "$?" multivm_sim' EXIT

# 1) 관리 PC 에서 provision → VM 별로 나누기 → 배치 검사
"$PY" -m lab.tools.provision --out "$WORK/master" >/dev/null; step "provision(관리 PC 역할 master)" $?
"$PY" -m lab.tools.vm_state split --master "$WORK/master" --out "$WORK/vms" >/dev/null; step "VM 별 상태 나누기(lab.tools.vm_state split)" $?
"$PY" -m lab.tools.vm_state check --root "$WORK/vms" | sed 's/^/  /'; step "VM 마다 자기 열쇠만, 다른 VM·관리 PC 열쇠 없음" "${PIPESTATUS[0]}"
mkdir -p "$WORK/secure_gw"  # 실제 VM 의 ./secure/sealed_audit 처럼 상태 폴더 밖

# 2) VM 사이 망(원래 대역·고정 IP)과 VM 프로젝트 기동(네 VM 을 함께)
nbad=0
for n in $NETS; do
  name="${n%%:*}"; sub="${n#*:}"; gw="${sub%.0/24}.1"
  case "$name" in
    n2sf-sim-nat|n2sf-sim-new) mode="-o com.docker.network.bridge.enable_ip_masquerade=false" ;;  # guard 넘기기 기준 확인용(기본 경로는 지운다)
    *) mode="--internal" ;;
  esac
  docker network create $mode --label "n2sf.check.owner=$N2SF_CHECK_OWNER" --subnet "$sub" --gateway "$gw" "$name" || nbad=1
done
step "VM 사이 망 만들기(internal 브리지 pub·ext·cloud·mgmt, guard 확인용 nat·new)" $nbad
( docker compose -f docker-compose.yml build >/dev/null 2>&1; echo $? > "$WORK/build_app.rc" ) &
( $GUARD build >/dev/null 2>&1; echo $? > "$WORK/build_guard.rc" ) &
wait
step "서비스·실습 이미지 빌드" "$(cat "$WORK/build_app.rc")"
step "모의 도구 이미지 n2sf-nettools:local(캐시)" "$(cat "$WORK/build_guard.rc")"
for vm in $VMS; do ( $(vmdc "$vm") up -d --wait --wait-timeout 240 >/dev/null 2>&1; echo $? > "$WORK/up_$vm.rc" ) & done
wait
for vm in $VMS; do step "VM 모의 n2sf-sim-$vm 기동" "$(cat "$WORK/up_$vm.rc" 2>/dev/null || echo 1)"; done
if [ "$FAIL" -ne 0 ]; then exit 1; fi
for vm in $VMS; do load_ids "$vm"; echo "  $vm: $(for k in "${!CID[@]}"; do [ "${k%%/*}" = "$vm" ] && echo "${k#*/}"; done | sort | tr '\n' ' ')"; done
echo "  기동까지 $(elapsed)"
# gw 호스트 모의는 앱 경로와 무관하므로(앱 컨테이너에 그쪽 경로가 없다) 회귀 22건과 함께 미리 띄워 둔다. guard 는 6) 에서 적용
( $GUARD up -d >/dev/null 2>&1; echo $? > "$WORK/up_guard.rc" ) &
GUARD_UP=$!

# 3) 마운트 출처가 그 VM 의 상태 폴더뿐인지(다른 VM 의 폴더·관리 PC 폴더가 붙지 않음), 컨테이너 안에 다른 VM 열쇠가 없는지
mbad=0
for vm in $VMS; do
  for c in $(for k in "${!CID[@]}"; do [ "${k%%/*}" = "$vm" ] && echo "${CID[$k]}"; done); do
    for src in $(docker inspect -f '{{range .Mounts}}{{.Source}} {{end}}' "$c" | tr '\\' '/'); do
      case "$src" in *"/multivm_sim/vms/$vm/"*|*"/frontend/dist"|*"/config/iam") ;; *"/multivm_sim/secure_gw") [ "$vm" = gw ] || mbad=1 ;; *) echo "  $vm 의 컨테이너에 다른 출처: $src"; mbad=1 ;; esac
    done
  done
done
step "VM 프로젝트마다 자기 상태 폴더만 마운트" $mbad
key_jobs=()
for vm in $VMS; do
  for c in $(for k in "${!CID[@]}"; do [ "${k%%/*}" = "$vm" ] && echo "${CID[$k]}"; done); do
    ( docker exec "$c" python3 -c "
import os
names = {'policy_signing.json', 'issuer_key.json', 'ca.key'} | {
  'gw': {'ohttp_private.json', 'user-001.json', 'device.key', 'noagent.key'},
  'term': {'store_key.json', 'resume_signing.json', 'ohttp_private.json', 'evidence_signing.json', 'server.key', 'terminal_ref.json'},
  'term2': {'store_key.json', 'resume_signing.json', 'ohttp_private.json', 'evidence_signing.json', 'server.key', 'terminal_ref.json', 'noagent.key'},
  'relay': {'store_key.json', 'ohttp_private.json', 'user-001.json', 'resume_signing.json', 'evidence_signing.json',
            'server.key', 'device.key', 'noagent.key', 'terminal_ref.json'},
  'node': {'store_key.json', 'user-001.json', 'resume_signing.json', 'inst_cert_signing.json',
           'server.key', 'device.key', 'noagent.key', 'terminal_ref.json'}}['$vm']
print(sum(1 for d, _, fs in os.walk('/state') for f in fs if f in names))" > "$WORK/key_$c" 2>/dev/null ) &
    key_jobs+=("$!")
  done
done
for pid in "${key_jobs[@]}"; do wait "$pid"; done
kbad=0
for f in "$WORK"/key_*; do [ "$(cat "$f")" = 0 ] || { echo "  다른 VM 의 열쇠 이름이 보이는 컨테이너: ${f##*key_}"; kbad=1; }; done
step "컨테이너 안(/state)에 다른 VM·관리 PC 의 열쇠 없음($(ls "$WORK"/key_* | wc -l)개 컨테이너)" $kbad

# 4) 망 격리(다중 VM 가이드 1-6): 단말은 core 만, 외부 쪽은 경계 내부(dlp·pathmon)·관리망에 닿지 않음
TERM_ID=$(cid term terminal); RELAY_ID=$(cid relay relay); RELAYB_ID=$(cid relay relay_b); NODE_ID=$(cid node node)
DLP_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(cid gw dlp)")
PM_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(cid gw pathmon)")
echo "  gw 내부(zone_b): dlp $DLP_IP, pathmon $PM_IP"
pm "$TERM_ID" "단말 → core·에이전트 수신만 닿음(egress·릴레이 A·B·node·control·dlp·pathmon 막힘)" 10.10.1.10:8088=닿음 10.10.1.12:8089=닿음 10.20.1.10=막힘 10.20.1.20=막힘 10.20.1.21=막힘 10.30.1.30=막힘 192.168.60.10=막힘 "$DLP_IP=막힘" "$PM_IP=막힘"
pm "$RELAY_ID" "릴레이 A(외부 사업자) → core·dlp·pathmon·control 막힘" 10.10.1.10=막힘 "$DLP_IP=막힘" "$PM_IP=막힘" 192.168.60.10=막힘
pm "$RELAYB_ID" "릴레이 B(다른 외부 사업자) → core·dlp·pathmon·control 막힘, 노드 닿음" 10.10.1.10=막힘 "$DLP_IP=막힘" "$PM_IP=막힘" 192.168.60.10=막힘 10.30.1.30:8083=닿음
pm "$(cid gw gateway_egress)" "gw 송신부 → 릴레이 A·B 닿음(FR-LAB-08)" 10.20.1.20:8082=닿음 10.20.1.21:8082=닿음
pm "$NODE_ID" "node(외부 AI) → egress·core·dlp·pathmon 막힘" 10.20.1.10=막힘 10.10.1.10=막힘 "$DLP_IP=막힘" "$PM_IP=막힘"
# 단말 사슬(D4): term 의 모의 에이전트(terminal 망을 같이 씀)가 gw 업무망 에이전트 수신(10.10.1.12:8089, 단말 인증서)으로 보고했고,
# 그 수신에는 관리 경로가 없다(관리 API 는 관리망 control 에만)
AGENT_ID=$(cid term terminal_agent)
docker exec "$AGENT_ID" python -m lab.agent check --max-age 60; step "term 모의 단말 에이전트 → gw 에이전트 수신 보고(최근 보고 성공)" $?
docker exec "$AGENT_ID" python -m lab.agent surface | sed 's/^/  /'; step "업무망 에이전트 수신에는 /agent/* 만(관리 경로 없음)" "${PIPESTATUS[0]}"

# 5) 모의 위 회귀 22건(관리 PC 의 발급자·정책 열쇠로 토큰·정책 판을 만들고, gw 의 운영 중 정책 폴더에 넣는다)
# 정책 판은 관리망 control 의 초안 → 2인 승인을 거쳐 관리 PC 가 서명한다(결정 4). 관리망(n2sf-sim-mgmt)은 internal 이라 호스트에
# 포트를 열 수 없으므로, 관리 PC 자리의 상태 없는 중계(lab.tools.tcp_gate, 열쇠·볼륨 없음)를 바깥 쪽 망(n2sf-sim-pcedge)과
# 관리망(192.168.60.2)에 붙여 호스트 127.0.0.1:18087 → control 192.168.60.10:8087 만 잇는다(docker-compose.yml control_gate 와 같은 방식)
docker network create --label "n2sf.check.owner=$N2SF_CHECK_OWNER" -o com.docker.network.bridge.enable_ip_masquerade=false n2sf-sim-pcedge >/dev/null \
  && docker create --name n2sf-sim-pcgate --label "n2sf.check.owner=$N2SF_CHECK_OWNER" --network n2sf-sim-pcedge -p 127.0.0.1:18087:8087 \
       --read-only --cap-drop ALL --security-opt no-new-privileges:true n2sf-lab:local \
       python -m lab.tools.tcp_gate --listen 0.0.0.0:8087 --target 192.168.60.10:8087 >/dev/null \
  && docker network connect --ip 192.168.60.2 n2sf-sim-mgmt n2sf-sim-pcgate && docker start n2sf-sim-pcgate >/dev/null
rc=$?
# 확인은 정책 도구와 같은 길(호스트 Python, 프록시 환경 무시)로 한다. 부하 중에는 응답이 몇 초 걸릴 수 있어 한 번에 10초까지 기다린다
probe_ctl() {
  "$PY" -c "import sys, httpx
try:
    r = httpx.get('http://127.0.0.1:18087/healthz', timeout=10.0, trust_env=False)
    print(r.status_code); sys.exit(0 if r.status_code == 200 and r.json().get('ok') is True else 1)
except Exception as e:
    print(type(e).__name__); sys.exit(1)" 2>&1
}
if [ "$rc" -eq 0 ]; then
  rc=1; for _ in $(seq 1 45); do last=$(probe_ctl) && { rc=0; break; }; sleep 2; done
  if [ "$rc" -ne 0 ]; then
    echo "  중계 확인 실패: 마지막 응답 ${last:-없음}, 중계 상태 $(docker inspect -f '{{.State.Status}}' n2sf-sim-pcgate 2>&1)"
    docker logs --tail 5 n2sf-sim-pcgate 2>&1 | sed 's/^/    /'
  fi
fi
step "관리 PC 자리 관리망 중계(127.0.0.1:18087 → control 192.168.60.10:8087)" "$rc"
out=$(N2SF_STATE_ROOT="$WORK/master" N2SF_POLICY_LIVE_DIR="$WORK/vms/gw/policy_live" N2SF_CONTROL_URL=http://127.0.0.1:18087 \
  N2SF_DC_TERM="$(vmdc term)" N2SF_DC_RELAY="$(vmdc relay)" N2SF_DC_NODE="$(vmdc node)" bash scripts/suite.sh docker 2>&1)
rc=$?
echo "$out" | tail -1 | sed 's/^/  /'
grep -qx '합계: 22 일치, 0 불일치' <<< "$out" || rc=1
step "모의 위 suite.sh docker 22건 ($(elapsed))" "$rc"

# 5b) 단말 제어(D5, FR-OPS-05·FR-ICN-04·07): term-1·term-2 의 단말 방화벽 적용기(모의: NET_ADMIN 컨테이너 terminal_fw)가 건 nft 규칙
#     E04 단말 간 직접 연결 막힘(양방향) → E01 term-2 격리(관리망 control 초안·2인 승인 → 관리 PC 서명 → gw) → term-2 막힘·term-1 PASS
#     → 해제 → E02 term-1 규칙 삭제 → 변조 감지 B-DEV → 다시 걸기 → PASS
TERM2_ID=$(cid term2 terminal); AGENT2_ID=$(cid term2 terminal_agent)
TCTL() { "$PY" -m lab.tools.terminal_ctl "$@" --state "$WORK/master" --live "$WORK/vms/gw/terminal_policy_live" --control-url http://127.0.0.1:18087; }
tsend_vm() {  # tsend_vm <단말 컨테이너> <시나리오> [단말 ID]: 관리 PC(호스트)에서 그 단말에 결속한 토큰으로 한 건(기대 판정이면 0)
  ( eval "$("$PY" -m lab.tools.token env --issuer-state "$WORK/master/issuer" --ttl 120 --terminal-id "${3:-TERM-LAB-001}")"
    docker exec -e N2SF_TOKEN -e N2SF_TOKEN_EXPERIMENTER -e N2SF_ATTACK_RESULTS=- "$1" python3 -m lab.terminal.attack send "$2" >/dev/null 2>&1 )
}
docker exec "$AGENT_ID" python -m lab.agent wait --profile base --timeout 60 >/dev/null \
  && docker exec "$AGENT2_ID" python -m lab.agent wait --profile base --timeout 60 >/dev/null
step "term-1·term-2 적용기가 기준 프로필(단말 간 차단)을 걸고 각 에이전트가 그 상태를 보고(TERM-LAB-001·002)" $?
pm "$TERM_ID" "E04: term-1 → term-2 직접 연결 막힘(core·에이전트 수신은 닿음)" 10.10.1.22=막힘 10.10.1.22:22=막힘 10.10.1.10:8088=닿음 10.10.1.12:8089=닿음
pm "$TERM2_ID" "E04: term-2 → term-1 직접 연결 막힘(core·에이전트 수신은 닿음)" 10.10.1.21=막힘 10.10.1.21:22=막힘 10.10.1.10:8088=닿음 10.10.1.12:8089=닿음
tsend_vm "$TERM2_ID" OK TERM-LAB-002; step "term-2(TERM-LAB-002 단말 인증서) 정상 요청 → PASS" $?
TCTL act isolate --terminal TERM-LAB-002 --reason "multivm_sim E01" | sed 's/^/  /'
step "term-2 격리: 관리망 control 초안(관리자 A) → 승인(관리자 B) → 관리 PC 서명 → gw 운영 중 단말 정책(발행 2)" "${PIPESTATUS[0]}"
docker exec "$AGENT2_ID" python -m lab.agent wait --profile isolate --issue 2 --timeout 60 >/dev/null
step "term-2 에이전트가 서명 단말 정책(발행 2)을 pull·확인하고 격리 프로필 적용" $?
pm "$TERM2_ID" "E01: 격리된 term-2 → core 막힘, 에이전트 수신만 닿음" 10.10.1.10:8088=막힘 10.10.1.12:8089=닿음
docker exec "$AGENT_ID" python -m lab.agent wait --profile base --issue 2 --timeout 60 >/dev/null; step "term-1 은 같은 정책(발행 2)에서 기준 프로필 그대로" $?
tsend_vm "$TERM_ID" OK; step "E01: term-2 격리 중 term-1 정상 요청 → PASS" $?
TCTL act release --terminal TERM-LAB-002 --reason "multivm_sim E01 해제" | sed 's/^/  /'
docker exec "$AGENT2_ID" python -m lab.agent wait --profile base --issue 3 --timeout 60 >/dev/null; step "term-2 격리 해제(발행 3) → 기준 프로필 복귀" $?
pm "$TERM2_ID" "해제 뒤 term-2 → core 닿음, term-1 은 계속 막힘" 10.10.1.10:8088=닿음 10.10.1.21=막힘
docker exec "$(cid term terminal_fw)" nft delete table inet n2sf_term; step "E02: term-1 단말 방화벽 규칙 지우기(nft delete table)" $?
docker exec "$AGENT_ID" python -m lab.agent wait --profile base --unsynced --timeout 30 >/dev/null; step "term-1 적용기 변조 감지 → 에이전트 불일치 보고" $?
tsend_vm "$TERM_ID" DV03; step "E02: 규칙이 바뀐 term-1 → B-DEV" $?
docker exec "$AGENT_ID" python -m lab.agent ctl resync --wait >/dev/null && docker exec "$AGENT_ID" python -m lab.agent wait --profile base --timeout 60 >/dev/null
step "다시 걸기(ctl resync) → term-1 기준 프로필 재적용" $?
tsend_vm "$TERM_ID" OK; step "E02 복구: term-1 정상 요청 → PASS" $?

# 5c) 릴레이 A·B(FR-LAB-08·FR-PTH-08, GOV-POL-03): 주 릴레이 A 를 relay VM 실험자 콘솔로 멈추면 T-NET 이고(예비로 스스로 바꾸지 않음)
#     경로 관제가 PC05 경보와 예비 B 전환 제안을 낸다. 제안을 관리망 control 초안(관리자 A) → 승인(관리자 B) → 관리 PC 서명 → gw 로
#     실은 뒤에만 B 로 통과한다. 끝나면 A 를 되돌리고 기본 판(주 relay-a)으로
POL() { N2SF_CONTROL_URL=http://127.0.0.1:18087 "$PY" -m lab.tools.policy "$@" --state "$WORK/master" --live "$WORK/vms/gw/policy_live"; }
ATT() {  # 호스트(관리 PC)에서 control 로 관제 확인(관리자 토큰은 이 하위 셸에만)
  ( eval "$("$PY" -m lab.tools.token env --issuer-state "$WORK/master/issuer" --ttl 120)"
    N2SF_CONTROL_URL=http://127.0.0.1:18087 N2SF_ATTACK_RESULTS=- "$PY" -m lab.terminal.attack "$@" | grep -v '^N2SF-RESULT ' | sed 's/^/  /'
    exit "${PIPESTATUS[0]}" )
}
docker exec "$RELAY_ID" python3 -m lab.tools.ctl relay mode drop >/dev/null; step "릴레이 A 멈춤(relay VM 실험자 콘솔, drop)" $?
tsend_vm "$TERM_ID" NET; step "주 릴레이 A 가 멈춘 동안 정상 요청 → T-NET(예비로 스스로 바꾸지 않음)" $?
ATT proposal switch_relay relay-b; step "PC05 전환 제안(relay-a → relay-b) 대기, 운영 중 주 릴레이 그대로" $?
POL relay-proposal --to relay-b | sed 's/^/  /'
step "전환 제안 → control 초안(관리자 A) → 승인(관리자 B) → 관리 PC 서명 → gw" "${PIPESTATUS[0]}"
tsend_vm "$TERM_ID" SWB; step "릴레이 B 경유 정상 요청 → PASS" $?
docker exec "$RELAY_ID" python3 -m lab.tools.ctl relay mode normal >/dev/null && POL apply default >/dev/null && tsend_vm "$TERM_ID" OK
step "릴레이 A 되돌림 → 기본 판(주 relay-a) → 정상 요청 PASS" $?

# 6) guard.nft: 문법 검사와 gw 호스트 모의(gwhost)에 실제 적용. 규칙 파일은 저장소의 것을 표준 입력으로 넘긴다
wait "$GUARD_UP"; step "gw 호스트 모의(n2sf-sim-guard: gwhost·상대들) 기동" "$(cat "$WORK/up_guard.rc" 2>/dev/null || echo 1)"
while IFS='=' read -r svc id; do [ -n "$svc" ] && GID[$svc]=$id; done < <($GUARD ps --format '{{.Service}}={{.ID}}' 2>/dev/null)
G() { docker exec -i "$(gcid "$1")" "${@:2}"; }
declare -A ROUTES=(
  [gwhost]="" [mgmtpeer]="" [zbpeer2]=""
  [pubpeer]="ip route add 10.20.1.0/24 via 10.10.1.254; ip route add 10.0.2.0/24 via 10.10.1.254"
  [extpeer]="ip route add 10.10.1.0/24 via 10.20.1.254; ip route add 10.50.1.0/24 via 10.20.1.254"
  [newpeer]="ip route add 10.0.2.0/24 via 10.40.1.254; ip route add 10.10.1.0/24 via 10.40.1.254"
  [natpeer]="ip route add 10.40.1.0/24 via 10.0.2.15"
  [zbpeer]="ip route add 10.50.1.51/32 via 10.50.1.254"
)
for s in "${!ROUTES[@]}"; do G "$s" sh -c "ip route del default 2>/dev/null; ${ROUTES[$s]:-true}" & done  # 바깥 경로 없음
wait
docker exec -d "$(gcid gwhost)" python3 -m http.server 22 --bind 0.0.0.0  # SSH 자리(포트 22 수신)
sleep 1
echo "  gwhost NIC: $(G gwhost ip -br link | awk '$1!="lo"{sub(/@.*/,"",$1); print $1}' | sort | tr '\n' ' ')"
gp() { local who="$1"; shift; pm "$(gcid "$who")" "$@"; }
echo "  -- 적용 전(기준): 포워딩이 켜진 gw 호스트"
gp newpeer "기준: 새 NIC(enp0s16) → NAT 쪽 넘기기 닿음" 10.0.2.2=닿음
gp gwhost "기준: gw 호스트 → NAT 쪽 새 연결 닿음" 10.0.2.2=닿음
gp pubpeer "기준: 공공망 → gw 호스트(enp0s8) 22 닿음" 10.10.1.254:22=닿음
gp zbpeer "기준: zone_b 안(같은 브리지) 넘기기 닿음" 10.50.1.51=닿음
G gwhost nft -c -f /dev/stdin < deploy/vm/common/guard.nft; step "nft -c -f guard.nft(문법·의미 검사)" $?
G gwhost nft -f /dev/stdin < deploy/vm/common/guard.nft; step "guard.nft 를 gw 호스트 모의에 적용" $?
pol=$(G gwhost nft list table inet n2sf_guard | grep -c 'policy drop')
[ "$pol" = 3 ]; step "적용된 세 사슬(forward·input·output) 모두 policy drop ($pol)" $?
echo "  -- 적용 뒤: 허용 흐름"
gp natpeer "허용: NAT 쪽 → gw 호스트 SSH(enp0s3:22) / 금지: 다른 포트, 새 NIC 로 넘기기" 10.0.2.15:22=닿음 10.0.2.15:80=막힘 10.40.1.50=막힘
gp zbpeer "허용: gw 내부 브리지(n2sf-zb) 안의 넘기기" 10.50.1.51=닿음
gp mgmtpeer "허용: 관리망(관리 PC 자리) → control 192.168.60.10:8087" 192.168.60.10:8087=닿음
(
  eval "$("$PY" -m lab.tools.token env --issuer-state "$WORK/master/issuer" --ttl 120)"  # 호스트(관리 PC)에서 발급
  docker exec -e N2SF_TOKEN -e N2SF_TOKEN_EXPERIMENTER "$TERM_ID" python3 -m lab.terminal.run A01 >/dev/null 2>&1
)
step "응용 경로 별도 확인: 단말 → gw → relay → node A01 PASS" $?
echo "  -- 적용 뒤: 금지 흐름"
gp pubpeer "금지: 업무망 → 외부망·NAT 직행(gw 호스트 넘기기), 업무망 → gw 호스트 22" 10.20.1.50=막힘 10.0.2.2=막힘 10.10.1.254:22=막힘
gp extpeer "금지: 외부망 → 경계 내부 dlp·pathmon·zone_b 직행, 외부망 → gw 호스트 22" "$DLP_IP=막힘" "$PM_IP=막힘" 10.50.1.50=막힘 10.20.1.254:22=막힘
gp newpeer "금지: 새 NIC(enp0s16, 규칙에 이름 없음) → NAT·공공망 넘기기, gw 호스트 22" 10.0.2.2=막힘 10.10.1.50=막힘 10.40.1.254:22=막힘
gp gwhost "금지: gw 호스트 → NAT·공공망·새 NIC 새 연결" 10.0.2.2=막힘 10.10.1.50=막힘 10.40.1.50=막힘

echo "걸린 시간 $(elapsed)"
[ "$FAIL" -eq 0 ]
