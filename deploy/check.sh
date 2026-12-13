#!/usr/bin/env bash
# 배포물 정적 검사(문법만). Docker 데몬 없이 docker compose config 로 각 조합을 읽어 본다.
# 사용: bash deploy/check.sh
set -uo pipefail
cd "$(dirname "$0")/.."
export PYTHONIOENCODING=utf-8
FAIL=0
# COMPOSE_FILE 구분자가 운영체제마다 달라(Windows 는 ;) -f 로 넘긴다
fargs() { local IFS=:; for f in $1; do printf -- '-f
%s
' "$f"; done; }
compose() { local files="$1"; shift; mapfile -t F < <(fargs "$files"); docker compose --env-file /dev/null "${F[@]}" "$@"; }
check() {
  local name="$1" files="$2"; shift 2
  if compose "$files" "$@" config --quiet 2>/tmp/n2sf-check.err; then
    echo "$name 정상"
  else
    echo "$name 오류: $(head -3 /tmp/n2sf-check.err)"; FAIL=1
  fi
}
check single-vm "docker-compose.yml"
check single-vm+iam "docker-compose.yml" --profile iam
check single-vm+ops "docker-compose.yml:deploy/single-vm/compose.override.yml"
check single-vm+gpt2 "docker-compose.yml:deploy/compose.gpt2.yml"
check gw "docker-compose.yml:deploy/vm/gw/compose.override.yml" --profile iam
check term "docker-compose.yml:deploy/vm/term/compose.override.yml"
check relay "docker-compose.yml:deploy/vm/relay/compose.override.yml"
check node "docker-compose.yml:deploy/vm/node/compose.override.yml"
check node+gpt2 "docker-compose.yml:deploy/vm/node/compose.override.yml:deploy/compose.gpt2.yml"
# n2sf.ps1 model mock: GPT-2 묶음 그대로 모의 모델로(compose.mock.yml 을 맨 끝에)
check node+gpt2+mock "docker-compose.yml:deploy/vm/node/compose.override.yml:deploy/compose.gpt2.yml:deploy/vm/node/compose.mock.yml"
backend=$(compose "docker-compose.yml:deploy/vm/node/compose.override.yml:deploy/compose.gpt2.yml:deploy/vm/node/compose.mock.yml" config --format json 2>/dev/null |
  "${PYTHON:-python3}" -c "import json,sys; s=json.load(sys.stdin)['services']['node']; print(s['image'], s['environment']['N2SF_MODEL_BACKEND'])" 2>/dev/null)
[ "$backend" = "n2sf-node:local mock" ] && echo "node+gpt2+mock: 이미지 그대로, 모델 mock" || { echo "node+gpt2+mock 오류: $backend"; FAIL=1; }
# Gemma 3 270M-it: 단일 VM 덮어쓰기, node VM(n2sf.ps1 model gemma3 는 compose.gemma3.yml 을 맨 끝에)
check single-vm+gemma3 "docker-compose.yml:deploy/compose.gemma3.yml"
check node+gemma3 "docker-compose.yml:deploy/vm/node/compose.override.yml:deploy/compose.gpt2.yml:deploy/compose.gemma3.yml"
backend=$(compose "docker-compose.yml:deploy/vm/node/compose.override.yml:deploy/compose.gpt2.yml:deploy/compose.gemma3.yml" config --format json 2>/dev/null |
  "${PYTHON:-python3}" -c "import json,sys; s=json.load(sys.stdin)['services']['node']; e=s['environment']; print(s['image'], e['N2SF_MODEL_BACKEND'], e['N2SF_MODEL_DIR'], e['N2SF_MODEL_SWAP_DIR'])" 2>/dev/null)
[ "$backend" = "n2sf-node:local gemma3 /models/gemma-3-270m-it /models/distilgpt2" ] && echo "node+gemma3: 이미지 그대로, 모델 gemma3, 바꿔치기 distilgpt2" || { echo "node+gemma3 오류: $backend"; FAIL=1; }
# 다중 VM 모의(scripts/multivm_sim.sh): VM 덮어쓰기 그대로 + macvlan 을 브리지로 바꾸는 모의 덮어쓰기
for v in gw term relay node; do check "$v+sim" "docker-compose.yml:deploy/vm/$v/compose.override.yml:deploy/vm/sim/$v.yml"; done
check sim-guard "deploy/vm/sim/guard.yml"
for v in gw term relay node; do
  echo "$v 서비스: $(compose "docker-compose.yml:deploy/vm/$v/compose.override.yml" --profile iam config --services 2>/dev/null | sort | paste -sd' ')"
done
"${PYTHON:-python3}" -c "import json;json.load(open('config/iam/n2sf-realm.json',encoding='utf-8'))" && echo "realm json 정상" || FAIL=1

# 실제 VM 배포 도구(deploy/virtualbox/n2sf.ps1)와 VM 안 스크립트, 리허설 모의(scripts/vm_rehearsal.sh)
if grep -q '^  terminal_ui:' docker-compose.yml; then
  export N2SF_UI_GID=1000
  check term+ui "docker-compose.yml:deploy/vm/term/compose.override.yml:deploy/vm/term/compose.ui.yml"
  echo "term+ui 서비스: $(compose "docker-compose.yml:deploy/vm/term/compose.override.yml:deploy/vm/term/compose.ui.yml" config --services 2>/dev/null | sort | paste -sd' ')"
  unset N2SF_UI_GID
else
  echo "term+ui 건너뜀(docker-compose.yml 에 terminal_ui 가 없다)"
fi
export N2SF_RH_SSH_DIR=/nonexistent
check rehearsal "deploy/vm/sim/rehearsal/compose.yml"
unset N2SF_RH_SSH_DIR
for f in deploy/vm/common/install-bundle.sh deploy/vm/common/n2sf-vm.sh deploy/vm/sim/rehearsal/host-entrypoint.sh \
         deploy/vm/sim/rehearsal/make-oldlab.sh scripts/vm_rehearsal.sh; do
  if bash -n "$f"; then echo "$f 문법 정상"; else echo "$f 문법 오류"; FAIL=1; fi
done
"${PYTHON:-python3}" - <<'PY' || FAIL=1
import json
for path in ("deploy/virtualbox/n2sf.config.json", "deploy/vm/sim/rehearsal/rehearsal.config.json"):
    cfg = json.load(open(path, encoding="utf-8"))
    ports = sorted(v["port"] for v in cfg["vms"].values())
    assert set(cfg["vms"]) == {"gw", "term1", "term2", "relay", "node"} and ports == [2231, 2232, 2233, 2234, 2235], path
    print(f"{path} 정상({cfg['kind']}, control {cfg['control_url']}, 단말 화면 {cfg['ui_port']})")
for path in ("deploy/vm/common/observe.py", "deploy/vm/common/probe.py"):
    compile(open(path, encoding="utf-8").read(), path, "exec")
print("observe.py·probe.py 문법 정상")
PY
if command -v powershell.exe >/dev/null 2>&1; then
  out=$(powershell.exe -NoProfile -Command '$e=$null; $t=$null; [void][System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path "deploy/virtualbox/n2sf.ps1").Path, [ref]$t, [ref]$e); "{0} {1}" -f $PSVersionTable.PSVersion, $e.Count' | tr -d '\r')
  if [ "${out##* }" = 0 ]; then echo "n2sf.ps1 구문 정상(Windows PowerShell ${out%% *})"; else echo "n2sf.ps1 구문 오류: $out"; FAIL=1; fi
else
  echo "n2sf.ps1 구문 검사 건너뜀(powershell.exe 없음)"
fi
exit $FAIL
