#!/usr/bin/env bash
# VM 안에서 배포 묶음을 설치한다. PC 의 deploy/virtualbox/n2sf.ps1 push 가 묶음(dist/vm-bundles/<역할>/)을 VM 의 전송 폴더로
# 복사하고 SSH 로 실행한다. ~/n2sf-bundle 에 묶음을 수동 복사했다면 VM 에서 직접 실행해도 된다:
#   bash ~/n2sf-bundle/install-bundle.sh <역할 gw|term|term2|relay|node> [--term-addr 10.10.1.22] [--compose-extra <파일>] [--keep]
#   (term2 = term-2 VM: term 과 같은 이미지·덮어쓰기, 단말 ID TERM-LAB-002 의 단말 인증서·상태 폴더 terminal2·agent2)
# 순서: sha256 확인 → 옛 서비스 내리기(gw 는 옛 gocryptfs 저장소 닫기까지) → 옛 실습 또는 이전 배포 보관
#       → 새 코드 풀기 → docker load → state 배치·소유자 10001 → 그 VM 의 .env(COMPOSE_FILE 덮어쓰기) → compose 문법 확인
# 인터넷이 필요 없다(gw·term 은 n2sf_guard 로 막혀 있다). 이미지는 PC 에서 만든 것을 docker load 한다(VM 안 빌드 없음).
# sudo 가 필요한 곳(상태 폴더 소유자 맞추기, gw 의 옛 저장소 닫기)은 이유를 먼저 출력하고 그 자리에서 비밀번호를 받는다.
# 비밀번호·열쇠·토큰 값은 출력하지 않는다. 서비스는 켜지 않는다(PC 의 up 이 gw → relay → node → term 순서로 켠다).
set -euo pipefail
export LC_ALL=C.UTF-8
L="${N2SF_LAB_DIR:-$HOME/n2sf-lab}"
previous="$L.previous"
replacing="$L.replacing"
lock="$L.install-lock"
journal="$L.install-state"
say() { echo "[설치 $ROLE] $*"; }
die() { echo "[설치 $ROLE] 실패: $*" >&2; exit "${2:-1}"; }

install_guard() {
  mkdir -p -- "$(dirname "$L")"
  # 별도 파일의 잠금은 강제 종료에도 커널이 해제한다. 같은 파일을 계속 사용한다.
  exec 9>>"$L.install-guard"
  flock -n 9 || die "다른 설치 또는 복구가 진행 중이다. 끝날 때까지 기다린다"
}

unused_backup() {
  local path="$L.$1-$(date +%Y%m%d-%H%M%S)"
  while [ -e "$path" ] || [ -L "$path" ]; do path="$path-1"; done
  printf '%s\n' "$path"
}

recover_install() {
  local old="" failed
  if [ -e "$lock" ] || [ -L "$lock" ]; then
    [ "${1:-}" = --unlock ] || die "설치 잠금이 남아 있다. 다른 push 가 끝난 것을 확인한 뒤 recover <VM> -Unlock"
    rmdir -- "$lock" || die "빈 설치 잠금 폴더가 아니다: $lock"
    say "남은 설치 잠금 해제: $lock"
  fi
  [ ! -L "$L" ] && [ ! -L "$journal" ] || die "배포 폴더 또는 설치 상태 파일이 링크다: $L"
  if [ -f "$journal" ]; then
    IFS= read -r old < "$journal" || die "설치 상태 파일을 읽을 수 없다: $journal"
    case "$old" in
      ""|"$replacing") ;;
      "$L".old-*) [[ "${old#"$L".old-}" =~ ^[0-9]{8}-[0-9]{6}(-1)*$ ]] || die "이전 실습 폴더 이름이 올바르지 않다: $journal" ;;
      *) die "설치 상태 파일에 알 수 없는 폴더가 있다: $journal" ;;
    esac
  elif [ -e "$replacing" ] || [ -L "$replacing" ]; then
    old="$replacing"
  fi
  if [ -n "$old" ] && { [ -L "$old" ] || { [ -e "$old" ] && [ ! -d "$old" ]; }; }; then
    die "이전 폴더를 확인할 수 없다: $old"
  fi
  if [ -e "$L/.n2sf-installing" ] || { [ -n "$old" ] && [ -d "$old" ]; } ||
     { [ -f "$journal" ] && [ -z "$old" ] && [ ! -f "$L/.n2sf-installed" ]; }; then
    if [ -e "$L" ]; then
      failed=$(unused_backup failed)
      mv -T -- "$L" "$failed"
      say "미완 폴더 보관: $failed"
    fi
    if [ -n "$old" ] && [ -d "$old" ]; then
      mv -T -- "$old" "$L"
      say "이전 폴더 복구: $L"
    fi
  fi
  rm -f -- "$journal" "$journal.tmp"
  say "복구 확인 완료. 다음: PC 에서 push <VM>"
}

if [ "${1:-}" = --recover ]; then
  ROLE=복구
  shift
  if [ "$#" -gt 1 ] || { [ "$#" -eq 1 ] && [ "$1" != --unlock ]; }; then die "사용: install-bundle.sh --recover [--unlock]"; fi
  install_guard
  recover_install "$@"
  exit 0
fi

ROLE="${1:-}"
shift || true
TERM_ADDR=10.10.1.21
EXTRA=()
KEEP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --term-addr) TERM_ADDR="$2"; shift 2 ;;
    --compose-extra) EXTRA+=("$2"); shift 2 ;;
    --keep) KEEP=1; shift ;;
    *) echo "알 수 없는 인자: $1" >&2; exit 2 ;;
  esac
done
case "$ROLE" in gw|term|term2|relay|node) ;; *) echo "사용: install-bundle.sh <gw|term|term2|relay|node> [--term-addr 주소]" >&2; exit 2 ;; esac
VMDIR="$ROLE"; [ "$ROLE" = term2 ] && VMDIR=term  # term-2 는 term 의 덮어쓰기(deploy/vm/term)를 같이 쓴다
B="$(cd "$(dirname "$0")" && pwd)"
manifest() { python3 -c "import json,sys; d=json.load(open(sys.argv[1], encoding='utf-8')); v=d.get(sys.argv[2]); print(' '.join(v) if isinstance(v, list) else ('' if v is None else v))" "$B/manifest.json" "$1"; }

# 1) 무결성
cd "$B"
[ -f SHA256SUMS ] || die "SHA256SUMS 가 없다(PC 에서 push 를 다시 한다)" 3
sha256sum --quiet -c SHA256SUMS || die "sha256 이 맞지 않는다. 복사 중 손상됐을 수 있다. PC 에서 push 를 다시 한다" 3
[ "$(manifest role)" = "$ROLE" ] || die "이 묶음은 $(manifest role) 용이다($ROLE 가 아님)" 3
say "sha256 확인: $(grep -c . SHA256SUMS)개 파일 일치"

# 2) 준비물: Docker·Compose·디스크(인터넷은 쓰지 않는다)
docker info >/dev/null 2>&1 || die "docker 에 닿지 않는다(사용자가 docker 그룹인지, dockerd 가 켜졌는지 본다)"
docker compose version >/dev/null 2>&1 || die "docker compose 가 없다"
need_kb=$(( $(du -sk "$B" | cut -f1) * 3 ))
free_kb=$(df -Pk "$HOME" | awk 'NR==2 {print $4}')
[ "$free_kb" -gt "$need_kb" ] || die "디스크 여유가 모자란다(필요 약 $((need_kb / 1024))MB, 여유 $((free_kb / 1024))MB)"

# 3) sudo(이유를 먼저 알린다. 비밀번호는 이 터미널에서만 받는다)
sudo_why="상태 폴더 소유자를 컨테이너 사용자(uid 10001)로 맞추기"
[ "$ROLE" = gw ] && sudo_why="$sudo_why, 옛 판정 기록 저장소(gocryptfs) 닫기, 새 판정 기록 폴더(secure/sealed_audit) 만들기"
if ! sudo -n true 2>/dev/null; then
  say "관리자 권한(sudo)이 필요하다: $sudo_why"
  if [ -t 0 ]; then
    sudo -v || die "sudo 비밀번호 확인 실패" 4
  else
    die "sudo 비밀번호를 받을 터미널이 없다. PowerShell 창에서 push 를 실행한다(ssh -t 로 비밀번호를 그 자리에서 받는다)" 4
  fi
fi

install_guard
mkdir -- "$lock" 2>/dev/null || die "설치 잠금이 남아 있다: $lock (PC 에서 recover <VM> -Unlock)"
old=""
installing=0
finish_install() {
  local rc=$?
  if [ "$rc" -ne 0 ] && [ "$installing" = 1 ]; then
    printf '[설치 %s] 새 폴더 미완: %s\n' "$ROLE" "$L" >&2
    if [ -n "$old" ]; then
      printf '옛 폴더: %s\n' "$old" >&2
    fi
    printf '폴더 복구: PC PowerShell 에서 n2sf.ps1 recover <VM> (가이드 3-3)\n' >&2
  fi
  rmdir -- "$lock"
  exit "$rc"
}
trap finish_install EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
if [ -e "$replacing" ] || [ -L "$replacing" ] || [ -e "$L/.n2sf-installing" ] || [ -e "$journal" ] || [ -L "$journal" ]; then
  die "미완 설치가 남아 있다: $L (PC 에서 recover <VM>)"
fi
if [ -L "$L" ] || [ -L "$previous" ] || { [ -e "$previous" ] && [ ! -f "$previous/.n2sf-bundle.json" ]; }; then
  die "배포 폴더 또는 이전 배포 표식을 확인할 수 없다"
fi

# 4) 옛 서비스 내리기(옛 실습 ~/n2sf-lab 의 compose 이든 이전 배포이든 같은 프로젝트 n2sf-lab)
if [ -f "$L/docker-compose.yml" ]; then
  say "옛 서비스 내리기: $L"
  (cd "$L" && docker compose down --remove-orphans -t 20 2>&1 | sed 's/^/  /') || true
fi
left=$(docker ps -aq --filter label=com.docker.compose.project=n2sf-lab)
if [ -n "$left" ]; then docker rm -f $left >/dev/null; say "남은 옛 컨테이너 $(echo "$left" | wc -w)개 제거"; fi
left=$(docker network ls -q --filter label=com.docker.compose.project=n2sf-lab)
if [ -n "$left" ]; then docker network rm $left >/dev/null || true; say "남은 옛 망 $(echo "$left" | wc -w)개 제거"; fi
if [ "$ROLE" = gw ] && mountpoint -q "$L/secure/s_plain" 2>/dev/null; then
  say "옛 판정 기록 저장소 닫기(서비스를 내린 뒤): $L/secure/s_plain"
  sudo fusermount -u "$L/secure/s_plain" 2>/dev/null || sudo fusermount3 -u "$L/secure/s_plain" 2>/dev/null || sudo umount "$L/secure/s_plain"
  if mountpoint -q "$L/secure/s_plain"; then die "옛 저장소가 아직 열려 있다"; fi
fi

# 5) 옮길 위치를 먼저 기록해 강제 종료 뒤에도 복구할 수 있게 한다.
if [ -e "$L" ]; then
  if [ -f "$L/.n2sf-bundle.json" ]; then
    old="$replacing"
  else
    old=$(unused_backup old)
  fi
fi
rm -f -- "$journal.tmp"
printf '%s\n' "$old" > "$journal.tmp"
mv -T -- "$journal.tmp" "$journal"
installing=1
if [ -n "$old" ]; then
  mv -T -- "$L" "$old"
  if [ "$old" = "$replacing" ]; then
    say "교체 중인 이전 배포: $old"
  else
    say "옛 폴더 보관: $old"
  fi
fi

# 6) 새 코드
mkdir -p "$L"
touch "$L/.n2sf-installing"
tar -xzf "$B/code.tar.gz" -C "$L" --no-same-owner
say "코드 풀기: $(tar -tzf "$B/code.tar.gz" | grep -vc '/$') 개 파일"

# 7) 이미지(인터넷 없이)
docker load -i "$B/images.tar.gz" | sed 's/^/  /'
for img in $(manifest images); do docker image inspect "$img" >/dev/null 2>&1 || die "이미지가 없다: $img"; done
say "이미지 적재: $(manifest images)"
if [ -f "$B/models.tar" ]; then
  tar -xf "$B/models.tar" -C "$L" --no-same-owner
  if [ "$old" = "$replacing" ] && [ -d "$old/lab/models/hf" ]; then
    # 묶음이 제공한 파일 중 바이트가 같은 가중치만 공유한다.
    while IFS= read -r -d '' file; do
      prior="$old/${file#"$L"/}"
      if [ -f "$prior" ] && [ ! -L "$prior" ] && cmp -s -- "$prior" "$file"; then
        ln -f -- "$prior" "$file"
      fi
    done < <(find "$L/lab/models/hf" -type f -name '*.safetensors' -print0)
  fi
  say "모델 가중치 풀기: $(tar -tf "$B/models.tar" | awk -F/ 'NF>4 {print $4}' | sort -u | paste -sd' ')"
fi

# 8) 상태(이 VM 이 받는 열쇠만). 컨테이너가 uid 10001 로 읽고 쓰므로 소유자를 맞춘다. 운영 중 정책 폴더는 PC 가 서명한 공개
#    묶음을 바꿔 넣는 곳이라 SSH 사용자 소유로 둔다(컨테이너에는 읽기 전용으로 붙는다)
tar -xzf "$B/state.tar.gz" -C "$L" --no-same-owner
sudo chown -R 10001:10001 "$L/state"
# (상태 폴더는 이제 10001 소유라 확인도 sudo 로 한다)
for live in policy_live terminal_policy_live; do
  if sudo test -d "$L/state/$live"; then sudo chown -R "$(id -u):$(id -g)" "$L/state/$live"; fi
done
if [ "$ROLE" = gw ]; then
  sudo install -d -o 10001 -g 10001 -m 700 "$L/secure" "$L/secure/sealed_audit"
fi
say "상태 배치: 자기 열쇠 $(manifest secrets | wc -w)개(소유자 10001, 다른 사용자 읽기 불가)"

# 9) 이 VM 의 .env(COMPOSE_FILE 덮어쓰기). 비밀값은 적지 않는다
compose="docker-compose.yml:deploy/vm/$VMDIR/compose.override.yml"
{
  echo "# install-bundle.sh 가 썼다($(date -u +%Y-%m-%dT%H:%M:%SZ)). 비밀값은 적지 않는다"
  case "$ROLE" in
    gw)
      echo "S_STORE=./secure/sealed_audit"
      echo "N2SF_GUARD_CHECKS=path" ;;
    term)
      echo "N2SF_TERM_ADDR=$TERM_ADDR"
      if grep -qE '^  terminal_ui:' "$L/docker-compose.yml" && [ -f "$L/deploy/vm/term/compose.ui.yml" ]; then
        compose="$compose:deploy/vm/term/compose.ui.yml"
        # 단말 화면 소켓 폴더: SSH 사용자(소유자)와 그 그룹(컨테이너가 N2SF_UI_GID 로 받는 그룹)만. 다른 사용자는 못 연다
        install -d -m 750 "$L/run"
        install -d -m 2770 "$L/run/ui"
        echo "N2SF_UI_SOCK_DIR=./run/ui"
        echo "N2SF_UI_GID=$(id -g)"
      fi ;;
    term2)
      # term-2: 주소와 단말 상태 폴더만 다르다(단말 화면은 term-1 에만)
      echo "N2SF_TERM_ADDR=$TERM_ADDR"
      echo "N2SF_TERMINAL_STATE=terminal2"
      echo "N2SF_AGENT_STATE=agent2" ;;
    node)
      # 공개 모델 묶음(gpt2·gemma3)은 같은 노드 이미지와 가중치 폴더를 쓴다. gemma3 는 그 위에 모델만 바꾸는 덮어쓰기를 붙인다
      # (n2sf-vm.sh model gpt2|gemma3|mock 이 맨 끝의 덮어쓰기만 바꾼다)
      case "$(manifest model)" in
        gpt2|gemma3)
          if docker image inspect n2sf-node:local >/dev/null 2>&1; then
            compose="$compose:deploy/compose.gpt2.yml"
            [ "$(manifest model)" = gemma3 ] && compose="$compose:deploy/compose.gemma3.yml"
          fi ;;
      esac ;;
  esac
  for f in "${EXTRA[@]}"; do compose="$compose:$f"; done
  echo "COMPOSE_FILE=$compose"
} > "$L/.env"
cp "$B/manifest.json" "$L/.n2sf-bundle.json"
(cd "$L" && docker compose config --quiet) || die "compose 문법 오류(.env 의 COMPOSE_FILE: $compose)"
say "COMPOSE_FILE=$compose"
say "이 VM 의 서비스: $(cd "$L" && docker compose config --services | sort | paste -sd' ')"

# 9b) 단말 방화벽 적용기(호스트 서비스 n2sf-term-fw, FR-ICN-04·07, plan D-4). 단말 컨테이너의 망 이름공간에 nftables 로
#     기준 프로필(단말 간 차단) 또는 격리 프로필을 건다. root 로 도는 것은 root 소유 사본(/usr/local/lib/n2sf, /etc/n2sf/terminal)뿐이다
#     (SSH 사용자가 고칠 수 있는 배포 폴더의 파일을 root 로 실행하지 않는다). 요청(프로필 이름)은 state/runtime/agent 에서 읽고
#     상태는 state/runtime/fw 에 쓴다. systemd 가 없는 리허설 모의 호스트에서는 같은 명령을 배경 프로세스로 띄운다
if [ "$ROLE" = term ] || [ "$ROLE" = term2 ]; then
  sudo install -d -m 755 /usr/local/lib/n2sf /etc/n2sf/terminal
  sudo install -m 644 "$L/lab/agent/applier.py" /usr/local/lib/n2sf/term-fw.py
  sudo install -m 644 "$L/config/terminal/profile.json" "$L/config/terminal/isolate.json" /etc/n2sf/terminal/
  fw_unit=$(sed "s#@N2SF_LAB@#$L#g" "$L/deploy/vm/term/n2sf-term-fw.service") || die "묶음에 단말 방화벽 적용기 단위 파일이 없다"
  printf '%s\n' "$fw_unit" | sudo tee /etc/systemd/system/n2sf-term-fw.service >/dev/null
  if [ -d /run/systemd/system ]; then
    sudo systemctl daemon-reload && sudo systemctl enable n2sf-term-fw >/dev/null 2>&1 && sudo systemctl restart n2sf-term-fw \
      || die "단말 방화벽 적용기(n2sf-term-fw)를 켜지 못했다(journalctl -u n2sf-term-fw)"
  else
    fw_cmd=$(printf '%s\n' "$fw_unit" | sed -n 's/^ExecStart=//p')
    sudo pkill -f /usr/local/lib/n2sf/term-fw.py 2>/dev/null || :
    sudo setsid -f sh -c "exec $fw_cmd >>/var/log/n2sf-term-fw.log 2>&1" </dev/null || die "단말 방화벽 적용기를 띄우지 못했다"
  fi
  say "단말 방화벽 적용기 n2sf-term-fw: 단말 컨테이너 망에 기준 프로필(단말 간 차단)·격리 프로필을 건다(상태 state/runtime/fw)"
fi

# 10) 알림(바꾸지 않고 알리기만): 단말 화면 소켓 전달, 차단 규칙·포워딩
if [ "$ROLE" = term ]; then
  if grep -hiEqs '^\s*(AllowStreamLocalForwarding\s+(no|remote)|DisableForwarding\s+yes)' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; then
    say "주의: sshd 가 유닉스 소켓 전달을 막고 있다(AllowStreamLocalForwarding/DisableForwarding). 단말 화면(ui)을 열 수 없다."
    say "      /etc/ssh/sshd_config 에서 그 줄을 지우거나 'AllowStreamLocalForwarding local' 로 바꾸고 sudo systemctl reload ssh"
  fi
fi
if [ "$ROLE" = gw ] || [ "$ROLE" = term ] || [ "$ROLE" = term2 ]; then
  if sudo -n nft list table inet n2sf_guard >/dev/null 2>&1; then
    cmp -s /etc/n2sf/guard.nft "$L/deploy/vm/common/guard.nft" 2>/dev/null || say "알림: /etc/n2sf/guard.nft 가 저장소 판(deploy/vm/common/guard.nft)과 다르다(바꾸지 않음. deploy/vm/common/install-host.sh 참고)"
  else
    say "알림: 차단 규칙 n2sf_guard 가 보이지 않는다(gw·term 은 켜져 있어야 한다. sudo systemctl enable --now n2sf-guard)"
  fi
fi
if [ "$ROLE" = gw ] && [ "$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo 0)" != 0 ]; then
  say "알림: gw 의 net.ipv4.ip_forward 가 0 이 아니다(deploy/vm/gw/90-n2sf.conf)"
fi

discard_deployment() {
  local folder="$1" size seal archive target
  size=$(sudo du -shl -- "$folder")
  say "삭제할 배포(폴더와 크기): $size"
  if [ "$ROLE" = gw ]; then
    seal="$folder/secure/sealed_audit"
    if sudo test -L "$folder/secure" || sudo test -L "$seal"; then die "판정 기록 경로가 링크다: $seal"; fi
    if sudo test -d "$seal"; then
      archive="$(dirname "$L")/n2sf-audit-archive"
      [ ! -L "$archive" ] || die "판정 기록 보관 위치가 링크다: $archive"
      (umask 077 && mkdir -p -- "$archive")
      target=$(mktemp -d "$archive/$(date -u +%Y%m%d-%H%M%S)-XXXXXX")
      sudo mv -T -- "$seal" "$target/sealed_audit"
      say "봉인 판정 기록 보관: $target/sealed_audit"
    fi
  fi
  sudo rm -rf --one-file-system -- "$folder"
}

if [ "$KEEP" = 0 ]; then rm -f "$B/images.tar.gz" "$B/models.tar" "$B/code.tar.gz" "$B/state.tar.gz"; fi
if [ "$old" = "$replacing" ]; then
  if [ -f "$previous/.n2sf-installed" ] && [ ! -f "$replacing/.n2sf-installed" ]; then
    say "마지막 정상 배포 유지: $previous"
    discard_deployment "$replacing"
  else
    if [ -d "$previous" ]; then discard_deployment "$previous"; fi
    mv -T -- "$replacing" "$previous"
    say "이전 배포 보관: $previous"
  fi
  old="$previous"
fi
mv -T -- "$L/.n2sf-installing" "$L/.n2sf-installed"
installing=0
rm -- "$journal"
say "설치 완료(서비스는 아직 켜지 않음). 다음: PC 에서 up"
