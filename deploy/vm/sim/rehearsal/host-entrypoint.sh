#!/usr/bin/env bash
# 리허설 모의 "VM 호스트" 시작 스크립트(특권 컨테이너 안, 모의 전용). 실제 VM 에는 쓰지 않는다.
# 실제 VM 이 부팅 때 하는 일을 같은 순서로 흉내 낸다:
#   내부망 어댑터(enp0s8~10) 주소 없이 켜기·무차별 모드(netplan 60-n2sf.yaml, n2sf-promisc.service)
#   gw: IP 포워딩 끄기(90-n2sf.conf, daemon.json)  →  dockerd  →  옛 실습 자리표시(처음 한 번)
#   gw·term: 차단 규칙 n2sf_guard(n2sf-guard.service)  →  sshd(주 프로세스)
set -euo pipefail
ROLE="${N2SF_SIM_ROLE:?N2SF_SIM_ROLE 이 필요하다(gw|term|relay|node)}"
log() { echo "[모의 호스트 $(hostname)] $*"; }

# cgroup v2 에서 안쪽 dockerd 가 하위 cgroup 을 만들 수 있게 한다(docker:dind 와 같은 방법)
if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
  mkdir -p /sys/fs/cgroup/init
  xargs -rn1 < /sys/fs/cgroup/cgroup.procs > /sys/fs/cgroup/init/cgroup.procs 2>/dev/null || :
  sed -e 's/ / +/g' -e 's/^/+/' < /sys/fs/cgroup/cgroup.controllers > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || :
fi

# 내부망 어댑터: 운영체제 주소 없음, 무차별 모드(실제 VM 과 같게. 모의 망이 준 주소는 지운다)
for n in enp0s8 enp0s9 enp0s10; do
  if ip link show "$n" >/dev/null 2>&1; then
    ip -4 addr flush dev "$n"
    ip -6 addr flush dev "$n" scope global 2>/dev/null || :
    ip link set "$n" up promisc on
  fi
done

if [ "$ROLE" = gw ]; then
  sysctl -qw net.ipv4.ip_forward=0
  sysctl -qw net.ipv6.conf.all.forwarding=0 2>/dev/null || :
  install -d -m 755 /etc/docker
  install -m 644 /opt/n2sf-sim/gw-daemon.json /etc/docker/daemon.json
fi

log "dockerd 시작"
dockerd > /var/log/dockerd.log 2>&1 &
for _ in $(seq 1 90); do docker info >/dev/null 2>&1 && break; sleep 1; done
docker info >/dev/null 2>&1 || { log "dockerd 가 뜨지 않았다"; tail -20 /var/log/dockerd.log; exit 1; }

if [ ! -e /var/lib/n2sf-sim/oldlab.done ]; then
  /opt/n2sf-sim/make-oldlab.sh "$ROLE" "${N2SF_SIM_VM:-$ROLE}"
  install -d /var/lib/n2sf-sim && touch /var/lib/n2sf-sim/oldlab.done
fi

if [ "$ROLE" = gw ] || [ "$ROLE" = term ]; then
  nft -f /etc/n2sf/guard.nft
  log "차단 규칙 n2sf_guard 적용(gw·term)"
fi

ssh-keygen -A >/dev/null
install -d -m 700 -o n2sflab -g n2sflab /home/n2sflab/.ssh
install -m 600 -o n2sflab -g n2sflab /run/n2sf-sim/authorized_keys /home/n2sflab/.ssh/authorized_keys
install -d -m 755 /run/sshd
log "준비 끝(역할 $ROLE)"
exec /usr/sbin/sshd -D -e
