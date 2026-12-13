#!/usr/bin/env bash
# 리허설 모의 전용: "옛 실습이 깔린 VM" 을 흉내 낸다(다중 VM 가이드 Phase 4·6 이 끝난 상태의 자리표시).
# 옛 ~/n2sf-lab(옛 compose·VM 덮어쓰기·.env·state 자리표시)을 만들고 옛 서비스 컨테이너를 같은 macvlan 주소로 켜 둔다.
# gw 는 옛 gocryptfs 저장소 자리(secure/s_cipher 를 secure/s_plain 에 묶어 '열린 저장소' 로 보이게)까지 만든다.
# install-bundle.sh 의 "옛 서비스 내리기 → 저장소 닫기 → 옛 폴더 보관" 경로를 시험하려는 것이다.
# 옛 이미지는 내려받지 않고 busybox-static 하나로 만든다(n2sf-oldlab:local). 비밀값은 없다(자리표시 글자만).
# 사용(host-entrypoint.sh 가 처음 켤 때 한 번): make-oldlab.sh <역할 gw|term|relay|node> <VM 이름 gw|term1|term2|relay|node>
set -euo pipefail
ROLE="$1"
VM="$2"
U=n2sflab
L=/home/$U/n2sf-lab
as_user() { sudo -u "$U" -H bash -c "$1"; }

root=$(mktemp -d)
mkdir -p "$root/bin"
cp /bin/busybox "$root/bin/busybox"
# PID 1 은 SIGTERM 을 기본으로 무시하므로 받으면 끝나게 한다(옛 실습 서비스처럼 compose down 이 바로 끝나도록)
tar -C "$root" -c . | docker import -c 'CMD ["/bin/busybox", "sh", "-c", "trap exit TERM; while :; do /bin/busybox sleep 1; done"]' - n2sf-oldlab:local >/dev/null
rm -rf "$root"

case "$VM" in
  gw) svcs="gateway_core gateway_egress node_int"; dirs="core egress node_int"; over=gw ;;
  term1) svcs="terminal"; dirs="terminal"; over=term-1 ;;
  term2) svcs="terminal"; dirs="terminal"; over=term-2 ;;
  relay) svcs="relay"; dirs="relay"; over=relay ;;
  node) svcs="node"; dirs="node"; over=node ;;
  *) echo "알 수 없는 VM: $VM" >&2; exit 2 ;;
esac

as_user "mkdir -p '$L/vm' && cd '$L' && for d in $dirs; do mkdir -p state/\$d && echo '옛 실습 상태 자리표시(모의)' > state/\$d/placeholder.txt; done"
cat > "$L/docker-compose.yml" <<'EOF'
# 옛 단일 VM 실습 자리표시(리허설 모의 전용). 서비스 이름·망 이름만 옛 실습과 같다.
x-old: &old
  image: n2sf-oldlab:local
  labels: {n2sf.sim.oldlab: "1"}
services:
  terminal: {<<: *old, networks: [zone_a]}
  gateway_core: {<<: *old, networks: [zone_a, zone_b]}
  gateway_egress: {<<: *old, networks: [zone_b, relay_net]}
  node_int: {<<: *old, networks: [zone_b]}
  relay: {<<: *old, networks: [relay_net, zone_c]}
  node: {<<: *old, networks: [zone_c]}
networks:
  zone_a: {internal: true}
  zone_b: {internal: true}
  relay_net: {internal: true}
  zone_c: {internal: true}
EOF
case "$over" in
  gw) cat > "$L/vm/gw.yml" <<'EOF'
networks:
  zone_a: !override {driver: macvlan, driver_opts: {parent: enp0s8}, ipam: {config: [{subnet: 10.10.1.0/24, gateway: 10.10.1.1}]}}
  relay_net: !override {driver: macvlan, driver_opts: {parent: enp0s9}, ipam: {config: [{subnet: 10.20.1.0/24, gateway: 10.20.1.1}]}}
services:
  gateway_core: {networks: !override {zone_a: {ipv4_address: 10.10.1.10}, zone_b: {}}}
  gateway_egress: {networks: !override {zone_b: {}, relay_net: {ipv4_address: 10.20.1.10}}}
EOF
  ;;
  term-1|term-2)
    addr=10.10.1.21; [ "$over" = term-2 ] && addr=10.10.1.22
    cat > "$L/vm/$over.yml" <<EOF
networks:
  zone_a: !override {driver: macvlan, driver_opts: {parent: enp0s8}, ipam: {config: [{subnet: 10.10.1.0/24, gateway: 10.10.1.1}]}}
services:
  terminal: {networks: !override {zone_a: {ipv4_address: $addr}}}
EOF
  ;;
  relay) cat > "$L/vm/relay.yml" <<'EOF'
networks:
  relay_net: !override {driver: macvlan, driver_opts: {parent: enp0s8}, ipam: {config: [{subnet: 10.20.1.0/24, gateway: 10.20.1.1}]}}
  zone_c: !override {driver: macvlan, driver_opts: {parent: enp0s9}, ipam: {config: [{subnet: 10.30.1.0/24, gateway: 10.30.1.1}]}}
services:
  relay: {networks: !override {relay_net: {ipv4_address: 10.20.1.20}, zone_c: {ipv4_address: 10.30.1.20}}}
EOF
  ;;
  node) cat > "$L/vm/node.yml" <<'EOF'
networks:
  zone_c: !override {driver: macvlan, driver_opts: {parent: enp0s8}, ipam: {config: [{subnet: 10.30.1.0/24, gateway: 10.30.1.1}]}}
services:
  node: {networks: !override {zone_c: {ipv4_address: 10.30.1.30}}}
EOF
  ;;
esac
echo "COMPOSE_FILE=docker-compose.yml:vm/$over.yml" > "$L/.env"
chown -R "$U:$U" "$L"

if [ "$ROLE" = gw ]; then
  # 옛 gocryptfs 저장소 자리: 암호문 폴더를 평문 자리에 묶어 'mountpoint secure/s_plain' 이 참이 되게 한다
  as_user "mkdir -p '$L/secure/s_cipher' '$L/secure/s_plain' '$L/secure/keys' && echo '옛 판정 기록 자리표시(모의)' > '$L/secure/s_cipher/audit.placeholder' && echo sim-placeholder-not-a-key > '$L/secure/keys/s_grade.key' && chmod 600 '$L/secure/keys/s_grade.key'"
  mount --bind "$L/secure/s_cipher" "$L/secure/s_plain"
fi

as_user "cd '$L' && docker compose up -d --no-deps $svcs >/dev/null 2>&1"
echo "[모의 호스트] 옛 실습 자리표시 준비: $L ($svcs 켜짐)"
