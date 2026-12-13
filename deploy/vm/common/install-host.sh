#!/usr/bin/env bash
# 원본 VM(복제 전)에서 한 번 실행한다. 차단 규칙·무차별 모드 서비스·netplan 을 넣고, 차단 규칙은 켜지 않는다.
# 켜는 것은 VM 별 README 의 순서(gw·term 만 n2sf-guard 켜기)를 따른다.
set -euo pipefail
cd "$(dirname "$0")"
sudo systemctl disable --now nftables 2>/dev/null || true
sudo install -d -m 755 /etc/n2sf
sudo install -m 644 guard.nft /etc/n2sf/guard.nft
sudo install -m 644 n2sf-guard.service /etc/systemd/system/n2sf-guard.service
sudo install -m 644 n2sf-promisc.service /etc/systemd/system/n2sf-promisc.service
sudo install -m 600 60-n2sf.yaml /etc/netplan/60-n2sf.yaml
sudo netplan generate && echo "netplan 정상"
sudo systemctl daemon-reload
sudo systemctl enable n2sf-promisc
sudo nft -c -f /etc/n2sf/guard.nft && echo "차단 규칙 문법 정상"
