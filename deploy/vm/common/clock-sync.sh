#!/usr/bin/env bash
# 고친 곳 3: VM 다섯 대의 시계를 맞춘다. 확인서 유효시간이 짧아 2분만 어긋나도 정상 요청이 N-EXP 로 막힌다.
# gw·term 은 인터넷이 막혀 있으므로 잠깐 차단 규칙을 끄고 동기화한 뒤 다시 켠다. 자리를 비울 때는 상태 저장 대신 끈다.
set -euo pipefail
guard_on=0
if systemctl is-active --quiet n2sf-guard; then guard_on=1; sudo systemctl stop n2sf-guard; fi
sudo timedatectl set-ntp false
sudo timedatectl set-ntp true
for _ in $(seq 1 20); do timedatectl show -p NTPSynchronized --value | grep -q yes && break; sleep 1; done
timedatectl show -p NTPSynchronized --value
if [ "$guard_on" = 1 ]; then sudo systemctl start n2sf-guard; fi
date -u +%Y-%m-%dT%H:%M:%SZ
