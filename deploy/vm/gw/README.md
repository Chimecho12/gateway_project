# deploy/vm/gw — 경계 VM

| 항목 | 값 |
|---|---|
| VM | n2sf-gw, CPU 1개(고친 곳 2), 메모리 4096MB |
| 어댑터 | 1 NAT(SSH 127.0.0.1:2231), 2 n2sf-pub(enp0s8), 3 n2sf-ext(enp0s9), 4 host-only n2sf-mgmt(enp0s10) |
| 컨테이너 | gateway_core 10.10.1.10 / zone_b, gateway_egress 10.20.1.10 / zone_b, keycloak 10.10.1.11 / zone_b(--profile iam), control 192.168.60.10 / zone_b, dlp·node_int·pathmon zone_b 만. 앱 컨테이너는 uid 10001, 읽기 전용 루트, 모든 능력 제거, no-new-privileges |
| 받는 열쇠 | deploy/README.md 'VM 별로 받는 열쇠' 의 gw 줄(15개). 정책 묶음 서명 열쇠(`admin/`)와 시험 발급자 열쇠(`issuer/`)는 받지 않는다 |
| 파일 | `compose.override.yml`, `.env.example`, `90-n2sf.conf`(sysctl), `daemon.json`(Docker ip-forward 끔), 공통 `../common/guard.nft` |

## 올리는 순서

```bash
cd ~/n2sf-lab
cp deploy/vm/gw/.env.example .env
sudo install -m 644 deploy/vm/gw/daemon.json /etc/docker/daemon.json     # 이미 있으면 "ip-forward": false 만 더한다
sudo install -m 644 deploy/vm/gw/90-n2sf.conf /etc/sysctl.d/90-n2sf.conf
sudo sysctl --system >/dev/null && sudo systemctl restart docker
sudo systemctl enable --now n2sf-guard                                    # gw·term 만
# 관리 PC 에서 나눈 이 VM 의 상태만 받는다(deploy/README.md '이관 절차'): dist_state/gw/ → state/
sudo mkdir -p secure/sealed_audit
sudo chown -R 10001:10001 state/policy_status state/control_data state/runtime secure/sealed_audit
bash deploy/vm/common/clock-sync.sh                                       # 고친 곳 3
docker compose build && docker compose up -d                              # Keycloak 도 쓰면: docker compose --profile iam up -d
```

새 판(열쇠·저장 형식 변경)으로 올릴 때는 옛 `state/` 를 고치지 않고 **새 상태 디렉터리로 다시 프로비저닝하고 모든 구성요소를 함께 전환한다**(deploy/README.md 의 이관 절차와 VM 별 열쇠 표). 정책 판은 control(이 VM, 관리망 192.168.60.10:8087)에서 초안을 만들고 작성자와 다른 관리자가 승인한 뒤, 관리 PC 에서 승인된 초안만 서명해 이 VM 의 `state/policy_live/` 로 보낸다(`n2sf.ps1 policy-sign <초안 번호>`, 손으로는 `python -m lab.tools.policy sign <초안 번호> --state <관리 PC 상태> --live <보낼 폴더>`). 발행 번호가 낮거나 같은 묶음, 승인서가 맞지 않는 묶음, 해시 사슬이 끊긴 상태 파일은 거부되고(Rejected) 이전 판을 그대로 쓴다(R2-M4, NFR-AVL-03).

Keycloak(`--profile iam`): 렐름 파일의 lab 계정 비밀번호는 `${N2SF_KC_PW_*}` 자리표시자이고, provision 이 무작위로 만든 `state/iam/keycloak.env` 가 가져오기 때 주입한다. 이 파일이 없거나 값이 16자보다 짧으면 Keycloak 이 기동을 거부한다(종료 코드 64). 관리 콘솔 계정은 만들지 않는다.

## 확인 명령

```bash
docker compose config --quiet && echo "gw 정상"
docker compose config | grep parent            # enp0s8, enp0s9, enp0s10 세 줄
sysctl net.ipv4.ip_forward                     # = 0
ip -br addr show enp0s8; ip -br addr show enp0s9; ip -br addr show enp0s10   # UP, 주소 없음
sudo nft list table inet n2sf_guard | head -4
docker compose ps --format '{{.Service}} {{.State}}'   # core egress dlp node_int pathmon control (keycloak)
curl -s http://192.168.60.10:8087/healthz      # PC(192.168.60.1)에서. 업무망·외부망에서는 닿지 않아야 한다(E07)
```

`IPv4 forwarding is disabled. Networking will not work.` 경고는 포워딩을 일부러 껐기 때문에 나오는 정상 경고다.
gw 를 끌 때는 "서비스 내리기 → 저장소 닫기 → 끄기", 켤 때는 "저장소 열기 → 서비스 켜기" 순서를 지킨다.

`guard.nft` 는 기본 차단이다(R1-L8): forward·input·output 세 사슬이 모두 `policy drop` 이고, 허용은 이름을 적은 것(zone_b 브리지 `n2sf-zb` 안의 넘기기, NAT 어댑터 `enp0s3` 의 SSH·DHCP, 이미 맺은 연결)뿐이다. 어댑터를 더하거나 이름이 바뀌어도 새 NIC 은 어떤 허용 규칙에도 걸리지 않으므로 그 NIC 의 넘기기·들어오기·나가기는 기본 차단(policy drop)에 걸린다. 새 NIC 으로 무언가를 열어야 할 때만 허용 줄을 더한다. 모의 확인: `bash scripts/multivm_sim.sh` 가 같은 NIC 이름의 gw 호스트 모의에 이 파일을 적용하고 새 NIC(enp0s16)까지 막힘을 probe 로 본다.

판정 기록과 내부 확인서는 기본 `./secure/sealed_audit`에 봉인한다. 같은 호스트에서 봉인 열쇠에도 접근할 수 있으면 복호할 수 있다. 운영에서는 암호화된 볼륨을 열고 `S_STORE`로 지정한다. 기존 감사 저장소를 계속 읽으려면 기존 열쇠와 함께 기존 경로를 명시한다.
