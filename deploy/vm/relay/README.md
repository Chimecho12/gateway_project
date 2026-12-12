# deploy/vm/relay — 중계 사업자 VM

| 항목 | 값 |
|---|---|
| VM | n2sf-relay(SSH 127.0.0.1:2234). CPU 1, 메모리 768MB(시작값, NFR-ENV-08. 첫 기동 뒤 실측해 조정) |
| 어댑터 | 1 NAT, 2 n2sf-ext(enp0s8), 3 n2sf-cloud(enp0s9) |
| 컨테이너 | 릴레이 A `relay` 10.20.1.20(relay_net) / 10.30.1.20(zone_c), 릴레이 B `relay_b` 10.20.1.21 / 10.30.1.21(같은 이미지, 운영 주체 라벨만 다름, FR-LAB-08). uid 10001, 읽기 전용 루트, 모든 능력 제거 |
| 파일 | `compose.override.yml`, `.env.example` |
| 받는 열쇠 | 없음(`state/relay` 는 공개 자료만, `state/obs` 는 빈 쓰기 폴더) |

차단 규칙(n2sf-guard)은 켜지 않는다. 컨테이너가 macvlan 에만 붙어 인터넷 경로가 없고, NAT 어댑터는 실험자의 SSH 접속에만 쓴다.

## 올리는 순서

```bash
cd ~/n2sf-lab
cp deploy/vm/relay/.env.example .env
# 관리 PC 에서 나눈 이 VM 의 상태만 받는다(deploy/README.md '이관 절차'): dist_state/relay/ → state/
sudo chown -R 10001:10001 state/obs                                  # 컨테이너(uid 10001)가 쓰는 폴더
bash deploy/vm/common/clock-sync.sh
docker compose build && docker compose up -d
```

새 판(열쇠·저장 형식 변경)으로 올릴 때는 옛 `state/` 를 고치지 않고 **새 상태 디렉터리로 다시 프로비저닝하고 모든 구성요소를 함께 전환한다**(deploy/README.md 의 이관 절차와 VM 별 열쇠 표).

## 확인 명령

```bash
docker compose config --quiet && echo "relay 정상"
docker compose config | grep parent                                   # enp0s8, enp0s9 두 줄
docker compose exec relay python3 -m lab.tools.ctl relay mode normal  # 실험자 콘솔(이 VM 안에서만, FR-OPS-06)
docker compose exec relay python3 -m lab.tools.ctl relay obs          # 최근 관측(본문 해시·바이트 수·기관 식별 필드 이름만)
docker compose exec relay_b python3 -m lab.tools.ctl relay mode drop  # 릴레이 B 도 같은 명령(그 컨테이너 안 8082)
ls state/obs                                                          # relay-a.jsonl relay-b.jsonl(예전 relay-lab-1.jsonl 은 relay-a 로 읽는다)
```

PC 에서 관측 기록을 관리망 control 로 올린다(경계 VM 과 외부 VM 사이에 새 경로를 만들지 않는다):

```bash
python -m lab.tools.collect_observations --mode vm --ssh relay=2234 --ssh node=2235 --control http://192.168.60.10:8087
```
