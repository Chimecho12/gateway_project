# deploy/single-vm — 단일 VM(기존 22건 회귀 환경 + 추가 컨테이너)

한 VM 안의 Docker 네트워크로 영역을 나눈다. 저장소 루트의 `docker-compose.yml` 이 이 환경 자체이고, 이번 단계에서 다음이 더해졌다.

| 서비스 | 포트 | 망 | 하는 일 |
|---|---|---|---|
| pathmon | 8086 | zone_b(경계 내부) | 텔레메트리 수집·구간 집계·PC01/PC02 관제 |
| control | 8087 | zone_b + mgmt(호스트 127.0.0.1:8087) | 정책 보기, 정지·재개(관리자 승인과 재개 전용 서명), 판정 기록·관제 중계, 시험 관측 |
| keycloak | 8080(컨테이너 안) | zone_a + zone_b | ICAM 모사. `--profile iam` 일 때만 |
| (볼륨) `state/policy_live` | | core·egress·pathmon·control 읽기 전용 | 서명된 실험 정책 묶음 |
| (볼륨) `state/policy_status` | | core·pathmon·control 쓰기 | 정지·재개 상태. core가 PC02 정지를 기록한다 |
| (볼륨) `state/obs` | | relay·node 쓰기 | 시험 관측 기록(실제 운영에서는 볼 수 없음) |

## 올리는 순서

```bash
cd ~/n2sf-lab
cp deploy/single-vm/.env.example .env
python3 -m lab.tools.provision --datasets lab/datasets --out state   # 새로 시작할 때만(state/ 를 비운 뒤)
sudo install -d -o 10001 -g 10001 secure/sealed_audit
sudo chown -R 10001:10001 state/policy_status state/runtime state/obs state/control_data
docker compose up -d --build                                          # Keycloak 도: docker compose --profile iam up -d --build
bash scripts/suite.sh docker                                          # 마지막 줄: 합계: 22 일치, 0 불일치
```

공격·관제 시나리오(R01~R04, PC01, PC02)는 `.env` 의 `COMPOSE_FILE` 에 `deploy/single-vm/compose.override.yml` 을 더하고 다시 켠 뒤 호스트에서 돌린다.

```bash
docker compose up -d
bash scripts/attacks.sh docker        # 마지막 줄: 합계: 15 일치, 0 불일치
python3 -m lab.tools.collect_observations --mode local --obs-dir state/obs --control http://127.0.0.1:8087
```

## 확인 명령

```bash
docker compose config --quiet && echo "single-vm 정상"
docker compose --profile iam config --services        # keycloak 포함 10개
docker compose ps --format '{{.Service}} {{.State}}'
curl -s http://127.0.0.1:8087/healthz
ADMIN=$(python3 -m lab.tools.token --role admin)   # 호스트(관리 쪽)에서 발급. Keycloak 이면 lab-admin 토큰
curl -s -H "authorization: Bearer $ADMIN" http://127.0.0.1:8087/v1/pathmon/ohttp   # kem 0x0020, kdf 0x0001, aead 0x0001
curl -s -o /dev/null -w '%{http_code}
' http://127.0.0.1:8087/v1/policy          # 토큰 없으면 401
```

Keycloak 로 바꿀 때는 `.env` 의 `N2SF_OIDC_*` 주석을 풀고 core 를 다시 켠다. 시험 계정(lab-user, lab-admin)과 시험용 비밀번호는 `config/iam/n2sf-realm.json` 에만 있다.
