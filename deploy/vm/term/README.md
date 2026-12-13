# deploy/vm/term — 업무 단말 VM(term-1, term-2)

| 항목 | 값 |
|---|---|
| VM | n2sf-term1(SSH 127.0.0.1:2232), n2sf-term2(2233). CPU 1, 메모리 1024MB |
| 어댑터 | 1 NAT, 2 n2sf-pub(enp0s8) |
| 컨테이너 | terminal 10.10.1.21(term-1) / 10.10.1.22(term-2). uid 10001, 읽기 전용 루트, 모든 능력 제거 |
| 받는 열쇠 | `terminal/keys/user-001.json`(단말 OHTTP 클라이언트 열쇠) 하나. 발급자·정책 열쇠는 받지 않는다 |
| 파일 | `compose.override.yml`, `.env.example`, 공통 `../common/guard.nft` |

## 올리는 순서

```bash
cd ~/n2sf-lab
cp deploy/vm/term/.env.example .env            # term-2 는 N2SF_TERM_ADDR=10.10.1.22
sudo systemctl enable --now n2sf-guard         # gw·term 만 켠다
# 관리 PC 에서 나눈 이 VM 의 상태만 받는다(deploy/README.md '이관 절차'): dist_state/term/ → state/ (state/issuer 는 오지 않는다, R2-H1)
bash deploy/vm/common/clock-sync.sh
docker compose build && docker compose up -d
```

새 판(열쇠·저장 형식 변경)으로 올릴 때는 옛 `state/` 를 고치지 않고 **새 상태 디렉터리로 다시 프로비저닝하고 모든 구성요소를 함께 전환한다**(deploy/README.md 의 이관 절차와 VM 별 열쇠 표).

## 확인 명령

```bash
docker compose config --quiet && echo "term 정상"
docker compose config | grep parent                       # enp0s8 한 줄
docker compose ps --format '{{.Service}} {{.State}}'      # terminal running 만
docker compose exec terminal python3 -m lab.tools.netcheck     # 마지막 줄 "결과: 격리 정상"
docker compose exec -T terminal python3 - 10.10.1.10:8080 10.10.1.11:8080 10.20.1.10 10.20.1.20 10.30.1.30 192.168.60.10 < deploy/vm/common/probe.py
# 10.10.1.10(core)·10.10.1.11(keycloak, gw 에서 --profile iam 일 때)만 닿음, 나머지는 막힘(192.168.60.10 control 은 관리망 전용, E07)
```

## 토큰(R2-H1)

이 VM 에는 시험 발급자 비밀 JWK 가 없다. 토큰은 단말 밖에서 받아 실행 때만 넘긴다.

```bash
# 호스트 PC(provision 을 돌린 곳, state/issuer 가 있는 곳)에서 짧은 수명 토큰을 만든다
python -m lab.tools.token --role user --ttl 900            # 한 줄 출력
# 단말 VM 에서는 셸 변수로만 받아(화면에 찍지 않음) 이름으로 넘긴다. 명령줄 인자·파일·셸 기록에 값을 두지 않는다
read -rs N2SF_TOKEN && export N2SF_TOKEN
docker compose exec -T -e N2SF_TOKEN terminal python3 -m lab.terminal.run A01
unset N2SF_TOKEN
```

Keycloak을 쓰면 단말 사용자가 받은 토큰을 같은 `N2SF_TOKEN`으로 넘긴다. core는 `n2sf_tid`와 이 단말이 보낸 ID를 대조한다. 어느 쪽이 없거나 다르면 B-AUT다.
토큰이 없으면 단말 클라이언트는 "토큰 없음" 으로 끝난다(종료 코드 2).

이미지는 읽기 전용 루트이고 deploy/ 가 들어 있지 않으므로 probe.py 는 위처럼 표준 입력으로 넘긴다(`python3 -`). 인자는 `주소[:포트]`, 포트를 빼면 9.
