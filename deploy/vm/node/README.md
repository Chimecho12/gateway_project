# deploy/vm/node — 외부 AI 노드 VM

| 항목 | 값 |
|---|---|
| VM | n2sf-node(SSH 127.0.0.1:2235). CPU 1, 메모리 1024MB(gpt2 를 쓰면 2048MB, Gemma 3 270M-it 를 쓰면 3072MB) |
| 어댑터 | 1 NAT, 2 n2sf-cloud(enp0s8) |
| 컨테이너 | node 10.30.1.30(zone_c). uid 10001, 읽기 전용 루트, 모든 능력 제거 |
| 파일 | `compose.override.yml`, `.env.example`, 선택 `../../compose.gpt2.yml`(그 뒤에 `../../compose.gemma3.yml`) |
| 받는 열쇠 | `node/ohttp_private.json`(OHTTP 개인키), `node/evidence_signing.json`(응답 증거 서명) |

## 올리는 순서

```bash
cd ~/n2sf-lab
cp deploy/vm/node/.env.example .env
# 관리 PC 에서 나눈 이 VM 의 상태만 받는다(deploy/README.md '이관 절차'): dist_state/node/ → state/
sudo chown -R 10001:10001 state/obs state/runtime                    # 컨테이너(uid 10001)가 쓰는 폴더
bash deploy/vm/common/clock-sync.sh
docker compose build && docker compose up -d
```

새 판(열쇠·저장 형식 변경)으로 올릴 때는 옛 `state/` 를 고치지 않고 **새 상태 디렉터리로 다시 프로비저닝하고 모든 구성요소를 함께 전환한다**(deploy/README.md 의 이관 절차와 VM 별 열쇠 표).

공개 소형 언어 모델(gpt2)로 돌릴 때(선택, FR-LAB-07):

```bash
# 인터넷이 되는 원본 VM 또는 PC 에서 고정 리비전 가중치를 받는다(해시가 다르면 지운다)
python -m backend.node.serving.fetch gpt2 --out lab/models/hf/gpt2
python -m backend.node.serving.fetch distilgpt2 --out lab/models/hf/distilgpt2   # R01 용 승인되지 않은 모델
docker build -f Dockerfile.node -t n2sf-node:local .
# .env 의 COMPOSE_FILE 에 :deploy/compose.gpt2.yml 을 더하고 다시 켠다
docker compose up -d node
# 관리 PC 에서 gpt2 해시를 승인 목록에 넣은 정책 판: control 초안(관리자 A) → 승인(관리자 B) → 관리 PC 서명 → gw 의 운영 중 정책 폴더
# (정책 묶음 열쇠는 관리 PC 에만. 관리자 토큰은 N2SF_TOKEN_ADMIN_AUTHOR·N2SF_TOKEN_ADMIN, control 주소는 N2SF_CONTROL_URL)
# apply 는 한 사람이 두 토큰을 쓰는 시험용 자동 2인 승인이라 N2SF_LAB_ONLY=1 일 때만 돈다. 운영은 propose → 대시보드 승인 → sign <초안 번호>
N2SF_LAB_ONLY=1 python -m lab.tools.policy apply gpt2 --state state --live <gw 로 보낼 policy_live 폴더>
```

Gemma 3 270M-it 로 돌릴 때(선택): PC 도구로는 설정 `model` 을 `gemma3` 로 두고 `vm-prepare`(node 3072MB) → `build` → `push` → `model gemma3` 이다(`docs/live_demo/GUIDE.md` 9장). 손으로 할 때는 위 gpt2 순서에서 `fetch gemma3 --out lab/models/hf/gemma-3-270m-it`(Hugging Face 약관 동의 계정의 Read 토큰 필요. 토큰은 PC 에만 두고 VM 에는 보내지 않는다), `COMPOSE_FILE` 에 `:deploy/compose.gpt2.yml:deploy/compose.gemma3.yml`, `policy apply gemma3` 로 바꾼다. 가중치 재배포는 Gemma Terms of Use 를 따르며 묶음은 팀 내부 VM 으로만 보낸다.

## 확인 명령

```bash
docker compose config --quiet && echo "node 정상"
docker compose config | grep parent                                     # enp0s8 한 줄
docker compose exec node python3 -m lab.tools.ctl node state            # mode normal, 확인서 없는 요청 꺼짐
docker compose exec node python3 -m lab.tools.ctl modes                 # 훅 목록
docker compose exec node python3 -m lab.tools.healthcheck 8083 && echo "node 건강"
```

훅 전환(R01~R04)은 이 VM 의 SSH 세션에서만 한다. 경계 VM·대시보드에는 바꾸는 API 가 없다.
