# n2sf-lab: N2SF 모델 2 축소판 실습 묶음(요구사항 정의서 v2.0)

"공공기관이 생성형 AI를 안전하게 쓰는 환경(N2SF 모델 2)"의 축소판을 PC 한 대, 단일 VM, 또는 VM 네 대(gw, term, relay, node)에 띄우고 다음을 실험하는 묶음이다.

- 등급(C/S/O) 통제: 게이트웨이 core 의 고정 단계와 내용 판정 서비스(dlp-svc), 판정 기록과 판정 코드 사전
- 기관 밖 구간의 경로: OHTTP(RFC 9458) 캡슐과 릴레이 A·B(②③, 주·예비 전환은 2인 승인·서명), 별도 실험 정책의 평문 비교(①)
- 처리 검증: 내부 확인서와 노드 처리 증거 대조(경로 ③), 반입 공격(R01~R04)과 자동 정지·승인 재개
- 관리·관제 화면: 관리 대시보드(판정 기록, 정책)와 경로 관제 대시보드(흐름도, 요청 추적, OHTTP 상태, 위험·통제, 시험 관측)
- 하이브리드 AI 게이트웨이(SDPN): 등급과 단말 신뢰도로 외부 → 내부 → Restrict → 격리를 단계별 집행하고 외부 응답 위협(R-THR)을 같은 신뢰도에 반영. 관제 화면 http://127.0.0.1:8087/sdpn/, 실행은 `docs/hybrid_gateway.md`, 데스크톱 앱(환경 점검 → 자동 구동 → 대시보드)은 `desktop/sdpn-console/`

따라 하는 순서는 함께 제공되는 가이드와 `commands.txt`, 발표 시연은 `docs/demo_runbook.md` 에 있다.

## 폴더

```
n2sf-lab/
  commands.txt            가이드의 모든 명령어(Phase 순)
  docker-compose.yml      영역 4개 + 관리망과 컨테이너 9개(dlp, pathmon, control 포함), 선택 keycloak(--profile iam)
  Dockerfile              공통 이미지(서비스), Dockerfile.node 노드 VM 이미지(공개 소형 언어 모델 서빙, 선택)
  requirements*.txt       기본 의존성(고정 판), dlp-svc 선택 엔진(Presidio), 노드 서빙 선택 엔진(transformers·torch),
                          관리 화면 브라우저 시험 전용(Playwright, requirements-browser.txt)
  backend/                핵심 로직(서비스와 무관하게 재사용 가능). 폴더마다 README(실행·설정·계약)
    common/               등급, 정규화·해시, 서명, 기관 HMAC 참조값, 데이터 계약(JSON Schema), 판정 코드 사전,
                          정책 묶음, 텔레메트리 이벤트, OIDC 검증, 시험 관측 기록, 화면 정적 파일 제공(webui)
    catalog/              서명된 템플릿·슬롯 타입
    gateway/              core(고정 단계 파이프라인, 확인서, 반입 판정, 판정 기록)와 egress(TransportGuard)
    dlp/                  내용 판정 서비스(dlp-svc): 등급 결합, 정적 근거 기준집, 위험 요청, 범위표
    node/                 노드 사전 확인, 처리 증거 v1, 모델 파일 해시, 공격 훅(R01~R04), serving/
    pathmon/              경로 관제(8086): 이벤트 수집, 구간 집계, 요청 추적, OHTTP 상태, PC01~PC09 규칙 상태
    control/              관리 제어(8087): 정책 보기, 정지·재개 승인(작성자≠승인자, 재개 전용 키 서명), 시험 관측 보관
    ohttp/                OHTTP 캡슐, Binary HTTP(RFC 9292)
  frontend/               화면(React + TypeScript + Vite, npm 프로젝트 하나)
    shared/               디자인 토큰, 등급 표지, 판정 코드 배지, 흐름도·표 부품, 실험 정책·시험 관측 배너, 생성 타입
    admin/                관리 대시보드(관리망 전용): 판정 기록, 정책 초안·승인, 증적 내보내기, 조작 기록, 단말 상태 목록. 사용자·역할은 12/7 뒤
    pathctl/              경로 관제 대시보드: 흐름도, 요청 추적, OHTTP 상태, 위험·통제, 시험 관측
  config/                 dlp-svc 범위표, 정책 묶음 원본, Keycloak realm
  lab/                    실습 환경
    services/             영역별 서비스 진입점(core 8080·단말 mTLS 8088, egress 8081, relay A 8082·B 8091, node 8083, node_int 8084,
                          dlp 8085, pathmon 8086, control 8087, 업무망 에이전트 수신 8089). README 에 포트·영역·relay 계약
    terminal/             업무 단말 도구(시나리오 실행, 직접 질문, 기록 보기, 반입 공격·경로 관제 시나리오)
    agent/                모의 단말 에이전트(UEM 모사, osquery 결과 형식): 단말 인증서로 업무망 에이전트 수신에 상태 보고(10초 주기)
    tools/                프로비저닝, 시험 발급자(issuer)·호스트 토큰 발급(token), 실험자 콘솔(ctl), 실험 정책 판 적용(policy), 시험 관측 수집기
    models/, datasets/    모의 모델 가중치 역할 파일, 합성 시험 자료와 등급 등록부
  testkit/                자동 시험(pytest), 시험용 클라이언트, 지연 측정, observation/(O01·O01+·FR-TST-05 축소판)
  scripts/                Docker 없이 띄우기·내리기, 22건 회귀(suite.sh), 반입 공격·경로 관제(attacks.sh),
                          경로 비교표(path_table.sh), 관측 실험(observe.sh), 화면용 판정 코드 생성(gen_ui_codes.py)
  deploy/                 단일 VM·다중 VM(gw, term, relay, node)·VirtualBox 배포물과 정적 검사
  docs/                   설계 문서, 경로 비교표, 판 고정·라이선스, 시연 절차서, observation/(판정 기준과 실험 결과)
```

## 빠른 확인(Docker 없이)

```bash
pip install -r requirements.txt
python -m pytest -q
bash scripts/local_up.sh && bash scripts/suite.sh local; bash scripts/local_down.sh     # 마지막 줄: 합계: 22 일치, 0 불일치
```

종전 정책 상태를 이어 쓰려면 `bash scripts/local_down.sh`로 서비스를 끈 뒤 `state/policy_live/policy_status.json`을 `state/policy_status/`로 옮기고 다시 띄운다. 재개 검증 키와 `.run/runtime/`의 표식도 함께 보존한다.

재기동 시 직전 종료의 봉인 저장소 잠금에 관한 안내가 보이면 `bash scripts/local_down.sh`로 서비스를 내리고 몇 초 뒤 `bash scripts/local_up.sh`를 다시 실행한다.

반입 공격·경로 관제(R01~R04, PC01, PC02), 경로 ②/③ 비교표, 관측 실험:

```bash
bash scripts/local_up.sh && bash scripts/attacks.sh local && bash scripts/path_table.sh local && bash scripts/observe.sh local; bash scripts/local_down.sh
```

화면(Node 22.12 이상):

```bash
cd frontend && npm ci && npm run typecheck && npm test && npm run build && cd ..
bash scripts/local_up.sh
python -m lab.tools.token --role admin --ttl 3600   # 관리자 토큰(호스트의 state/issuer 시험 열쇠로 서명)
# 관리 대시보드 http://127.0.0.1:8087/ui/admin/  경로 관제 http://127.0.0.1:8087/ui/pathctl/
```

VM 환경의 화면 주소, 시연 순서, 관리자 토큰 두 개로 승인하는 법은 `docs/demo_runbook.md` 에 있다.
실제 VirtualBox VM 5대(또는 PC 한 대의 리허설 모의)에 올려 실시간 시연을 처음부터 끝까지 미리 해 보는 단계별 가이드는 `docs/live_demo/GUIDE.md`(붙여 넣을 명령은 `docs/live_demo/COMMANDS.txt`)에 있다.

### 시험 토큰과 단말(R2-H1)

단말(lab/terminal, terminal 컨테이너, 단말 VM)은 발급자 비밀 JWK 를 갖지 않는다. 토큰은 단말 밖(호스트·관리 쪽)에서 발급하고 실행 때만 넘긴다.

- 발급: `python -m lab.tools.token --role user|experimenter|admin|admin-author` (provision 이 호스트의 state/issuer 에 만든 시험 열쇠로 서명, 기본 15분).
- 단말 클라이언트는 `N2SF_TOKEN`(실험자 `N2SF_TOKEN_EXPERIMENTER`, 관리자 `N2SF_TOKEN_ADMIN`) 또는 `N2SF_TOKEN_FILE`(마운트한 토큰 JSON)만 읽고, 없으면 `토큰 없음` 으로 끝난다(종료 코드 2).
- `scripts/suite.sh`·`attacks.sh`·`path_table.sh`·`observe.sh` 는 `scripts/tokens.sh` 로 토큰을 환경 변수에 넣고 docker 모드에서는 `-e N2SF_TOKEN` 처럼 변수 이름을 넘긴다. Keycloak 토큰을 쓰려면 같은 변수를 채우고 `N2SF_TOKEN_SOURCE=env` 를 설정한다.
- core 는 사용자 토큰의 `n2sf_tid` 와 요청의 `x-n2sf-terminal-id` 가 모두 있고 서로 같을 때 인증한다. core 와 control 은 액세스 토큰의 `typ=Bearer`, `azp=n2sf-terminal` 을 확인한다.

한계: 로컬 모드(scripts/local_up.sh)는 단말·서비스·시험 발급자 열쇠가 한 호스트에 있다. 역할 통제는 호스트 사용자에 대한 보호가 아니며, 단말에서 발급자 열쇠를 뺀 효과(영역 분리)는 Docker·VM 배치에서만 시험한다.

## 주장 수위

OHTTP의 비연결·비귀속에는 조건 C1~C4(부록 9)가 필요하다.

- 조건 C1~C4 아래에서, 경로 ③ 의 외부 노드는 외부용 확인서(분석서 4.6.2 계약 xcert_version "1", dest_id 는 노드 공용 식별자 node-01)만 받는다(FR-CRT-03~09). 이 확인서는 승인된 기관들이 함께 쓰는 공용 경계 키로 서명한다.
- 기관 키 ID·세션 연쇄·판 값·참조값은 내부 확인서에 두고, `cert_commitment` 로만 가리킨다. c_salt 는 기관만 보관한다.
- O01 라이브는 기관 1곳(N=1)의 필드 관측이다. 1판의 경로 ③ 미충족 결과를 본 뒤 부록 9와 FR-CRT-04에 맞춰 기관 식별 정의를 바꿨고, 이 차이가 같은 기록의 ③ 판정을 2판 충족으로 바꾼다. 두 판정은 `docs/observation/o01.md` 에서 대조할 수 있다. 공용 키 ID의 가림 효과는 같은 설정을 쓰는 기관이 두 곳 이상일 때 관찰할 수 있다.
- 조건 C1~C4의 귀속 실험에서 O2 정확도는 0.51 [0.42, 0.60], O1은 1.00 [0.97, 1.00] 이었다. 한 프로세스에서 합성 기관 두 곳이 같은 모의 시계로 번갈아 보냈고, 정해 둔 필드의 값 정확 일치 빈도표와 무작위 동률 해소를 사용했다. 시각·크기·순서·내용에 따른 귀속은 실험 범위 밖이다. O1은 현행 확인서 검증 키를 가진 실험 노드에서 측정했다(`docs/observation/fr_tst_05.md`).
- 공용 경계 키는 승인된 기관 수(익명 집합 N)만큼만 가린다. 클라이언트 익명 인증(Privacy Pass 등)은 범위 밖이다.

반입 때 노드 응답은 외부용 확인서 해시, 요청 결속, 응답 해시로 대조한다. 커밋먼트 열기는 송신과 반입 사이 기관 보관소의 훼손·누락을 확인한다. 디렉터리 저장소에서는 송신 전에 봉인한 내부 확인서와 열기 재료를 다시 읽고, 메모리 저장소에서는 복사본으로 대조한다. 열기 실패는 D-SWP다.

PC02 설정에서 D-FNO·D-DRF가 나오면 core는 관제 이벤트 전에 정지를 기록한다. 정지 상태 파일 쓰기에 성공한 경우 관제 연결이 실패해도 정지는 유지된다. 공유 상태 쓰기가 실패하면 core의 런타임 표식으로 그 목적지를 차단하고 `/healthz`와 관제의 텔레메트리 전달 화면에 저장 확인이 필요한 목적지 수를 표시한다.

## 주의

- 시험 자료와 번호는 모두 합성이다. 실제 개인정보나 기관 문서를 넣지 않는다.
- AI 모델은 같은 입력에 같은 답을 내는 모의 모델이다(`lab/services/model.py`, `lab/models/`). 노드 VM 에서는 공개 소형 언어 모델(gpt2, 고정 리비전, greedy)로 바꿀 수 있다(`backend/node/serving/README.md`). 가중치는 저장소에 넣지 않는다.
- 노드의 원격 증명(TEE)은 이 환경에 없다. 노드의 OHTTP 공개 키는 프로비저닝이 직접 나눠 준다.
- 시험 관측(릴레이·노드가 본 것)은 실험자 자료이며 실제 운영에서는 볼 수 없다. 화면은 배너를 붙여 보인다.
- 시험 열쇠(state/)와 화면 빌드 산출물(frontend/dist, node_modules)은 저장소에 넣지 않는다.
