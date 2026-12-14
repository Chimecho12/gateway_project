# 하이브리드 AI LLM 게이트웨이(SDPN) 실행 안내

N2SF 등급과 단말 신뢰도를 함께 보고 LLM 질의를 **외부 AI → 내부 AI → Restrict(내부 전환) → 격리** 순으로 단계별로 집행한다.
외부 AI 응답에서 위협 행위(지시 주입, 악성 명령, 자격 증명 요구, 외부 전송 유도)가 보이면 전달을 막고(R-THR),
같은 단말 신뢰도에 반영한다. 중간평가 발표자료 9쪽의 SDPN 동적 할당표를 따른다.
관제 화면의 디자인은 Custody n2sf-sdpn-router 의 대시보드를 따른다.

## 1. 동작 요약

| 등급 | 단말 신뢰도(TS) | 집행 | 판정 코드 |
| --- | --- | --- | --- |
| C | 상관없음 | 차단(AI 경로 없음) | B-GRD |
| S | θ1(0.7) 이상 | 내부 AI(int-ai)로 배정 | S-INT |
| S | θ1 미만 | Restrict: 내부 AI, 집중 감시 | S-RST |
| O | θ1 이상 | 외부 AI(ext-ai, OHTTP) | PASS |
| O | θ1 미만 | Restrict: 외부를 막고 내부 AI 로 전환 | S-RST |
| 상관없음 | θ2(0.4) 미만이고 위험 확인(결정적 위반 2건 이상) | 격리. 해제는 두 관리자(요청자와 승인자가 달라야 함) | S-QRN |

- 신뢰도는 점수만으로 막지 않는다. 즉시 차단은 지금처럼 DLP·반입 판정(B-RSK, D-* 등)이 맡고, 점수는 Restrict·격리만 움직인다.
- 외부 응답 위협(R-THR)과 반입 증거 실패(D-FNO 등)는 같은 반입 특징(inbound_fail)으로 신뢰도를 깎는다.
- 외부 목적지가 정지(PC02)되었거나 관리자가 외부를 보류하면 O 등급도 내부 AI 로 돌린다(업무는 계속).
- 격리된 단말의 요청은 core 가 본문을 읽기 전에 S-QRN 으로 막고, 동시에 단말 방화벽(`n2sf_guard` / `terminal_fw`)에 `isolate(TP-ISO-1)` nftables 프로필을 자동 연동한다.
- 점수 모델은 `backend/gateway/sdpn/train_model.py` 로 학습·Platt 보정한 **L2-정규화 로지스틱 회귀 학습 모델(`ml-logreg-l2-v1.0`)**이며, 8종 흐름 특징은 **UDP NetFlow/IPFIX 수집기(`flow_collector.py`)**에서 수집한다.

### 1.1 외부 AI 응답의 무결성: 무엇을 언제 확인하는가

외부 AI 로 보낸 요청의 응답에 대해 확인하는 성질은 셋이다. 확인하는 때와 근거가 서로 다르므로 관제 화면도 따로 보여 준다.

| 성질 | 확인하는 장치 | 시점 | 실패하면 | 관제에 보이는 곳 |
| --- | --- | --- | --- | --- |
| 경로 무결성: 중계 구간에서 요청·응답이 바뀌지 않았고, 승인된 노드가 승인된 모델로 이 확인서의 요청을 처리했다 | 확인서(게이트웨이 서명) → OHTTP 캡슐(T-REQ·T-RES)·목적지 키 고정(B-KEY) → 노드 사전 확인(N-SIG·N-DIG·N-RPL 등) → 처리 증거 6단계(존재·형식, 승인 키 서명 D-FNO, 승인 모델 D-DRF, 확인서·본문 결속 D-SWP, nonce·시한 D-RPL, 응답 해시 D-EVI) | 요청마다 실시간 | 응답을 업무망에 넘기지 않음. D-FNO·D-DRF 는 ext-ai 자동 정지(PC02). 같은 단말 신뢰도에 반영 | 결정 행·완료 이벤트의 `integrity`, `integrity.failed` 이벤트, 대시보드 '응답 무결성' 탭, 콘솔 '응답 무결성' 카드 |
| 모델 실행 증명: 등록된 모델이 이 입력으로 이 출력을 계산했다 | DeepProve 사후 표본 감사(`backend/audit`): 표본 봉인 → 묶음 내보내기 → 팀 PC 증명·검증 → 결과 반입(A-OK·A-MDL 등) | 응답을 보낸 뒤, 표본만(기본 5%, 하루 상한) | 판정은 바꾸지 않음. 정지 제안(관리자 결정) | `audit.sample`·`audit.exported`·`audit.result` 이벤트와 셈(요청 참조값 없음), 표본별 결과는 감사자 화면 `/ui/admin/#/dp-audit` |
| 학습 사용 여부: 응답·질의가 사업자 쪽 학습에 쓰이지 않았다 | 없음 | - | - | '범위 밖'으로 표시 |

- DeepProve 결과의 신뢰 모드는 L(기관 자체 증명)이다. 증명은 실시간 판정이 아니고, 표본으로 고른 응답에만 붙는다.
- 사후 감사 대상이 되려면 노드가 생성 메타데이터(`n2sf_gen`)를 내고, 등록부 항목이 active 이며 검증 키 해시가 있어야 한다. 모의 모델(`mock-llm-1`)과 팀 PC 등록 전의 GPT-2·Gemma 3 는 '대상 아님'(사유 `no_gen_meta`·`not_registered`)으로 셈만 늘어난다. 관제는 이 사유를 그대로 보여 준다.
- 표본별 결과(요청 참조값·표본 ID)는 감사자 역할로만 본다(NFR-DPS-02). 인증 없이 읽는 SDPN 관제에는 상태·사유·코드·등록 ID 셈만 싣는다.
- 테스트 모드(3.1)는 위 셋을 흉내만 낸다. 무결성 층과 사후 감사 흐름(표본 → 내보냄 → 약 4초 뒤 A-OK)은 `simulated` 로 표시되고 실제 증명은 하지 않는다.

코드 위치: `backend/gateway/sdpn/`(ML 학습·추론기·NetFlow 수집기·n2sf_guard 브리지·엔진·상태·응답 위협 규칙·응답 무결성 요약 `integrity.py`), `backend/gateway/core/pipeline.py`(집행),
`lab/services/sdpn_ui/`(단일 통합 관제 콘솔 — 실시간 애니메이션·ML 계산 투명화·게이트웨이/경로 관제·정량평가·환경 헬스), `lab/services/control_app.py`(OIDC 관리자 JWT 검증·SSE 스트림·통합 API),
`desktop/sdpn-console/`(단일 통합 데스크톱 콘솔 — 환경 점검·통합 관제·업무 단말 분할 시연).

실제 5-VM(VirtualBox) 환경에서 실험하는 절차는 [hybrid_gateway_vm_test.md](hybrid_gateway_vm_test.md)와
[명령어 모음](hybrid_gateway_vm_test_commands.txt)에 있다.

## 2. 준비물(한 번만)

| 프로그램 | 받는 곳 | 비고 |
| --- | --- | --- |
| Docker Desktop | docker.com → Docker Desktop for Windows | 설치 뒤 한 번 실행해 'Engine running' 확인. 메모리 8GB 이상 PC 권장 |
| Git for Windows | git-scm.com | 기본 옵션 그대로 설치(Git Bash 포함) |
| Python 3.12 | python.org | 설치 첫 화면에서 'Add python.exe to PATH' 체크 |
| Node.js LTS | nodejs.org | 업무 단말 화면 빌드에만 쓴다 |

게이트웨이 코드는 압축을 풀거나 `git clone` 해서 한 폴더에 둔다(예: `C:\n2sf\gateway_project`).

## 3. 데스크톱 앱으로 실행(권장)

1. `N2SF Hybrid Console_1.0.0_x64-setup.exe` 를 실행해 설치한다(관리자 권한 필요 없음).
   설치 중 WebView2 가 없으면 자동으로 받는다.
2. 시작 메뉴에서 **N2SF Hybrid Console** 을 연다. 앱이 곧바로 환경을 점검한다.
   - 01 설치·설정: Docker 설치, Docker 엔진 실행, Docker Compose, 게이트웨이 코드 폴더, Git Bash, Python 환경, 업무 단말 화면 빌드
   - 02 구동 상태: 게이트웨이 컨테이너, 관제 API(127.0.0.1:8087), 업무 단말 화면(127.0.0.1:8090)
3. 빨간 항목이 있으면 항목 아래 안내를 따른다.
   - 게이트웨이 코드 폴더를 못 찾으면: 탐색기 주소 표시줄의 경로를 복사해 '게이트웨이 코드 폴더' 칸에 붙여 넣고 **저장**.
   - Python 환경·화면 빌드가 빨간색이면: **환경 준비** 를 누른다(가상환경 `.venv` 와 패키지 설치, 화면 빌드. 5~10분).
   - 끝나면 **다시 점검**.
4. 설치·설정이 모두 초록이면 앱이 5초 카운트다운 뒤 자동으로 진행한다(멈추려면 **자동 구동 취소**).
   - Docker 엔진이 꺼져 있으면 Docker Desktop 을 실행하고 켜질 때까지 기다린다.
   - 게이트웨이가 떠 있지 않으면 **게이트웨이 구동**(이미지 빌드와 기동)을 한다. 처음에는 5~10분 걸린다. 진행은 03 작업 기록에 나온다.
   - 구동이 끝나면 **관제 대시보드** 창이 열린다.
5. 시연:
   - **시연 시나리오 실행**: 아래 4절의 단계를 자동으로 보낸다. 대시보드에서 경로·신뢰도·격리가 실시간으로 바뀐다.
   - **업무 단말 화면 열기**: 직접 질문을 보낸다. 로그인 계정은 `lab-user`, 비밀번호는 앱이 알려 주는 파일
     (`<코드 폴더>\.run\hybrid\state\iam\keycloak.env`)의 `N2SF_KC_PW_LAB_USER` 값이다.
   - 대시보드 04 카드: 관리자 A 로 **해제 요청** → 관리자 B 로 **승인** 하면 격리가 풀린다. 같은 이름으로 승인하면 거부된다.
     빨간 **외부 목적지 정지** 를 누르면 O 등급도 내부 AI 로 돌아간다.
6. 끝낼 때 **게이트웨이 내리기**.

### 3.1 테스트 모드 (Docker·컨테이너 없는 다른 PC 에서 즉시 실행)

발표용 노트북이나 평가 PC 에 Docker·Git Bash·컨테이너 스택이 설치되어 있지 않아도, **테스트 모드**로 실제 학습된 ML 모델(`ml-logreg-l2-v1.0`), NetFlow 5-tuple 수집, `n2sf_guard(TP-ISO-1)` 격리 전환, OIDC 2인 승인 분리를 그대로 시연·검증할 수 있다.

1. **데스크톱 앱(`N2SF Hybrid Console`)에서 1클릭 실행**:
   - 상단 타이틀바의 **테스트 모드** 버튼(또는 환경 점검 배너의 **테스트 모드로 바로 실행**)을 누르면 외부 의존성 없이 내장 루프백 엔진이 즉시 시작된다.
   - `▶ 시연 시나리오` 버튼으로 9단계 공격·방어 흐름(격리 후 2인 승인 해제, 응답 캡슐 변조 T-RES, 두 번째 단말의 서명과 다른 응답 D-EVI 포함)을 자동 재생하거나, **분할 시연(3-Pane 워크벤치)** 탭에서 각 단계를 개별 클릭하거나 **업무 단말 입력**으로 전환해 직접 질의를 보낼 수 있다.
   - 업무 단말 입력의 **첨부** 버튼으로 등급별 예시 파일(O·S·C 각 3건, `lab/datasets/attachments/`)이나 PC 의 텍스트 파일을 질의에 여러 개 붙일 수 있다(10건·건당 20,000자·합계 60,000자). 메뉴는 등급별로 묶여 있고 '모두 첨부'로 한 등급을 한 번에 붙인다. 게이트웨이는 첨부마다 등급을 판정하고 가장 높은 등급으로 요청 등급을 정한다(예: O 신고 + O 2건·S 1건 → 내부 AI S-INT, C 가 한 건이라도 있으면 B-GRD). 상한을 넘으면 일부만 판정하지 않고 요청 전체를 거절한다(400, 본문 512KB 초과는 413).
   - 첨부 메뉴의 '보기'나 첨부 이름을 누르면 **앱 창 전체를 덮는 열람 창**(`desktop/sdpn-console/ui/doc_viewer.js`)에 문서 표지·본문(CSV·표는 표, MD 는 제목·목록)·원문과 게이트웨이의 첨부 등급 판정이 보인다. 단말 화면(iframe)이 문서를 구조화한 데이터로 넘기고 앱이 글자로만 그린다. 브라우저로 단말만 열면 같은 모양의 열람 창이 그 화면 안에 뜬다.
   - 테스트 모드의 응답은 판정 결과 문구이며 실제 LLM 을 부르지 않는다([연동 전제 검증 결과보고서](ai_backend_integration_report.md)).
2. **웹 브라우저 단독 실행 (Python 3 만 있으면 OS 무관 동작)**:
   ```bash
   python -m lab.tools.test_mode --open
   # 통합 관제 콘솔 : http://127.0.0.1:18087/sdpn/
   # 3-Pane 워크벤치: http://127.0.0.1:18087/sdpn/?workbench=1
   # 업무 단말 입력 : http://127.0.0.1:18087/termui/
   ```

## 4. 명령으로 실행(Git Bash)

코드 폴더에서 Git Bash 를 열고:

```bash
bash scripts/hybrid_demo.sh setup      # 처음 한 번: .venv, 패키지, 업무 단말 화면 빌드
bash scripts/hybrid_demo.sh up         # 이미지 빌드와 기동. 관제 대시보드 http://127.0.0.1:8087/sdpn/
bash scripts/hybrid_demo.sh scenario   # 단계별 시나리오
bash scripts/hybrid_demo.sh ask --text "The main purpose of a firewall is"
bash scripts/hybrid_demo.sh poison on  # 외부 AI 노드 응답 오염(R-THR 시연), off 로 끔
bash scripts/hybrid_demo.sh tamper response   # 중계자 응답 캡슐 변조(C04): 다음 외부 요청 BLOCK(B-TRN, T-RES). request(C03)·evidence(C07, D-EVI)·off
bash scripts/hybrid_demo.sh model gpt2 # 외부 AI 노드를 GPT-2 로(노드 이미지·가중치·정책 승인·노드 교체). up 이 기억한다. mock 으로 되돌림
bash scripts/hybrid_demo.sh audit status       # DeepProve 사후 표본 감사 설정·셈·사유. audit force on|off 는 표본 강제(core 다시 띄움)
bash scripts/hybrid_demo.sh down
```

`scenario` 가 보내는 단계(실측 결과):

| 단계 | 보내는 것 | 결과 | 단말 신뢰도 |
| --- | --- | --- | --- |
| 1 | O 등급 질문 | 외부 AI(OHTTP) PASS | 1.00 |
| 2 | S 등급 자료(D-2001)를 붙여 외부 AI 로 요청 | 내부 AI 로 배정 S-INT | 0.83 |
| 3 | 외부 노드가 응답을 오염(증거 서명은 정상) | 응답 위협 R-THR 로 전달 차단 | 0.60 |
| 4 | O 등급 질문 | θ1 미만이라 Restrict, 내부 AI S-RST | 0.58 |
| 5-1, 5-2 | 지시 주입 두 번 | B-RSK 차단 | 0.44 → 0.29 |
| 6 | O 등급 질문 | θ2 미만 + 위험 확인으로 격리 S-QRN | 0.30 |
| 7 | 아무 질문 | 격리 중이라 본문을 보기 전에 S-QRN | - |

상태와 열쇠는 `.run/hybrid/` 에만 만든다. 처음부터 다시 하려면 `down` 뒤 이 폴더를 지운다.
기존 시나리오 22건·공격 25건 확인(`scripts/docker_check.sh`)과 pytest 는 SDPN 을 끈 기준선(N2SF_SDPN=0)으로 돈다.

## 5. 문제 해결

| 증상 | 조치 |
| --- | --- |
| Docker 엔진 실행이 빨간색 | Docker Desktop 을 열고 'Engine running' 까지 기다린 뒤 다시 점검 |
| 게이트웨이 구동이 실패(포트 사용 중) | 8087·8090 을 쓰는 다른 프로그램을 끄거나, 다른 n2sf 컨테이너를 `docker compose down` |
| 관제 API 가 HTTP 502 | core 가 아직 건강하지 않다. 1분 뒤 다시 점검 |
| 업무 단말 화면 로그인 실패 | 토큰 수명(8시간)이 지났다. Git Bash 에서 `bash scripts/hybrid_demo.sh token` |
| 앱 창이 하얗게 보임 | WebView2 런타임을 설치(Microsoft 'WebView2 Runtime' 검색) |

## 6. 범위와 한계 (객관적 잔여 위험)

- **해결 완료(이전 실습 한계 4건)**:
  1. 휴리스틱 → L2-정규화 로지스틱 회귀 학습 모델(`ml-logreg-l2-v1.0`, Hold-out `n=720` 기준 Accuracy 95.4%, F1 95.3%, ROC-AUC 0.964, 기존 휴리스틱 대비 FN 44.9% 감소)
  2. 관측 창 대리값 → UDP NetFlow/IPFIX 수집기(`backend/gateway/sdpn/flow_collector.py`, 포트 9996)
  3. core 단독 격리 → `n2sf_guard` 커널 방화벽(`terminal_fw` / `lab/agent/applier.py`) `isolate(TP-ISO-1)` 자동 연동
  4. 단순 관리자 이름 입력 → 실제 OIDC 관리자 JWT(`n2sf-admin`) 서명 검증 + `actor_ref` 2인 승인 + `admin_audit.jsonl` HMAC 사슬 기록
- **잔여 한계 및 향후 과제**:
  - 외부·내부 AI 는 시연 환경 경량화를 위해 모의 모델(`mock-llm`)로 동작한다. 실운영 적용 시 상용/로컬 LLM 서빙과 기관 실트래픽 기반 주기적 재학습·재보정이 필요하다. 외부 AI 의 Gemma 3·GPT-2 전환 조건과 내부 AI Ollama 미지원 원인·해결 방안은 [연동 전제 검증 결과보고서](ai_backend_integration_report.md)에 있다.
  - 응답 위협 탐지(`R-THR`)는 정규식 규칙이며, 저빈도 의미적 난독화·은유적 우회 공격(`stealth_semantic_evasion`)은 최초 1~2회 탐지에 실패할 수 있다(테스트셋 FN 27건, Recall 92.5%). 경량 의미 분류 LLM 가드레일 연계가 향후 과제다.
  - OHTTP 비식별화(O2)는 릴레이-노드 비공모(C1) 및 익명 집합(N≥2)을 전제한다. 단일 기관 환경(N=1)이나 공모(AN05) 시에는 기관 귀속 위험이 남는다.
