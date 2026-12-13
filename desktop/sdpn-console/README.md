# N2SF Hybrid Console(관제 데스크톱 앱)

## VirtualBox 업무 단말과 관제를 한 창에서 보기

1. [5-VM 시연 가이드](../../docs/hybrid_gateway_vm_test.md)에 따라 관리망과 업무 단말 전달을 준비한다.
   관리 PC에서 관제 주소 `http://192.168.60.10:8087/sdpn/`과 단말 주소 `http://127.0.0.1:8090/`에 연결할 수 있어야 한다.
2. `n2sf-hybrid-console.exe --vm`으로 실행하거나 상단 **VirtualBox VM 연결**을 누른다. VM 모드에서는 PC의 Docker를 자동으로 구동하지 않는다.
3. 연결되면 **분할 시연**이 열린다. 왼쪽 **업무 단말 입력**에서 로그인하고 예시 또는 직접 입력한 질문을 전송한다. Enter는 전송, Shift+Enter는 줄바꿈이다. **첨부**에서는 단말에 등록된 자료를 선택한다.
4. 단말 결과가 나오면 오른쪽에 **응답 무결성 분석**이 열린다. **닫기**로 토폴로지를 보고 **무결성 분석**으로 다시 연다. **지난 질의**에서 다른 요청을 고르면 그 요청을 다시 조회한다. 단말 요청 번호와 판정이 관제의 한 건과 일치해야 열린다. 일치하는 기록을 찾지 못하면 **판정 미확인 · 다시 조회**를 누른다.
5. 오른쪽 아래 **응답 무결성**에서 요청별 확인서, 전송, 노드 사전 확인, 처리 증거 6단계를 확인한다. 목록에서 이전 요청을 선택하면 토폴로지와 ML 계산도 함께 바뀐다. **최신 요청 따라가기**로 돌아오면 새 요청이 표시된다. 아래로 스크롤하면 NetFlow, 단말 방화벽, OIDC 2인 승인이 이어진다.
6. 단말이 연결되지 않으면 관리 PC에서 해당 환경의 `n2sf.ps1 ui`를 실행하고 **다시 점검**을 누른다. 단말별 방화벽 보고가 없는 배포는 이를 확인할 수 없다고 표시한다.

VM 분석창은 로그인한 단말에서 선택한 질의·첨부 ID·반환된 답변만 읽어 현재 창에 표시한다. 이를 관리망에 보내거나 파일로 기록하지 않는다. 로그아웃하거나 단말 탭을 떠나면 분석창을 지운다. 송신 전 차단에는 목적지와 통과 표시를 붙이지 않는다. 서명 원문과 요청별 DeepProve 결과는 관제에서 제공하지 않아 처리 증거 검증 결과와 전체 감사 집계를 구분한다.

### 테스트 모드 분할 시연

- `n2sf-hybrid-console.exe --test-split`으로 **업무 단말 입력**에 바로 진입할 수 있다. **첨부**에서 O 등급 모두 첨부와 S 등급 문서 한 건을 선택하고 외부 AI에 “위 문서들을 요약해 줘.”를 보내면 네 첨부가 있는 내부 전환 예시를 볼 수 있다. **O+S 혼합 첨부** 프리셋은 세 건을 즉시 전송한다.

- 왼쪽 업무 단말의 질의는 로컬 Ollama 모델(외부 AI `gemma3:270m` 계열, 내부 AI `gemma3:1b` 계열)이 답한다. Ollama 가 없으면 모의 응답이다. 모델 고르기·환경 변수는 [실제 AI 환경 가이드 1.1](../../docs/real_ai_environment_guide.md#11-테스트-모드에서-ollama-모델의-답-받기)에 있다.
- 질의가 끝나면 오른쪽 워크벤치 위에 **응답 무결성 분석** 창이 뜬다: 오간 경로, 질의와 모델 응답, 실시간 검증식(SHA-256 · Ed25519 · AES-128-GCM), 변조 위치(diff), DeepProve 대조(모의). 닫은 뒤에는 오른쪽 위 **무결성 분석**으로 다시 연다.
- 프리셋 **응답 캡슐 변조(T-RES)**, **서명과 다른 응답(D-EVI)**, **외부 응답위협(R-THR)** 으로 응답 쪽 문제를 만든다.

DeepProve 사후 감사는 **전체 표본 집계**다. 특정 질의의 증명 여부를 나타내지 않는다. 등록된 모델과 팀 PC에서 반입한 결과가 있어야 실제 증명 결과가 보인다. 테스트 모드의 모의 결과는 별도로 표시한다.

**별도 터미널에서 실제 도착 확인**은 [VM 전송 대조 가이드](../../docs/vm_transfer_watch.md)를 따른다. 관측기를 켜고 분할 시연에서 등록 자료를 전송하면 단말과 수신 노드 양쪽의 자료 ID·바이트 수·해시, 게이트웨이의 봉인 판정 및 응답 대조 결과를 실시간으로 볼 수 있다.

앱은 단말의 `/?panel=1`을 독립된 WebView2에 표시한다. 로그인 세션과 자료는 기존 단말 서버에서 처리한다. 단말의 프레임 차단 정책과 쿠키 설정은 유지한다. 단말 웹뷰에는 실행기 명령 권한을 부여하지 않는다.

**기존 VM을 갱신할 때**는 앱과 다음 서비스를 함께 갱신한다.

- term1의 `terminal_ui`는 저장소 루트에서 `npm --prefix frontend ci`, `npm --prefix frontend run build` 실행 후 새 `frontend/dist/termui`와 대응하는 `frontend/dist/assets`가 단말 이미지의 `/ui`에 함께 배포되도록 한다. 이전 이미지에서는 전체 단말 화면이 좁은 폭으로 나온다. 실제 VM에서는 등록 자료만 첨부한다. PC 파일 첨부와 모의 시나리오 러너는 테스트 모드 전용이다.
- gw의 `control`에는 이 버전의 `lab/services/sdpn_ui`를, `gateway_core`에는 #11이 포함된 서버 코드를 배포한다. `GET /sdpn/api/snapshot`에 `integrity`, `dp_audit`가 있어야 한다. 필드가 없으면 관측 미지원으로 표시한다. 관제 코드가 이전 버전이면 분할 시연에 요청 선택 목록이 나타나지 않는다.

**실환경 추적 · 녹화** 탭에서 쓸 VM 설정은 환경 변수 `N2SF_CONFIG`, 선택한 저장소의 `.run/project.json`, `deploy/virtualbox/n2sf.config.json` 순서로 찾는다. 관제와 같은 VM을 가리키는지 연결 상태에서 확인하고 실행한다. PC 도구는 점검에 사용한 설정으로 실행한다.

## PC 모드

기본 실행에서는 이 PC 의 환경을 점검하고, 갖춰져 있으면 하이브리드 AI 게이트웨이를 구동한 뒤 관제 대시보드를 앱 창으로 연다.
쓰는 법은 `docs/hybrid_gateway.md` 3절에 있다.

| 점검 | 확인 방법 |
| --- | --- |
| Docker 설치·엔진·Compose | `docker --version`, `docker info`, `docker compose version` |
| 게이트웨이 코드 폴더 | 저장한 경로 → `N2SF_REPO` → 앱 위치의 상위 폴더 → `C:\n2sf\gateway_project` 등에서 `docker-compose.yml` 과 `scripts\hybrid_demo.sh` |
| Git Bash | git 설치 위치의 `bin\bash.exe`(PATH 의 WSL bash 는 쓰지 않는다) |
| Python 환경 | `.venv` 또는 PATH 의 Python 으로 `import lab.tools.provision` |
| 업무 단말 화면 빌드 | `frontend\dist\termui\index.html` |
| 구동 상태 | compose 프로젝트 `n2sf-hybrid` 컨테이너 건강, `GET 127.0.0.1:8087/sdpn/api/snapshot`, `127.0.0.1:8090` |

PC 모드의 구동 버튼은 `scripts/hybrid_demo.sh <setup|up|scenario|down>` 을 Git Bash 로 돌린다. 관제 대시보드 창에는 앱 명령 권한을 주지 않는다.

## 실환경 추적 · 녹화(실제 5-VM)

구축 결과 보고의 환경(VirtualBox VM 5대 gw·term1·term2·relay·node, NAT SSH 127.0.0.1:2231~2235, 관리망 control 192.168.60.10:8087)에서 실험 큐시트(`docs/hybrid_gateway_vm_test.md` 의 B-11, E-1~E-10, I-1~I-5, D-1~D-4, R-1)를 실제로 실행하고, 그 진행을 실시간으로 따라가며 녹화한다. 코드 폴더는 트랙 B 가이드의 `C:\n2sf\gateway-hybrid` 를 먼저 찾는다.

- **실제 실행**: 단계 버튼은 허용 목록의 PC 도구 명령만 돌린다(`powershell -File deploy\virtualbox\n2sf.ps1 sdpn ask O term1` 등, 창 없이·브라우저 없이). 큐시트 밖 명령은 받지 않는다. 앱이 창 없이 SSH 를 쓰므로 열쇠에 암호가 있으면 ssh-agent 에 등록해 둔다(환경 점검이 확인한다).
- **관측만 그린다**: 화면의 변화는 모두 관측 기록에서 나온다. 출처는 네 가지다. 하나는 관리망 control 의 `GET /sdpn/api/snapshot?since=N` 으로 읽은 gw core SDPN 이벤트(점수 계산·배정·집행·위협·요청 완료·관리 조치)와 결정 행이다. 단계를 실행하는 동안 0.35초, 평소 1.5초마다 읽는다. 나머지는 PC 도구의 실제 출력 줄과 종료 코드, `VBoxManage list runningvms`, control 연결 상태다. 단계별 시간은 gw core 가 `perf_counter` 로 잰 값을 그대로 쓴다. 시간을 정해 둔 연출 애니메이션은 없다. 점선은 배정만 관측된 상태(응답 전)고, 실선은 완료가 관측된 상태다.
- **녹화**: 관측 한 건이 JSONL 한 줄이다(`{"i","t"(세션 시작부터 ms),"wall","src","kind","data"}`). 파일은 `%APPDATA%\kr.n2sf.hybrid.console\recordings\<날짜-시각>_<이름>.jsonl` 에 생긴다. 토큰·열쇠·비밀번호 값은 기록하지 않는다. 출력 줄의 JWT 모양 문자열, `N2SF_TOKEN…=` 값, `Bearer` 값은 기록 전에 가리고, 결정 행의 `request_ref_full` 은 뺀다.
- **재생**: 녹화 목록의 ‘재생’ 은 같은 화면이 기록된 시각 그대로 다시 그린다(0.5~8배, 시간 축 끌기, 빈 구간 건너뛰기, 기록 줄을 누르면 그 시각으로 간다). ‘HTML 내보내기’ 는 재생기와 기록을 한 파일로 만든다. 브라우저만 있으면 열리고, 주소 끝에 `#t=<ms>` 를 붙이면 그 시각에서 연다.
- **응답 무결성**: 오른쪽 '응답 무결성' 카드와 요청 상세 표가 요청마다 실시간으로 본 층(확인서 → 전송(OHTTP) → 노드 사전 확인 → 처리 증거 6단계)을 보여 준다. 근거는 결정 행·완료 이벤트의 `integrity` 와 `integrity.failed` 이벤트다. 응답 위협(R-THR, 내용 검사)과 무결성 실패(T-·N-·D- 코드)는 따로 표시한다.
- **DeepProve 사후 표본 감사**: 같은 카드의 아래쪽은 `audit.sample`·`audit.exported`·`audit.result` 이벤트와 스냅숏 `dp_audit` 요약에서 나온 셈이다(신뢰 모드 L, 판정은 바꾸지 않는다). 요청 참조값·표본 ID 는 관제에 없다. 표본별 결과는 ‘사후 감사 화면’ 버튼(control `/ui/admin/#/dp-audit`, 감사자 토큰)으로 본다. 학습 사용 여부는 범위 밖으로 표시한다.
- **E-8(2인 해제)**: 해제는 사람이 관제 화면 04 카드에서 한다(‘VM 관제 화면’ 버튼). 토큰은 보조 단계 U-TOKEN → U-CLIP-A / U-CLIP-B 로 클립보드에 넣는다(값은 화면·기록에 나오지 않는다). 격리된 단말이 관측되는 동안 E-8 버튼은 실행을 거부한다.

통합 시험(실제 VM 없이 추적·녹화·PC 도구 경로만): 실제 SDPN 엔진을 쓰는 Python 테스트 모드를 control 대역으로 띄우고 돌린다. 이 대역의 단계 시간은 테스트 모드 고정값이라 실측이 아니다.

```bash
python -m lab.tools.test_mode --port 18187 --no-seed &
cd desktop/sdpn-console/src-tauri
N2SF_IT_CONTROL=http://127.0.0.1:18187 N2SF_IT_OUT=$TEMP/n2sf-it cargo test -- --ignored standin
```

## 빌드

Rust(stable, MSVC), Node.js 가 필요하다. Tauri의 데스크톱 다중 웹뷰 기능은 Cargo의 `unstable` 옵션으로 사용한다. 단말 패널의 탭 전환과 크기 동기화는 이 디렉터리에서 `node --test tests/vm_panel.test.cjs`로 점검한다.

```bash
cd desktop/sdpn-console
npm install
npx tauri icon app-icon.svg   # 아이콘을 바꿨을 때만
npx tauri build
```

결과: `src-tauri/target/release/n2sf-hybrid-console.exe`(단독 실행 파일), `src-tauri/target/release/bundle/nsis/N2SF Hybrid Console_1.0.0_x64-setup.exe`(설치 파일).
