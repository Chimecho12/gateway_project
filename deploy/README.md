# deploy — 배포물

| 폴더 | 내용 |
|---|---|
| `single-vm/` | 단일 VM: 기존 22건 회귀 환경(`docker-compose.yml`) + pathmon·control·keycloak. 호스트에서 core 를 직접 부를 때만 더하는 선택 덮어쓰기 |
| `vm/gw`, `vm/term`, `vm/relay`, `vm/node` | 다중 VM: VM 별 Compose 덮어쓰기(macvlan, 고정 주소, extra_hosts), `.env.example`, gw 의 sysctl·Docker daemon.json |
| `vm/common/` | 다섯 VM 공통 호스트 파일: nftables 기본 차단 규칙(`guard.nft`, `n2sf-guard.service`), 무차별 모드 서비스, netplan, 시계 맞추기, 도달 확인(`probe.py`) |
| `vm/sim/` | 다중 VM **모의**(Docker Desktop 한 대에서): macvlan 을 브리지로 바꾸는 덮어쓰기, 모의용 `.env`, gw 호스트 모의(`guard.yml`), 도구 이미지 |
| `virtualbox/` | VM 복제·망 연결·관리망(host-only) 생성 PowerShell, 점검, 결과 세기. 이미 있는 VM 5대에 올리고 시연을 조작하는 PC 도구 `n2sf.ps1`(설정 `n2sf.config.json`) |
| `vm/common/install-bundle.sh`, `n2sf-vm.sh`, `observe.py` | VM 안 설치·조작 스크립트(`n2sf.ps1` 이 SSH 로 부른다), 중계자·노드가 본 것 요약 |
| `vm/term/compose.ui.yml` | term VM 의 업무 단말 화면을 유닉스 소켓으로만 여는 덮어쓰기(단말 컨테이너 망 이름공간 공유, 새 NIC 주소 없음) |
| `vm/sim/rehearsal/` | 리허설 모의: "VM 호스트" 특권 컨테이너 5대(Ubuntu 24.04, dockerd·sshd)에 실제와 같은 PC 도구로 올린다(`scripts/vm_rehearsal.sh`) |
| `compose.gpt2.yml` | 선택: 노드를 공개 소형 언어 모델(gpt2 고정 리비전)로 돌리는 덮어쓰기 |
| `compose.gemma3.yml` | 선택: 노드를 Gemma 3 270M-it(google/gemma-3-270m-it 고정 리비전, 지시 학습판)로 돌리는 덮어쓰기. `compose.gpt2.yml` 뒤에 겹쳐도 되고 단독으로도 된다. 아래 'GPT-2 → Gemma 3 전환 근거와 DeepProve 대응 메모' |
| `check.sh` | 정적 검사: 모든 조합을 `docker compose config` 로 읽는다(Docker 데몬 불필요) |

## 주소(다중 VM 결과보고서 6-3 실측값 + 이번 추가)

| 망(VirtualBox) | 대역 | VM · 컨테이너 = 주소 |
|---|---|---|
| n2sf-pub (zone_a) | 10.10.1.0/24 | gw·gateway_core = .10, gw·keycloak = .11(추가, `--profile iam`), term-1 = .21, term-2 = .22 |
| n2sf-ext (relay_net) | 10.20.1.0/24 | gw·gateway_egress = .10, relay = .20 |
| n2sf-cloud (zone_c) | 10.30.1.0/24 | relay = .20, node = .30 |
| gw 안 zone_b(Docker 내부망, 브리지 이름 `n2sf-zb`) | Docker 가 정함 | core, egress, node_int, dlp(8085), pathmon(8086), control(8087) |
| n2sf-mgmt (host-only) | 192.168.60.0/24 | PC = .1, gw·control = .10, 게이트웨이 표기 .254(아무에게도 주지 않음) |
| NAT(어댑터 1) | - | 관리 SSH 전용 127.0.0.1:2231(gw)~2235(node) |

두 망에 동시에 닿는 VM 은 gw 하나다. gw 운영체제는 패킷을 넘기지 않는다(`ip_forward=0`, Docker `ip-forward: false`, n2sf_guard 기본 차단). 관리망에는 control 만 붙고, 업무망·외부망에서는 닿지 않는다(E07). relay·node 의 시험 관측 기록은 PC 가 SSH 로 읽어 관리망 control 로 올린다(IF-NET-07). 경계 VM 과 외부 VM 사이에 새 경로는 없다.

### 단일 PC 의 관리망(R2-M4)

단일 PC(`docker-compose.yml`)에서는 control 을 internal 망(zone_b, mgmt)에만 붙이고, 호스트 127.0.0.1:8087 은 열쇠·상태가 없는 TCP 중계 `control_gate`(lab.tools.tcp_gate)가 `mgmt_edge` 망에서 받아 control:8087 로 넘긴다. 실측 근거: Docker 의 internal 망은 포트를 공개하지 못하고(`ports` 가 무시됨), Docker Desktop 에서는 브리지의 마스커레이드를 꺼도 컨테이너가 바깥(1.1.1.1:443)에 닿았다. 그래서 바깥에 닿을 수 있는 망에는 중계만 두고, control 은 바깥으로 나가지 못한다(`scripts/docker_check.sh` 가 control 안에서 1.1.1.1:443·8.8.8.8:53 이 막힘을 확인). 다중 VM 에서는 control 이 host-only 관리망에 직접 붙으므로 `control_gate` 를 띄우지 않는다.

## VM 별로 받는 열쇠(R2-M7)

provision 은 관리 PC 한 곳에서 전체 상태를 만들고, `python -m lab.tools.vm_state split --master state --out <폴더>` 로 VM 별 폴더를 나눠 각 VM 의 `state/` 로 보낸다. 표는 `python -m lab.tools.vm_state table` 의 출력이고, 구성요소 배치의 정본은 `lab/tools/provision.py` 의 `KEY_PLACEMENT` 다(시험 KS01·OP13).

| 받는 곳 | 비밀 파일(상태 폴더 기준) |
|---|---|
| gw | `control/keys/actor_hmac.json`, `control/keys/audit_hmac.json`(D2, 관리 조작·조회 기록 사슬), `control/keys/delegation_signing.json`(r2-dev-b), `control/keys/policy_approval_signing.json`(D3, 정책 초안 2인 승인서 전용 POL-APPROVE-01. 정책 묶음 서명 열쇠가 아니다), `control/keys/resume_signing.json`(r2-dev-c, 재개 전용), `control_agent/keys/terminal_ref.json`(D4, 단말 참조값 하위 키만. 기관 HMAC 주 키가 아니다), `control_agent/tls/server.key`(D4, 업무망 에이전트 수신 서버 인증서), `core/keys/boundary_shared_signing.json`(r2-dev-a, 기관 공용 경계 키), `core/keys/core_to_egress.json`, `core/keys/hmac_key.json`(D2 부터 키 판 ID 포함, 교체는 `lab.tools.rotate_hmac`), `core/keys/inst_cert_signing.json`, `core/keys/store_key.json`(r2-dev-b, 저장소 봉인), `core/keys/telemetry.json`, `core/tls/server.key`(D4, core 단말 수신 8088 서버 인증서), `dlp/keys/dlp_hmac.json`, `egress/keys/core_to_egress.json`, `egress/keys/telemetry.json`, `iam/keycloak.env`(r2-dev-c, lab 계정 비밀번호, `--profile iam` 일 때만), `node_int/evidence_signing.json`, `pathmon/keys/telemetry.json` |
| term-1 | `agent/tls/device.key`(D4, 모의 에이전트가 보고에 내는 단말 인증서 열쇠), `terminal/keys/user-001.json`, `terminal/login/accounts.json`(D2, 화면 로그인 scrypt 대조값. 비밀번호 원문 없음), `terminal/tls/device.key`(D4, 단말 인증서 열쇠 TERM-LAB-001), `terminal/tls/noagent.key`(D4, 에이전트 없는 시험 단말 TERM-LAB-900, B-DEV 시나리오 DV01) |
| term-2 | `agent2/tls/device.key`, `terminal2/keys/user-001.json`, `terminal2/login/accounts.json`, `terminal2/tls/device.key`(D5, 단말마다 다른 인증서 TERM-LAB-002). 단말 정책 서명 열쇠·CA 열쇠는 받지 않는다. 단말 방화벽 적용기(n2sf-term-fw)는 열쇠를 읽지 않는다 |
| relay | 없음 |
| node | `node/evidence_signing.json`, `node/ohttp_private.json` |
| 관리 PC(어느 VM 에도 보내지 않음) | `admin/keys/audit_hmac.json`(D2, 정책 서명 조작 기록 사슬), `admin/keys/policy_signing.json`(정책 묶음과 서명 단말 정책(D5) 서명, 호스트 도구 `lab.tools.policy`·`lab.tools.terminal_ctl`·`n2sf.ps1` 만. control 이 서명한 2인 승인서가 있는 초안만 서명한다), `admin/pki/ca.key`(D4, 시험 CA 열쇠. 단말·서버 인증서 발급과 폐기 목록 서명. D5 인증서 폐기 동작은 이 PC 에서 폐기 목록을 다시 서명한다), `issuer/issuer_key.json`(시험 발급자. Keycloak 을 쓰면 쓰지 않음) |

공개 검증 자료(`rings/*.json`, `oidc/jwks.json` 등)는 각 구성요소 폴더에 함께 들어 있다. 단말 사슬(D4)의 공개 자료는 `tls/ca.pem`(시험 CA), `tls/server.pem`·`tls/device.pem`(인증서), `tls/crl.pem`(폐기 목록, core·control_agent), `agent/profile.json`(기준 방화벽 프로필)이다. term-1·term-2 는 지금 같은 단말 인증서(TERM-LAB-001)를 받는다. 폐기 목록을 바꿔 넣으면 core·에이전트 수신이 재기동 없이 다시 읽는다. 승인서 검증 링 `rings/policy_approval.json` 은 control 과 관리 PC(`admin/rings/`)에 있다. 재개 검증 링 `rings/policy_resume.json`(core·pathmon·control)에는 재개 전용 열쇠만 있고, 정책 묶음 열쇠가 섞이면 서비스가 기동하지 않는다.

## 이관 절차(열쇠·형식이 바뀐 판으로 올릴 때)

r2-dev-a·b·c 에서 열쇠 파일(기관 공용 경계 키, 저장소 봉인 열쇠, 위임 열쇠, 재개 전용 열쇠, Keycloak 비밀번호)과 저장 형식(정책 묶음 판 4 의 발행 번호, 상태 파일 판 3 의 해시 사슬, 봉인 저장소)이 바뀌었다. 옛 상태 폴더를 고쳐 쓰지 않는다. **새 상태 디렉터리로 다시 프로비저닝하고 모든 구성요소를 함께 전환한다.** D1 에서도 계약이 바뀌었다(정책 묶음 판 5, 외부용 확인서 계약 xcert_version "1"·스키마 판 3, 노드 처리 증거 스키마 판 2, 텔레메트리 이벤트 판 3, 외부 노드 공용 식별자 node-01). 모든 VM 묶음을 같은 커밋으로 다시 만든다. D2 에서는 판정 기록 판 3(반입 라벨·키 판 ID·응답 내용 비판정 칸), 등급 이력 원장 `grade_history.jsonl`, 관리 조작 기록 사슬(`admin_audit.jsonl`, 키 `audit_hmac.json`), 기관 참조 HMAC 열쇠 형식(`{"kid", "key"}`), 단말 화면 로그인 대조값이 더해졌다. D3 에서는 정책 묶음 판 6(승인서·범위표 해시·승인 목록 근거), control 의 2인 승인서 열쇠(`policy_approval_signing.json`)와 초안·판 보존 폴더(`control_data/policy_drafts`, `control_data/policy_archive`)가 더해졌다. D4 에서는 정책 묶음 판 7(단말 상태 칸 terminals: 강제·heartbeat 시한·보고 주기·기준 프로필 해시), 시험 CA·단말·서버 인증서와 폐기 목록(`*/tls/`), 업무망 에이전트 수신(control_agent, gw 10.10.1.12:8089)과 단말 상태 등록부(`state/terminals`, gw 쓰기 폴더), 단말의 모의 에이전트(terminal_agent, 쓰기 폴더 `state/runtime/agent`)가 더해졌다. 판 4·5·6 묶음은 그대로 읽는다(단말 상태 칸이 없으면 강제 켬·시한 60초 기본값). 판 1·2 판정 기록과 옛 `hmac_key.json`(키 판 ID 없음, HMAC-01 로 읽음)은 그대로 읽는다. 관리 PC 의 `pc-state/login/terminal.env` 는 단말 화면 계정(lab-user·lab-experimenter) 비밀번호로, `n2sf.ps1 clip user` 만 읽고 VM 으로 보내지 않는다.

1. 모든 VM 에서 서비스를 내린다(`docker compose down`). gw 는 서비스 → 저장소 닫기 순서.
2. 관리 PC 에서 새 폴더로 provision 하고 VM 별로 나눈다: `python -m lab.tools.provision --out state_new` → `python -m lab.tools.vm_state split --master state_new --out dist_state` → `python -m lab.tools.vm_state check --root dist_state`.
3. 각 VM 의 옛 `state/` 를 통째로 옮겨 두고(`mv state state_old`), `dist_state/<vm>/` 을 `state/` 로 복사한다. gw에서 `sudo mkdir -p secure/sealed_audit`를 실행한다. Linux VM 에서는 컨테이너가 uid 10001 로 돌므로 쓰기 폴더의 소유자를 맞춘다. gw `sudo chown -R 10001:10001 state/policy_status state/control_data state/runtime state/terminals secure/sealed_audit`, term `sudo chown -R 10001:10001 state/runtime`, relay·node `sudo chown -R 10001:10001 state/obs state/runtime`.
4. 이미지를 다시 만들고(`docker compose build`) 모든 VM 을 같은 판으로 함께 올린다. 한 VM 만 새 판이면 서명·형식이 맞지 않아 닫힌다(실패는 외부로 보내지 않는다).

서비스 이미지의 기본 목표는 `runtime`이다. 단말 실습은 `terminal`, C08 실습은 릴레이의 `relay-test`에서만 실행한다. 실습을 마친 릴레이에는 `N2SF_RELAY_TARGET=runtime`, `N2SF_RELAY_IMAGE=n2sf-relay:local`로 서비스 이미지를 지정한다. 시험 발급·프로비저닝은 관리 호스트에서 실행한다.

기존 감사 폴더의 행을 계속 읽으려면 기존 봉인 열쇠와 함께 `S_STORE`로 기존 경로를 지정한다. 3판 사슬과 마지막 표식은 함께 보관한다. 새 열쇠를 발급한 환경에서는 새 감사 폴더를 사용한다. core·pathmon·control은 정지·재개 파일을 함께 쓰며, 묶음 및 재개 서명은 각 공개키로 검증한다.

기존 정책 상태를 이어 쓰는 배포에서는 서비스가 중지된 동안 `state/policy_live/policy_status.json`을 `state/policy_status/policy_status.json`으로 옮기고 재개 검증 키와 서비스 런타임 표식을 함께 보존한다. 컨테이너의 `/policy`는 읽기 전용이고 `/data/policy-status`는 정지·재개 기록용이다. 호스트에서 직접 띄울 때도 `N2SF_POLICY_LIVE_DIR`과 `N2SF_POLICY_STATUS_DIR`을 따로 지정한다.

봉인 저장소의 마지막 표식 뒤 완전한 행 한 개는 기동 시 순번·직전 해시·AEAD 검증을 통과하면 자동으로 반영된다. 쓰다 끊긴 끝줄이 있으면 core를 정지하고 저장소 전체를 백업한 뒤 다음 복구 방법 중 하나를 실행한다. 호스트 명령의 첫 경로는 `S_STORE`에 맞춘다. 서비스 이미지는 같은 Compose 프로젝트의 감사 볼륨과 열쇠 마운트를 사용한다. core와 복구 도구는 같은 폴더를 동시에 열 수 없다. 사슬 중간이 변조되었거나 행이 누락되면 검증된 백업을 확인한다.

```sh
docker compose stop gateway_core
# core와 같은 파일 잠금을 사용하는 Linux 호스트에 파이썬 환경이 있는 경우
python -m backend.gateway.core.repair_records ./secure/sealed_audit ./state/core/keys/store_key.json
# 서비스 이미지로 복구하는 경우
MSYS_NO_PATHCONV=1 docker compose run --rm --no-deps -T gateway_core \
  python -m backend.gateway.core.repair_records /data/audit /state/keys/store_key.json
# 복구가 성공한 경우
docker compose start gateway_core
```

Windows Docker Desktop에서는 서비스 이미지로 복구한다. 봉인 저장소의 잠금 폴더는 첫 개방 시 파일 잠금 환경을 기록한다. 같은 환경에서는 프로세스가 종료되면 다시 열 수 있다. core는 기동 시 사용 중인 잠금을 `N2SF_STORE_LOCK_WAIT_SECONDS`(기본 5초, 0이면 즉시 거부) 동안 다시 시도한다. 복구 도구는 즉시 거부한다.

잠금 환경이 다르다는 오류가 나면 core와 실행 중인 복구 도구를 끄고 감사 폴더를 백업한 뒤 `.verdict-store.lock` 폴더를 옮기고(삭제하지 않는다) core와 같은 환경에서 다시 연다. 백업·이관 때 `.verdict-store.lock`은 복사하지 않는다. Windows와 Linux 사이의 저장소 이관은 core를 중지하고 백업한 뒤 봉인 파일과 숨김 사슬 표식을 새 경로에 복사해 진행한다.

`/healthz`의 `ok`를 확인한다. 쓰기 실패 래치나 미완료 PC02 정지가 남으면 `ok=false`이며 Compose도 비정상으로 표시한다. `N2SF_STORE_RECHECK_SECONDS`(기본 5초)가 지나면 `/healthz`가 봉인 사슬을 읽기 전용으로 재검증하고 성공 시 쓰기 실패 래치를 해제한다. 관제의 텔레메트리 전달 표에서 봉인 저장소 쓰기 실패 여부와 PC02 미완료 수를 확인할 수 있다.

Keycloak의 개발 모드, 내장 DB, 공개 클라이언트의 직접 비밀번호 발급은 `iam` 실습 설정이다. 운영 발급자의 서명 키 지문은 독립 경로로 받아 고정한다. 검증 스크립트는 지정된 지문을 대조하고 다른 지문을 주면 같은 서명 토큰이 거부되는지 확인한다.
5. 전환을 확인하고 조직의 보존 절차에 따라 `state_old/`와 이전 감사 저장소를 보관한다. 예전 감사 파일을 읽는 동안에는 이전 봉인 열쇠가 필요하다.

## 다중 VM 모의(실제 VM 이 아님)

`bash scripts/multivm_sim.sh` 는 이 PC 의 Docker Desktop 한 대에서 VM 하나를 compose 프로젝트 하나(`n2sf-sim-gw`·`-term`·`-relay`·`-node`)로 흉내 낸다. VM 덮어쓰기(`vm/<vm>/compose.override.yml`)와 `.env.example` 은 그대로 쓰고, `vm/sim/<vm>.yml` 이 macvlan 망만 같은 대역·고정 IP 의 Docker **internal 브리지**로 바꾼다(Docker Desktop 의 macvlan 은 호스트 LAN·VirtualBox 망에 붙지 않는다). 각 프로젝트에는 `vm_state split` 으로 나눈 그 VM 의 상태 폴더만 붙고, 스크립트가 다른 VM·관리 PC 의 열쇠가 없음을 확인한 뒤 모의 위에서 22건을 돌린다. `guard.nft` 는 gw 호스트를 흉내 낸 NET_ADMIN 컨테이너(같은 NIC 이름, 포워딩 켬)에 `nft -c -f` 로 검사하고 실제로 적용해 허용·금지 흐름을 probe 로 확인한다.

모의와 실제 VM 의 차이: 커널·VM 이 하나(Docker Desktop 의 WSL2 VM)이고, VirtualBox 어댑터·macvlan·무차별 모드·NAT 포트 전달·시계 차이·VM 별 디스크 암호화가 없다. 모의의 internal 브리지는 대역 밖 주소의 넘기기를 Docker 가 먼저 막으므로, guard 자체의 넘기기 차단은 internal 이 아닌 두 망(NAT 자리, 새 NIC 자리)에서 따로 보인다. gw 호스트 모의의 netfilter 는 앱 컨테이너 경로에 끼지 않는다(실제 VM 에서도 macvlan 주소는 호스트 netfilter 를 지나지 않는다). 실제 VM 검증은 `virtualbox/` 와 VM 별 README 의 순서를 따른다.

`vm/sim/guard.yml`의 NET_ADMIN 컨테이너는 호스트 방화벽 규칙을 확인하는 모의 전용이다. A01은 별도의 앱 경로에서 확인한다.

## 실제 VM 5대 배포 도구와 리허설 모의

이미 있는 VM 5대에 새 게이트웨이를 올리고 시연을 조작하는 PC 도구는 `virtualbox/n2sf.ps1` 이다(하위 명령, 설정, 처음 한 번 할 일, 묶음과 열쇠: `virtualbox/README.md`). 묶음은 위 'VM 별로 받는 열쇠' 표대로 VM 마다 그 VM 의 상태만 담고, 관리 PC 전용 열쇠(`admin/`, `issuer/`)는 `dist/pc-state/` 에만 둔다. 정책 판 바꾸기(회귀, 경로 ②)는 관리 PC 에서 서명해 gw 의 운영 중 정책 폴더로 보내고, 토큰은 관리 PC 에서 발급해 실행 때 표준 입력으로만 넘긴다.

`bash scripts/vm_rehearsal.sh` 는 이 PC 에 VirtualBox 가 없을 때 같은 도구를 시험하는 리허설 모의다. `vm/sim/rehearsal/compose.yml` 이 "VM 호스트" 특권 컨테이너 5대(gw, term1, term2, relay, node)를 띄우고, 각 호스트 안에서 dockerd·sshd 가 돈다. 실행기는 `powershell.exe -File deploy/virtualbox/n2sf.ps1 -Config deploy/vm/sim/rehearsal/rehearsal.config.json <명령>` 으로 doctor → build → push → up → status → check → regress(22 일치) → token → (단말 화면 L1·L2, termui 가 커밋돼 있을 때) → attack R01 → send R01(D-DRF) → wait suspended → send APV(B-APV) → resume(두 관리자) → send OK(PASS) → observe relay(암호문만) → attack off → 정책 초안 2인 승인·PC 서명 → 단말 제어(terminal status → terminal probe term2 base(E04) → terminal isolate term2 → wait → probe isolate(E01) → send OK → terminal release term2 → wait → probe base) → down 을 하고(GPT-2 가중치가 있으면 regress 뒤에 model test·mock·gpt2 를, Gemma 3 가중치도 있으면 model gemma3 로 바꿔 단말 화면·R01 을 Gemma 3 에서 하고 attack off 뒤 model gpt2 로 되돌려 send OK 를 한 번 더 한다) `=== vm_rehearsal 결과 fail=N` 을 낸다. 시작 상태에는 옛 실습 자리표시(옛 `~/n2sf-lab` compose·서비스, gw 의 열린 옛 저장소 자리)가 있어 install 의 내리기·보관·전환을 함께 시험한다. 모든 자원에 실행 소유 표식을 붙이고 `--down` 은 자기 컨테이너·망·볼륨만 지운다. 모의 호스트 이미지 `n2sf-rh-host:local` 은 캐시로 남긴다.

| 항목 | 실제 VirtualBox VM | 리허설 모의 |
|---|---|---|
| VM | VirtualBox VM 5대(Ubuntu Server 24.04.5), VM 마다 커널 | Ubuntu 24.04 특권 컨테이너 5대가 Docker Desktop(WSL2)의 커널 하나를 함께 쓴다. 안의 docker-ce 28.5.2, Compose 2.40.3(실제 VM 과 같은 Compose 판) |
| CPU·메모리 | 1 vCPU. 실제 VM 시작값(NFR-ENV-08)과 같게 gw 5120MB, term1 1536MB, term2·relay 768MB, node 2048MB(GPT-2) 또는 3072MB(Gemma 3, 설정의 model 이 gemma3 일 때. vm-prepare 뒤) | `cpus: 1`(CFS 할당량)과 같은 메모리 한도(Gemma 3 가중치가 있으면 node 3072MB, 없으면 2048MB). 컨테이너 안에서는 PC 의 CPU 수가 보여 torch 가 여러 스레드를 띄우고 할당량에 막히므로 node 에만 `vm/sim/rehearsal/node-threads.yml`(OMP_NUM_THREADS=1, 실제 1 vCPU 와 같은 스레드 수)을 더한다 |
| 관리 SSH | NAT 어댑터 포트 전달 127.0.0.1:2231~2235 | 모의 호스트의 22 를 127.0.0.1:2231~2235 로 공개. VM 마다 따로인 NAT 자리 망(enp0s3) |
| SSH 열쇠·sudo | 사용자 열쇠, sudo 는 비밀번호(push 때 물음) | 실행마다 새로 만드는 모의 전용 열쇠(.run, 커밋 안 함), sudo 비밀번호 없음(모의만) |
| 내부 네트워크 | VirtualBox 내부 네트워크 n2sf-pub·ext·cloud(무차별 모드 모두 허용) | Docker internal 브리지 n2sf-rh-pub·ext·cloud(같은 대역, 브리지 쪽 주소 없음), 호스트 NIC 무차별 모드, NIC 이름 enp0s3/8/9/10 |
| 안쪽 macvlan | `vm/<역할>/compose.override.yml` 그대로 | 같은 파일 그대로(veth 위 macvlan, ipvlan 대체 없음). Docker internal 망은 대역 밖 주소를 넘기지 않으므로 바깥 망 대역을 실제와 같게 둔다. 그래서 `scripts/multivm_sim.sh` 와 동시에 돌리지 않는다(실행기가 먼저 확인) |
| 관리망 | host-only 192.168.60.0/24. PC 192.168.60.1 이 control 192.168.60.10:8087 에 바로 닿는다 | internal 망 192.168.60.0/24 와 상태 없는 TCP 중계(mgmtpc, socat, 192.168.60.1)로 PC 127.0.0.1:18087 에서 연다 |
| 차단 규칙 | gw·term 에 n2sf_guard(설치 때 적용), gw ip_forward=0 | 같은 `vm/common/guard.nft` 를 gw·term 모의 호스트에 적용, gw ip_forward=0. 호스트 사이 격리는 Docker 망이 대신한다 |
| 인터넷 | gw·term 막힘, relay·node 는 NAT | 같음(NAT 자리 망은 바깥에 닿고, gw·term 에는 같은 guard 규칙이 적용된다). 설치는 어디서도 인터넷을 쓰지 않는다 |
| 옛 실습 | 실제 옛 `~/n2sf-lab`(옛 compose·이미지, gw 의 gocryptfs 저장소) | busybox 자리표시 이미지로 만든 옛 compose·서비스, gw 는 bind mount 로 만든 '열린 저장소' 자리(gocryptfs 아님) |
| 단말 화면 | term1 소켓 → NAT SSH 유닉스 소켓 전달 → 127.0.0.1:8090 | 같은 방식 → 127.0.0.1:18090 |
| 단말 방화벽 적용기(D5) | term VM 호스트 서비스 `n2sf-term-fw`(systemd, root 소유 사본 `/usr/local/lib/n2sf/term-fw.py`, nsenter 로 단말 컨테이너 망에 nftables) | 같은 사본·같은 인자를 모의 호스트 안에서 `setsid` 로 띄운다(모의 호스트에 systemd 가 없다). 다중 VM 모의(`multivm_sim.sh`)와 Docker Compose 는 NET_ADMIN 하나만 가진 `terminal_fw` 컨테이너 |
| 그 밖 | 시계 차이, VBox NEM, VM 디스크 | 없음 |

## 고친 여섯 곳

`virtualbox/README.md` 의 표에 가이드 원문, 실제로 필요했던 것, 반영 파일을 적었다.

## 올리는 순서

1. 원본 VM: 단일 VM 22건 일치 확인 → `bash deploy/vm/common/install-host.sh` → 스냅샷 `single-vm-verified`.
2. PC: `deploy/virtualbox/create-vms.ps1` → `check-vms.ps1` → 다섯 대 켜기.
3. PC: 위 '이관 절차' 2번으로 VM 별 상태를 만들어 각 VM 으로 보낸다(관리 PC 전용 열쇠는 보내지 않는다).
4. 각 VM: `deploy/vm/<역할>/README.md` 순서. gw 는 저장소를 연 뒤 서비스, 나머지는 순서 상관없음.
5. PC: 시나리오 실행기(다중 VM 가이드 Phase 8), 관측 수집기(`python -m lab.tools.collect_observations --mode vm ...`).

이미 만들어 둔 VM 5대에 새 판을 올릴 때는 3·4번을 PC 도구로 한다: `n2sf.ps1 doctor` → `vm-prepare` → `build` → `push` → `up` → `check` → `regress`(`virtualbox/README.md`).

## 검사

```bash
bash deploy/check.sh          # 정적(데몬 불필요)
bash scripts/docker_check.sh  # 단일 PC Docker 실검증(22·15·경로표·화면)
bash scripts/iam_check.sh     # Keycloak 실검증(--profile iam)
bash scripts/multivm_sim.sh   # 다중 VM 모의
bash scripts/vm_rehearsal.sh  # 실제 VM 배포 도구 리허설 모의(multivm_sim 과 동시에 돌리지 않는다)
```

중단된 Docker Compose, Keycloak, 다중 VM 검증, 리허설 모의는 실행을 종료한 뒤 각각 `bash scripts/docker_check.sh --down`, `bash scripts/iam_check.sh --down`, `bash scripts/multivm_sim.sh --down`, `bash scripts/vm_rehearsal.sh --down`으로 정리한다. 각 명령은 실행 소유 표식이 일치하는 컨테이너와 망(리허설 모의는 볼륨도)을 정리한다. 자원이 없으면 소유 표식 기록 전에 남은 빈 검증 폴더도 정리할 수 있다. 이미 정리가 끝난 경우에는 `정리할 것 없음`과 함께 종료 0을 반환한다.

`check.sh` 는 `single-vm`, `single-vm+iam`, `single-vm+ops`, `single-vm+gpt2`, `single-vm+gemma3`, `gw`, `term`, `relay`, `node`, `node+gpt2`, `node+gpt2+mock`, `node+gemma3`, `gw+sim`, `term+sim`, `relay+sim`, `node+sim`, `sim-guard`, `term+ui`(docker-compose.yml 에 `terminal_ui` 가 있을 때), `rehearsal` 이 모두 `정상` 이고, VM 안 스크립트·리허설 스크립트의 `bash -n`, 두 설정 파일, `n2sf.ps1` 의 Windows PowerShell 5.1 구문(powershell.exe 가 있을 때)이 정상이며, VM 별 서비스가 gw(control dlp gateway_core gateway_egress keycloak node_int pathmon), term(terminal), relay(relay), node(node) 로 나와야 한다.

## GPT-2 → Gemma 3 전환 근거와 DeepProve 대응 메모

노드 모델은 GPT-2 124M(`compose.gpt2.yml`), Gemma 3 270M-it(`compose.gemma3.yml`), 모의 모델 중에서 고른다(`virtualbox/n2sf.ps1 model gpt2|gemma3|mock`). 게이트웨이의 판정 의미, 반입 판정 순서, 질문 틀(`[입력]` 표지)은 바꾸지 않았다.

### 무엇을 봤나

- 2026-12-04 실제 경로(업무 단말 → 게이트웨이 → OHTTP → 노드, PC 6건·VM 7건, 판정은 모두 PASS)에서 GPT-2 의 답이 이상했다.
  - "What is the capital of France?" 에 `[입력] What is the capital of France? [입력] What` 처럼 질문을 되풀이했다.
  - 영어 문장 앞부분을 주면 이어 쓰기는 됐다("The main purpose of a firewall is" → "to prevent the user from accessing the internet.").
  - 한글 질문은 끝 글자가 깨졌다.
- 2026-12-06 단일 PC Docker(node 는 CPU 1개 할당량·3072MB)에서 같은 질문 5개를 같은 순서로 보내고 노드 모델만 바꿨다. 다섯 건 모두 PASS 였다.
  - GPT-2 는 다섯 건 모두 `[입력]` 표지(또는 그 조각)나 질문을 되풀이했다. 영어 질문 두 건도 `입력신은 …` 처럼 게이트웨이 틀의 한국어 역할 문장 조각을 이어 썼고, 세 건은 깨진 글자(�)로 끝났다.
  - Gemma 3 는 네 건이 질문에 맞는 모양의 답이었다(프랑스 수도 Paris, 방화벽 목적, 한 문장 요약, 한국어 한 문장). 감정 분류 한 건은 한 단어로 답했지만 틀렸다(`Negative`).
  - 걸린 시간(업무 단말 화면 값): GPT-2 3.4~10.9초, Gemma 3 0.9~3.9초. 노드가 건강해지기까지 GPT-2 29초, Gemma 3 41초. 가중치를 읽은 뒤 node 메모리 사용은 GPT-2 약 0.34GiB, Gemma 3 약 1.5GiB.
  - 리허설 모의(node 호스트 CPU 1개 할당량)의 `model test`(문서 D-1001 첨부 + "짧게 요약해 주세요.", PC 에서 잰 값으로 SSH 1~2초 포함): GPT-2 7.7~9.5초, Gemma 3 12.9~16.3초. Gemma 3 는 긴 프롬프트 뒤 한국어 요약을 64토큰까지 쓰기 때문이다. 어휘가 262,144 라 출력층이 커서 토큰마다 GPT-2 보다 느리다.
  - 실제 VirtualBox VM(1 vCPU)에서의 Gemma 3 응답 시간은 아직 재지 않았다. 발표 전에 `n2sf.ps1 model test` 와 업무 단말로 잰다.

### 왜 GPT-2 의 답이 깨지나

- GPT-2 는 대화용이 아니라 영어 이어 쓰기 모델이다. 게이트웨이는 질문을 한국어 역할 문장과 `[입력]…[/입력]` 틀로 감싸 보낸다(`backend/gateway/core/manifest/renderer.py`). GPT-2 는 그 틀의 모양을 따라 쓴다.
- 답이 32토큰 근처에서 잘리는 것은 모델과 무관한 노드 설정이었다.
  - 업무 단말과 게이트웨이는 `max_tokens` 를 보내지 않는다. 예전 노드는 엔진을 상한 없이 불렀고, GPT-2 엔진의 기본값은 최대 48토큰·최소 32토큰이다.
  - 그래서 GPT-2 의 답은 늘 32~48토큰이다. 한글은 한 글자가 2~3토큰이라 마지막 글자가 토큰 중간에서 잘려 �가 된다.
  - 이제 노드는 요청 본문의 `max_tokens` 를 엔진에 그대로 넘긴다(`backend/node/runtime.py`). Gemma 3 는 본문에 값이 없으면 64토큰까지 쓰고, 최소 길이 없이 끝 토큰에서 멈춘다.
  - GPT-2 의 출력은 바꾸지 않았다. EV04 기대값이고 비교의 기준선이다.

### 왜 Gemma 3 270M-it 하나인가

- DeepProve 논문(IACR ePrint 2026/1112)이 one-shot 증명으로 다루는 모델은 GPT-2 와 Gemma 3 이다. 그중 Gemma 3 는 270M 이다. 1B 는 증명 메모리 때문에 대상이 아니다.
- 지시 학습판(-it)이라 chat template 을 적용하면 답의 **모양**(질문에 대한 짧은 답)이 나온다.

### 한계

- 해결되는 것은 답의 모양이다. 사실 정확도는 낮다.
  - 모델 카드 값: IFEval 51.2, HellaSwag 37.7. 복잡한 대화용 모델이 아니다.
  - 12-06 비교에서도 감정 분류를 틀렸다. 응답이 GPT-2 보다 "비교적 정상" 이라는 것이고, 답의 정확도는 보장하지 않는다.
- 270M 의 한국어 품질은 공개 자료가 없다. 시연에는 짧은 영어 지시형 과제(분류, 추출, 한 문장 요약)를 쓴다.
- Gemma 3 를 쓰면 node VM 메모리는 3072MB 로 둔다. `n2sf.ps1 vm-prepare` 가 설정의 model 에 맞춰 정하고, doctor 가 맞지 않으면 알린다.

### 노드에서 한 것(`backend/node/serving/engine.py` `HfChatEngine`)

- 공통 안전 조건은 GPT-2 와 같다. safetensors 만 읽고 `trust_remote_code=False`, `local_files_only=True` 로 둔다. 고정 리비전과 sha256 을 대조하고 탐욕 디코딩을 하며 float32 로 읽는다. 저장소의 `generation_config.json`(top_k·top_p)은 쓰지 않는다.
- 받은 본문의 `[입력]`/`[/입력]` 표지를 벗겨 사용자 질문만 user 메시지로 넣는다. 그다음 토크나이저의 chat template(`add_generation_prompt=True`)을 적용한다. 게이트웨이 틀의 역할 문장(system)은 넣지 않는다. 표지가 없으면 본문 전체를 user 메시지로 쓴다.
- `<end_of_turn>`(106)과 eos(1) 둘 다에서 멈추고, 출력에 특수 토큰을 남기지 않는다.
- 출력은 64토큰 이하로 둔다. 템플릿을 적용한 프롬프트와 출력을 합해 256토큰 이하로 둔다(아래 용량 256).
  - 넘으면 앞부분부터 자른다.
  - 자른 사실은 노드 기록에 토큰 수만 남긴다(원문 없음).
- 표지 벗기기와 템플릿 적용은 **모델 입력을 만들 때만** 한다. 노드가 받은 본문(표지 포함)으로 계산하는 요청 해시, 사전 확인(N-DIG), 처리 증거의 `request_digest` 는 그대로다. 이 전처리는 `request_digest` 의 대상이 아니다.
- 시간 제한: 모든 구간(단말 화면, 게이트웨이 송신부, 릴레이, 노드)은 20초(`N2SF_HTTP_TIMEOUT`, `lab/config.py`)이다. 측정값이 짧은 질문 4초 안, 문서 첨부 요약 16.3초로 20초 안이라 늘리지 않았다. 시간 초과는 계속 닫힘(fail-closed)이다. 그 요청은 오류로 끝나고 답은 전달되지 않는다. 실제 VM 에서 18초를 넘으면 모든 VM 의 `N2SF_HTTP_TIMEOUT` 을 함께 늘리거나 GPT-2 로 되돌린다(가이드 9-6).

### DeepProve 대응 메모(나중 증명용. 이번에 증거 형식은 바꾸지 않았다)

| 항목 | 논문·모델 값 | 우리 쪽 대응 |
|---|---|---|
| 증명 용량(표 2, 16코어·128GB) | 64 = 57.59GiB·2.08분, 128 = 69.54GiB·2.71분, 256 = 96.59GiB·4.03분, 512 = OOM | 템플릿을 적용한 프롬프트와 출력을 합해 256토큰 이하로 둔다 |
| 12비트 양자화 코사인 유사도 | Gemma 3 0.9587, GPT-2 0.9966 | 노드의 float32 출력과 증명 쪽 출력이 다를 수 있다. 비교는 토큰 단위로 한다 |
| 끝 토큰(EOS) | 가중치 경로는 `config.json` 의 `eos_token_id`(1)만 본다. 그래서 `<end_of_turn>`(106)에서 멈추지 않는다 | 노드 생성은 106 과 1 둘 다에서 멈춘다. 비교 도구는 뒤따르는 토큰 허용(match-with-trailing)으로 맞춘다 |
| 어휘 크기 | 262,144 | logits 를 뽑으면 한 토큰에 float32 로 약 1MiB(262,144 × 4바이트)다. 64토큰이면 약 64MiB 라 추출 파일이 매우 크다 |
| 증명 표본의 프롬프트 | 모델이 실제로 본 입력이 필요하다 | 템플릿을 적용한 뒤의 프롬프트(`HfChatEngine.prompt_text`)를 표본에 기록해야 한다. `request_digest` 는 받은 본문 기준이라, 두 값을 잇는 기록을 증거와 별도로 둬야 한다 |
| 메모리 | — | node 3072MB 권장(실측 사용 약 1.5GiB) |

### 가중치·토큰·라이선스

- 고정값: google/gemma-3-270m-it 리비전 `ac82b4e820549b854eebf28ce6dedaf9fdfa17b3`, `model.safetensors` sha256 `700b710a…afab`, 536,223,056바이트(`backend/node/serving/engine.py` `PINS["gemma3"]`, `docs/versions.md`). 공식 저장소의 LFS oid 와 대조했다.
- 이 저장소는 게이트(gated)다. 모델 페이지에서 약관에 동의한 계정의 Read 토큰이 필요하다.
  - 토큰은 PC 의 `HF_TOKEN` 환경 변수나 `%USERPROFILE%\.cache\huggingface\token` 에서만 읽고 내려받기 요청에만 쓴다.
  - `n2sf.ps1 build` 는 컨테이너에 환경 변수 이름이나 읽기 전용 파일 마운트로만 넘기고, 출력에서 토큰 꼴을 가린다.
  - 이미지 층, VM 묶음, 로그, 커밋에는 토큰이 없다. 401·403 이면 "모델 페이지에서 약관에 동의하고 Read 토큰을 저장하세요" 라고 알린다.
- 라이선스는 Gemma Terms of Use 다.
  - 재배포할 때는 약관 3.1 을 따른다. 사용 제한 조항을 함께 넘기고, 약관 사본을 주고, 고친 파일에는 고쳤다는 표시를 하고, "Gemma is provided under and subject to the Gemma Terms of Use found at gemma.ai/resources/terms" 고지를 붙인다.
  - 이 저장소에는 가중치를 넣지 않는다(`.gitignore`). VM 묶음은 팀 내부 VM 으로만 보낸다.

### GPT-2 계열로 버티는 대안(이번에는 구현하지 않음)

| 안 | 내용 | 조건 |
|---|---|---|
| A. 프롬프트 설계 | 노드에서 GPT-2 입력을 이어 쓰기 꼴(예: 질문 뒤에 답 머리말)로 바꾼다 | 승인 해시는 그대로다. 답의 정확도는 여전히 낮고, 증명 표본에는 바꾼 뒤의 프롬프트를 기록해야 한다 |
| B. vicgalle/gpt2-alpaca-gpt4 | GPT-2 를 지시 데이터로 미세 조정한 판 | 가중치 해시가 달라 승인 모델을 다시 등록한다(고정 리비전·해시 새로). 학습 데이터의 이용 조건(비상업 여부)을 확인해야 한다 |
| C. skt/kogpt2-base-v2 | 한국어 GPT-2 | 다시 등록한다. 라이선스 CC BY-NC-SA 4.0(비영리·동일 조건)을 확인해야 한다. 대화용 모델이 아니다 |

### 출처

- DeepProve 논문: IACR Cryptology ePrint Archive 2026/1112(표 2 증명 용량, 12비트 코사인, one-shot 대상 모델).
- 모델 카드: Hugging Face `google/gemma-3-270m-it`(벤치마크 값, chat template, 끝 토큰).
- [Gemma Terms of Use](https://gemma.ai/resources/terms/) 3.1 재배포 조건과 [Gemma Prohibited Use Policy](https://gemma.ai/resources/prohibited-use/).
