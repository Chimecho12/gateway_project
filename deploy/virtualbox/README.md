# deploy/virtualbox — VM·망 만들기(호스트 PC, PowerShell)

다중 VM 결과보고서(2026-12-02)의 주소와 고친 여섯 곳을 반영한 VirtualBox 명령이다. 원본 VM `n2sf_lab` 에서 단일 VM 22건이 일치한 뒤 스냅샷 `single-vm-verified` 를 찍고 시작한다.

| VM | CPU/메모리 | 어댑터 | SSH(호스트) |
|---|---|---|---|
| n2sf-gw | 1 / 5120MB | NAT, n2sf-pub, n2sf-ext, host-only(n2sf-mgmt) | 127.0.0.1:2231 |
| n2sf-term1 | 1 / 1536MB | NAT, n2sf-pub | 127.0.0.1:2232 |
| n2sf-term2 | 1 / 768MB | NAT, n2sf-pub | 127.0.0.1:2233 |
| n2sf-relay | 1 / 768MB | NAT, n2sf-ext, n2sf-cloud | 127.0.0.1:2234 |
| n2sf-node | 1 / 2048MB | NAT, n2sf-cloud | 127.0.0.1:2235 |

내부 네트워크 어댑터는 모두 무차별 모드 "모두 허용"(macvlan 이 NIC 하나에 MAC 여러 개를 쓴다). 관리망은 PC 192.168.60.1, control 192.168.60.10, 게이트웨이 표기 192.168.60.254(아무에게도 주지 않음).

## 순서

```powershell
# 0) 원본 VM 안에서(복제 전, 인터넷 되는 상태): 차단 규칙·무차별 모드 서비스·netplan 설치
#    bash deploy/vm/common/install-host.sh
# 1) 원본을 끄고 PC 에서
powershell -ExecutionPolicy Bypass -File deploy\virtualbox\create-vms.ps1
powershell -ExecutionPolicy Bypass -File deploy\virtualbox\check-vms.ps1
# 2) 다섯 대 켜기
foreach ($n in "n2sf-gw","n2sf-term1","n2sf-term2","n2sf-relay","n2sf-node") { & "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" startvm $n --type=headless }
# 3) 각 VM 에서 deploy/vm/<gw|term|relay|node>/README.md 순서
```

## 고친 여섯 곳(다중 VM 결과보고서 8장)과 반영 위치

| # | 가이드 | 실제로 필요했던 것 | 반영 |
|---|---|---|---|
| 1 | VirtualBox 무차별 모드만 설정 | VM 안쪽 NIC 도 무차별 모드. 재부팅해도 유지되게 서비스로 등록(복제 전에 넣으면 5대가 물려받음) | `deploy/vm/common/n2sf-promisc.service`, `install-host.sh` |
| 2 | gw CPU 2개 | Hyper-V 위 NEM 방식이면 gw CPU 1개. 점검에 VBox.log `fall back to NEM` 확인 | `create-vms.ps1`(cpus=1), `check-vms.ps1` |
| 3 | 시계 언급 없음 | 다섯 대 시각 비교·동기화(gw·term 은 차단 규칙을 잠깐 끄고). 자리 비울 때는 상태 저장 대신 끄기 | `deploy/vm/common/clock-sync.sh`, VM 별 README |
| 4 | `--natpf1=delete=ssh` | `--nat-pf1 delete ssh`(띄어 쓰기). 7.2.20 에서 `Missing or invalid argument` | `create-vms.ps1` |
| 5 | 포트 전달 호스트 IP 비움 | `ssh,tcp,127.0.0.1,<포트>,,22`. 비우면 같은 망의 다른 기기에서 SSH 접속 가능 | `create-vms.ps1` |
| 6 | `Select-String '→ 일치'` | `Select-String '→\s+일치'`(화살표 뒤 공백 두 칸) | `count-matches.ps1` |

그 밖에: gw 에서 컨테이너를 켤 때 나오는 `IPv4 forwarding is disabled` 경고는 정상이다. 여러 줄을 붙여 넣을 때는 먼저 `sudo -v` 를 하고 대화형 명령 뒤에 다음 줄을 붙이지 않는다.

## 배포·시연 PC 도구 `n2sf.ps1`(이미 있는 VM 5대에 새 게이트웨이 올리기)

위 단계로 만든 VM 5대에 새 게이트웨이를 올리고, 확인하고, 시연 중 공격과 화면을 조작한다. Windows PowerShell 5.1 에서 돈다(PowerShell 7 전용 문법 없음). 한국어가 들어 있어 UTF-8 BOM 으로 저장한다. 저장소의 줄바꿈(LF)을 5.1 이 그대로 읽으므로 `.gitattributes` 에 CRLF 예외를 두지 않는다.

```powershell
powershell -ExecutionPolicy Bypass -File deploy\virtualbox\n2sf.ps1 <명령> [인자] [-Config <설정 파일>]
```

PowerShell 은 ssh·scp·docker 를 부르는 얇은 층이다. 논리는 시험할 수 있는 두 곳에 둔다.

- PC 의 서비스 이미지 컨테이너(`docker run --rm --network none -v <저장소>:/work n2sf-lab:local python -m lab.tools.vm_bundle ...`): provision → `vm_state split` → VM 별 묶음, 정책 서명, 토큰 발급. PC 에 파이썬을 따로 깔지 않는다.
- VM 안 bash: `deploy/vm/common/install-bundle.sh`(설치), `deploy/vm/common/n2sf-vm.sh`(켜기·끄기·상태·훅·관측·정책 바꿔 넣기·토큰 파일·도달 확인).

### 설정 파일

| 키 | 실제 VM(`n2sf.config.json`) | 리허설 모의(`deploy/vm/sim/rehearsal/rehearsal.config.json`) |
|---|---|---|
| `ssh_host`, `ssh_user` | 127.0.0.1, n2sflab | 같음 |
| `vms.<vm>.port` | gw 2231, term1 2232, term2 2233, relay 2234, node 2235(NAT 포트 전달) | 같음(모의 호스트의 127.0.0.1 공개) |
| `ssh_key`, `known_hosts` | `%USERPROFILE%\.ssh\id_ed25519_n2sf`, `%USERPROFILE%\.ssh\known_hosts` | `.run/vm_rehearsal/ssh/`(모의 전용, 실행마다 새로 만듦) |
| `control_url` | `http://192.168.60.10:8087`(host-only 관리망) | `http://127.0.0.1:18087`(모의 관리망 중계) |
| `ui_port` | 8090 | 18090 |
| `model` | gpt2 | gpt2 |
| `vms.node.compose_extra` | 없음 | `deploy/vm/sim/rehearsal/node-threads.yml`(deploy/README.md 의 차이 표) |
| `dist`, `run_dir` | `dist`, `.run\n2sf-pc` | `.run/vm_rehearsal/dist`, `.run/vm_rehearsal/pc` |
| `vbox` | VBoxManage 경로, node 메모리 2048MB, VM 메모리 시작값 `memory_mb`(gw 5120·term1 1536·term2 768·relay 768·node 2048, 합계 10240MB, NFR-ENV-08), host-only 192.168.60.1/24 | 없음(vm-prepare 건너뜀) |

설정에는 비밀값을 넣지 않는다(열쇠는 경로만).

### 하위 명령

| 명령 | 하는 일 | 실패 때 |
|---|---|---|
| `doctor` | ssh·scp, Docker Desktop, 설정, 열쇠, PC 디스크, 화면 자산, 가중치. 실제 VM 이면 VBoxManage, VM 5대 존재·켜짐, node 메모리, gw 4번 어댑터. 다섯 VM 의 SSH·Docker·Compose·디스크·sudo 비밀번호 여부·sshd 소켓 전달, 열쇠 암호 여부, control 접속 | `[문제]` 줄마다 고칠 방법, 끝에 `doctor: 문제 N건`, 종료 1 |
| `vm-prepare` | 실제 VM 만. 다섯 VM 메모리 시작값(설정 `vbox.memory_mb`, node 는 Gemma 3 면 3072MB), gw 4번 어댑터 host-only(주소 192.168.60.1 인 어댑터를 쓰거나 만들고 무차별 모드 모두 허용. create-vms.ps1 과 같은 방식), 다섯 대 headless 켜기. 이미 맞으면 `(건너뜀)` | 바꿀 VM 이 ACPI 종료로 120초 안에 꺼지지 않으면 멈추고 안내 |
| `build [-Force]` | 화면 자산(없을 때만, node:22 컨테이너), 이미지 4종(`n2sf-lab`·`n2sf-terminal`·`n2sf-relay-test`·`n2sf-node`), GPT-2·distilgpt2 가중치(고정 리비전, 해시 확인, 없을 때만 받음), `docker save`(VM 마다 그 VM 이 쓰는 이미지만), 묶음. 묶음이 있으면 묻지 않고 `-Force` 일 때만 다시 만든다. 다시 만들면 provision 을 새로 해 열쇠가 모두 바뀌므로 다섯 VM 모두 `push` → `up` 한다 | 인터넷·Docker 필요. 해시가 다른 가중치는 넣지 않는다 |
| `push [VM ...]` | 묶음을 VM 마다 새 전송 폴더에 동시에 복사(창 없이)하고, VM 마다 차례로 `install-bundle.sh` 실행. 끝나면 전송 폴더를 지운다 | `push: 실패 N 대(…먼저 recover, 그 뒤 push <VM>)` |
| `recover <VM> [-Unlock]` | 미완 설치(`.n2sf-installing`, `.replacing`, 설치 상태 파일)를 `.failed-<시각>` 으로 보존하고 이전 폴더를 되돌린다. `-Unlock` 은 강제 종료로 남은 `.install-lock` 도 푼다. 다른 설치가 도는 중이면(커널 파일 잠금) 아무것도 바꾸지 않고 거부한다. PC 의 `install-bundle.sh` 를 표준 입력으로 보내 실행하므로 VM 셸에 들어가지 않는다 | `-Unlock` 없이 잠금이 남았으면 종료 1 과 안내 |
| `backups` | 다섯 VM 의 보관 폴더(`old-*`, `previous`, `replacing`, `failed-*`, gw 의 `~/n2sf-audit-archive`)별 크기 조회. sudo 비밀번호를 물을 수 있다 | |
| `up`, `down` | gw → relay → node → term1 → term2 순서로 건강해질 때까지 켬(VM 마다 걸린 초), 끌 때는 반대 순서 | `<vm> 이 건강해지지 않았다(logs <vm> 로 본다)` |
| `status` | VM 별 서비스 상태·건강, node 모델(GPT-2 또는 모의 모델로 물러남), gw 운영 중 정책, term 소켓·토큰 파일, control, 전달 | 건강하지 않은 서비스가 있으면 종료 1 |
| `logs <VM> [서비스] [-Tail N]` | `docker compose logs` | |
| `check` | 다섯 VM 건강, PC → control, term1 → core 닿음, term1 → 송신부·릴레이 A·B·노드·관리망 막힘, gw 송신부 → 릴레이 A·B 닿음, 릴레이 A·B → 노드 닿음 | `check: 문제 N건` |
| `regress` | 22건(scripts/suite.sh 와 같은 순서). 정책 판은 PC 에서 서명해 gw 로 보낸다. 토큰은 PC 에서 30분짜리로 발급해 표준 입력으로만 넘긴다. 끝나면 회차 기록(FR-TST-09: VM 시각 비교·이미지 ID·정책 판·자료 해시·가상화 방식)을 `run_dir\archive` 에 남긴다 | `합계: X 일치, Y 불일치`, 종료 1 |
| `token [-Hours N] [-Clip]` | 사용자·실험자 토큰(기본 3시간)을 term1 `~/n2sf-lab/run/ui/token.json`(0640, 그룹은 SSH 사용자 그룹)에, 관리자 A(작성자)·B(승인자) 토큰을 `dist\pc-state\tokens\admin-{a,b}.txt`(현재 사용자만 읽기)에 쓴다. `-Clip` 은 하나씩 클립보드에 넣고 Enter 뒤 다음, 끝나면 비운다 | |
| `ui [-Stop] [-NoBrowser] [-Hidden]` | term1 의 유닉스 소켓을 `ssh -N -L 127.0.0.1:<ui_port>:<소켓>` 으로 전달하는 창을 띄우고(최소화, `-Hidden` 은 숨김) 단말 화면과 관제 실시간 화면(`<control>/ui/pathctl/#/live`)을 연다. `-Stop` 은 pid 파일로 그 ssh 만 닫는다 | 포트를 다른 프로그램이 쓰면 거부. 소켓이 없으면 `status`, `logs term1 terminal_ui` 안내 |
| `attack <ID>`, `attack off`, `attack status` | relay·node 컨테이너 안에서 `lab.tools.ctl` 로 훅을 켜고 끈다(경계 서비스는 외부 VM 을 제어하지 않는다). node: R01 model_swap, R02 stale_replay, R03 foreign_key, R04 skip_precheck, C07 swap_response. relay: C03 tamper_request, C04 tamper_response, C05 replay | |
| `send <ID>` | 화면 없이 term1 에서 공격·정상 요청 한 건(`lab.terminal.attack send`)을 보내고 기대 판정과 대조(예비) | 기대와 다르면 종료 1 |
| `observe relay\|relay_b\|node [clear]` | 중계자·노드가 본 것 요약(내용 형식, 읽을 수 있는 글자, 기관 식별 필드 수, 판단). `clear` 는 관측 비우기 | |
| `relay status\|stop\|start\|switch [a\|b]` | 릴레이 A·B(FR-LAB-08·FR-PTH-08). `status` 는 control 의 경로 관제에서 주 릴레이·릴레이별 PC05 창(표본·오류·p95·비캡슐)·전환 제안을 본다. `stop`·`start` 는 relay VM 실험자 콘솔로 그 릴레이를 멈추거나(drop) 되돌린다. `switch` 는 대기 중인 PC05 전환 제안을 관리자 A 초안 → 관리자 B 승인 → PC 확인·서명 → gw 로 보낸다(자동 전환 없음, GOV-POL-03) | 제안이 없으면 종료 3 |
| `path2 on\|off` | 경로 ② 실험: PC 에서 `ohttp_only` 정책을 서명해 gw 로 보내고 node 의 확인서 없는 요청 처리를 켠다. off 는 반대(기본 정책) | |
| `wait <suspended\|active> [목적지]` | control 에서 목적지 상태가 바뀔 때까지 최대 60초 | 종료 1 |
| `resume [목적지]` | 관리자 A(작성자) 재개 요청 → 관리자 B(다른 계정) 승인(control API, 토큰은 메모리에만). 화면이 기본이고 이것은 예비 | |
| `reset` | 공격 끄기, 경로 ② 끄기, 정지 상태면 안내(정지 해제는 두 관리자 절차로만) | |
| `model status\|test\|gpt2\|gemma3\|both\|mock` | `status` 는 node 모델과 gw 승인 모델을 본다. `test` 는 문서 없는 짧은 질문과 문서 첨부 요청을 각각 세 번 잰다. 기준은 모의 모델 10초 미만, GPT-2 15초 미만, Gemma 3 18초 미만이다. 모델 변경은 열쇠·이미지를 유지하며 정책과 node 모델을 바꾼다 | `test` 는 기준 이상이거나 PASS 가 아닌 건이 있으면 종료 1. 모델을 바꿀 선행 조건이 안 맞으면 종료 3 |
| `clip A\|B\|user\|experimenter\|clear` | `token` 이 쓴 관리자 A·B 토큰 파일, 또는 업무 단말 화면 계정(lab-user·lab-experimenter, `build` 가 `pc-state\login\terminal.env` 에 둔다) 비밀번호를 클립보드에 하나 넣는다(값은 찍지 않음). 관제 화면 토큰 칸·단말 화면 로그인 칸에 Ctrl+V 한 뒤 `clip clear` | 파일이 없으면 `token`·`build` 안내 |
| `open term\|live\|flow\|risk\|conditions\|admin\|policy\|terminals\|dp-audit [-NoBrowser]` | 설정의 `ui_port`·`control_url` 로 단말 화면, 관제 실시간, 관제 위험·통제, 관리 대시보드(판정 기록·정책·단말·사후 감사)를 기본 브라우저 새 탭으로 연다(관리자 B 용 탭 등). `-NoBrowser` 는 주소만 출력 | 모르는 이름은 종료 2 |
| `audit kit\|ring\|register\|pull\|push\|status\|force on\|off [-Force]` | 사후 표본 감사(DeepProve) 전달. `kit` 팀 PC 꾸러미를 `%USERPROFILE%\dp-xfer\to-teampc\kit` 에(SHA256SUMS, DeepProve·열쇠 없음). `ring` 관리 PC 의 묶음 서명 공개키를 to-teampc 에. `register` from-teampc 의 공개 자료(결과 서명 공개키·전달 공개키·등록부 항목)를 공개 자료만인지 확인해 gw core 상태에 넣고 core 재기동. build 가 받은 모델 토크나이저(등록부 고정 해시가 같은 것만)도 함께 넣는다(잘린 긴 입력의 표본 선정). `pull` gw 봉인 저장소 outbox 의 암호문 묶음을 core 안 `lab.tools.dp_xfer` 로 꺼내 해시 확인 뒤 to-teampc 에(이미 받은 표본은 `pulled.txt` 로 건너뜀, `-Force` 면 다시). `push` from-teampc 의 결과·해시 목록을 확인해 gw inbox 로(보낸 파일은 `from-teampc\sent\<시각>`). `status` gw 묶음·결과 건수, 강제 모드, core 가 다시 뜬 뒤의 표본 선정 셈(본 것·고른 것·보관·제외·상한·내보냄)과 사유 코드(원문 없음). `force on\|off` 표본 강제 모드(기준선 수집 때만, 하루 상한은 그대로) | 해시·이름이 맞지 않거나 비밀 열쇠 꼴 파일이 있으면 종료 3. 설정 `dp_xfer` 로 전달 폴더를 바꾼다 |
| `zone-check [live]` | 영역별 열쇠 배치(NFR-SEC-11). VM 묶음 검사(`vm_bundle check --dist`), `live` 는 켜진 VM 마다 상태 폴더 파일 이름(값 없음)을 모아 다른 영역 열쇠·관리 PC 전용 폴더·DeepProve 파일·빠진 자기 열쇠를 본다 | 위반이 있으면 종료 1 |
| `memory` | VM 별 메모리 실측(NFR-ENV-08): 전체·사용 가능·컨테이너별 사용량을 보이고 `run_dir\memory-<시각>.md` 에 남긴다 | 읽지 못한 VM 이 있으면 종료 1 |
| `snapshot take\|list\|restore [이름]` | 실제 VirtualBox VM 다섯 대 스냅숏(NFR-ENV-10). 다중 VM 검증 뒤 `snapshot take multi-vm-verified`, 되돌리기는 VM 을 끈 뒤 `restore` | 리허설 모의는 건너뜀 |

설정 파일은 `-Config` → 환경 변수 `N2SF_CONFIG` → 기본 `n2sf.config.json` 순서로 고른다(환경 변수를 쓰면 첫 줄에 출처를 찍는다). 같은 PowerShell 창에서 `$env:N2SF_CONFIG` 를 리허설 모의 설정으로 두면 실제 VM 과 같은 명령이 모의를 향한다. `N2SF_NO_BROWSER=1` 이면 `ui`·`open` 이 브라우저를 띄우지 않는다(자동 점검용).

배경지식 없이 처음부터 따라 하는 단계별 안내와 붙여 넣을 명령은 `docs/live_demo/GUIDE.md` 와 `docs/live_demo/COMMANDS.txt` 에 있다.

### 업무 단말에서 질문마다 모델 고르기

1. 같은 버전의 단말 화면, 게이트웨이, 노드를 배포합니다. 노드 VM에는 메모리 3,072MB 이상과 GPT-2 124M, Gemma 3 270M-it 가중치가 모두 필요합니다. 가중치가 빠진 경우 먼저 [배포 안내](../README.md)의 모델 준비 절차를 따릅니다.
2. 실습용 자동 승인이 허용된 PC에서만 `N2SF_LAB_ONLY=1`을 설정하고 아래 명령을 실행합니다. 두 모델의 해시를 승인한 정책을 서명해 적용하고 노드와 단말 화면을 갱신합니다. 단말 화면을 다시 시작하면 기존 로그인 세션이 종료됩니다. 운영 환경에서는 실습용 자동 승인을 사용하지 마세요.
3. 단말에 계정과 비밀번호로 로그인합니다. **등록 자료 보기**나 **첨부**에서 문서를 열고 필요한 자료를 선택합니다. 미리 보기만으로는 질문이 전송되지 않습니다.
4. 외부 AI와 기본 OHTTP 경로를 선택하고 모델을 고릅니다. 자동 선택 시 기본값은 GPT-2입니다. 응답에 표시되는 모델은 게이트웨이가 검증한 모델입니다. 정책에 따라 내부 AI로 전환된 경우에는 외부 모델 지정이 해제됩니다.

```powershell
.\deploy\virtualbox\n2sf.ps1 model both
.\deploy\virtualbox\n2sf.ps1 model status
```

- `model status`로 노드에 두 모델이 올라왔는지와 게이트웨이 승인 목록을 확인합니다. 외부 AI에 같은 공개 자료를 첨부해 두 모델로 한 번씩 질문하고 모델명과 처리 증거가 일치하는지 확인합니다. `model test`는 기본 모델의 속도만 확인합니다.
- 단일 모델로 돌아갈 때는 `model gpt2` 또는 `model gemma3`을 실행합니다. 전환 오류가 나면 `model status`로 승인 목록과 노드 상태를 먼저 확인합니다. 요청에서 직접 지정한 모델이 준비되지 않았거나 서명된 모델과 다르면 해당 응답을 사용자에게 전달하지 않습니다.
- 가중치와 승인 정책이 이미 준비된 별도 배포에서는 노드와 단말 화면 양쪽에 `N2SF_EXTERNAL_MODELS=gpt2,gemma3`을 지정합니다. 이 설정만으로 게이트웨이의 승인 목록은 바뀌지 않습니다. 기본값은 기존 단일 모델 동작입니다.
- PC 테스트 모드는 별도 환경입니다. 로컬 Ollama가 제공하는 모델만 직접 선택할 수 있습니다. 테스트 결과의 모의 응답과 실제 VM의 서명 검증 결과를 구분하세요.

### 처음 한 번(실제 VM)

1. 다섯 VM 이 이미 있어야 한다(위 '순서'. 사용자 n2sflab, 옛 실습 `~/n2sf-lab`, NAT SSH 127.0.0.1:2231~2235, gw·term 은 n2sf_guard 로 인터넷 막힘).
2. `vm-prepare`: 메모리가 시작값과 다른 VM 을 잠깐 꺼 맞추고(gw 5120·term1 1536·term2 768·relay 768·node 2048MB), gw 를 잠깐 꺼 4번 어댑터를 host-only(192.168.60.1/24)로 붙인다. 어댑터를 새로 만들 때 Windows 가 권한을 물을 수 있다. gw 안에서는 netplan(`deploy/vm/common/60-n2sf.yaml`)이 `enp0s10` 을 주소 없이 올린다.
3. [시연 가이드 2장](../../docs/live_demo/GUIDE.md#2장-vm-이-준비됐는지-확인하기)에 따라 암호 있는 시연 전용 SSH 열쇠를 만들고 ssh-agent 에 올린다. 다섯 VM 에 공개키를 등록하고 시연이 끝나면 가이드 6-8 에 따라 등록을 해제한다. 호스트 열쇠는 처음 접속 때 `known_hosts` 에 적는다(accept-new).
4. sudo 비밀번호는 `push` 의 VM 안 설치에서만 묻는다: 상태 폴더 소유자를 컨테이너 사용자(uid 10001)로 맞추기, gw 는 옛 판정 기록 저장소(gocryptfs) 닫기와 `secure/sealed_audit` 만들기. 대화형 PowerShell 창에서 실행하면 VM 마다 그 자리에서 묻는다(`ssh -t`). 출력을 리디렉션해 창이 없으면 이유를 출력하고 종료 4. 비밀번호는 스크립트·설정에 두지 않는다.
5. sshd: Ubuntu 기본은 유닉스 소켓 전달 허용이다. `AllowStreamLocalForwarding no|remote` 나 `DisableForwarding yes` 가 있으면 doctor·push 가 알리고 `ui` 를 쓸 수 없다.
6. PC 의 인터넷은 `build` 에만 필요하다. VM 은 인터넷 없이 설치한다(`docker load`, VM 안 빌드 없음).

### 단말 화면 전달

term 의 `terminal_ui` 는 `deploy/vm/term/compose.ui.yml` 로 단말 컨테이너의 망 이름공간을 함께 쓰고(`network_mode: service:terminal`, 새 NIC 주소 없음) TCP 대신 유닉스 소켓 `~/n2sf-lab/run/ui/termui.sock`(0660, 그룹 `N2SF_UI_GID` = SSH 사용자 그룹)으로만 듣는다. 폴더 `run/`(0750)과 `run/ui/`(2770)는 SSH 사용자와 그 그룹만 연다. PC 는 기존 NAT SSH 로 그 소켓을 127.0.0.1:<ui_port> 에 전달한다. gw·term 에 방화벽 허용이나 포트 공개를 더하지 않고, TCP 공개 중계 `terminal_ui_gate` 는 VM 에 두지 않는다. docker-compose.yml 에 `terminal_ui` 가 없는 판이면 install 이 이 덮어쓰기를 붙이지 않는다.

단말 화면은 모든 포트에서 `127.0.0.1` 과 `localhost` 를 Host 로 허용한다. 별도 주소가 필요한 환경에서는 `N2SF_UI_ALLOWED_HOSTS` 에 쉼표로 구분한 호스트 이름만 쓴다. 포트가 포함된 항목은 서버 시작 때 경고하고 무시한다. 브라우저가 보낸 Origin 은 Host 의 포트와 요청 스킴까지 일치해야 한다.

### 묶음과 열쇠

`build` 는 `dist\vm-bundles\<gw|term|relay|node>\` 에 `code.tar.gz`(저장소 코드, 화면 자산은 gw 만), `images.tar.gz`(그 VM 이미지만), `state.tar.gz`(그 VM 상태: 비밀 0700/0600, `state/` 0711, 운영 중 정책 0755/0644), `models.tar`(node 만, GPT-2·distilgpt2), `install-bundle.sh`, `manifest.json`, `SHA256SUMS` 를 만든다. 정책 묶음 서명 열쇠(`admin/`)와 시험 발급자 열쇠(`issuer/`)는 어느 묶음에도 넣지 않고 `dist\pc-state\` 에만 둔다. `build` 끝의 검사가 역할마다 `자기 열쇠 N개, 다른 VM 열쇠 0건, 관리 PC 전용 0건` 을 확인한다. 관리 PC 가 Windows 이면 도구의 0600(`os.chmod`)은 NTFS 권한을 바꾸지 못한다. `dist\pc-state\`(서명 열쇠·시험 발급자 열쇠·토큰·`login\terminal.env` 의 시험 계정 비밀번호)는 다른 사용자가 없는 계정의 폴더에 두거나 `icacls` 로 현재 사용자만 읽을 수 있도록 권한을 설정한다(검토 A M-3). gw 묶음의 운영 중 정책은 처음부터 GPT-2 를 승인한 판이다(가중치가 없어 모의 모델로 물러나도 모의 모델은 원래 승인돼 있다).

VM 안 `install-bundle.sh` 순서: sha256 → manifest 역할 → docker·compose·디스크 → sudo 이유 → 옛 서비스 내리기(옛 compose, 남은 n2sf-lab 컨테이너·망, gw 는 서비스 뒤 옛 저장소 닫기) → 옛 폴더를 `~/n2sf-lab.old-<날짜>` 로 보관(지우지 않음) → 코드 → `docker load` → 가중치 → 상태(소유자 10001, 운영 중 정책은 SSH 사용자 소유) → `.env`(COMPOSE_FILE) → `docker compose config` → 알림(sshd 소켓 전달, n2sf_guard, gw ip_forward) → 묶음 파일 정리 → 성공 표식(`.n2sf-installed`). 표식 있는 배포를 다시 `push` 하면 이전 배포를 `~/n2sf-lab.previous` 한 세대로 둔다. 두 번째 교체부터 그 전 배포 폴더는 이름과 크기를 출력한 뒤 지우고, gw 는 지우기 전에 `secure/sealed_audit`(봉인 판정 기록)만 `~/n2sf-audit-archive/<시각>-<구분값>/` 으로 옮겨 경로를 출력한다(열쇠·토큰은 옮기지 않는다). 교체되는 배포에 성공 표식이 없고 `.previous` 에 있으면 마지막 정상 배포 `.previous` 를 남긴다. 표식 없는 옛 실습(`.old-<날짜>`)은 회전하지 않는다.
