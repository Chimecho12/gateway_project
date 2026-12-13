# 팀 PC 꾸러미: DeepProve 사후 표본 감사

팀 PC(16코어·128GB, WSL Ubuntu 24.04)에서 DeepProve 로 표본을 증명·검증하고, 서명한 결과를 발표 PC 를 거쳐 gw 로 돌려보내는 스크립트 묶음이다.
요구사항: IF-HW-03·NFR-ENV-11(증명은 노드 VM 이 아니라 팀 PC 에서만), NFR-PER-06(64토큰 1건 실측), FR-DP*·DP-01~03(감사 요구사항정의서).
절차의 뼈대는 DeepProve 추가 환경 구성 가이드(Phase 0~10, 부록 A~C)이고, 아래 '가이드와 달라진 것' 만 다르다.

- 이 PC 에서는 모의 증명기(`testkit/audit/mock_deepprove`, 저장소 시험 전용)로 전 과정을 시험한다. 실제 DeepProve 는 이 PC 에서 빌드·실행하지 않는다.
- 저장소·이미지·VM 묶음·로그에 넣지 않는 것: DeepProve 실행 파일·소스, .pk·.vk·증명 파일, RNG_SEED, 전달 개인키, 결과 서명 열쇠,
  작업 공간 비밀번호, Hugging Face 토큰, 승인 모델 가중치. 이것들은 팀 PC 의 계정 폴더와 암호화 작업 공간에만 있다.
- 고정 판: DeepProve 커밋 cc1e8e5(dp-crypto 22e8e93, 툴체인 nightly-2026-01-27). `docs/versions.md` 의 DeepProve 절.

## 꾸러미 만들기와 설치

[발표 PC] 저장소에서 꾸러미를 만들어 매체로 옮긴다(스크립트·dptools.py·models.json·requirements·lib/ 의 저장소 모듈 사본·SHA256SUMS).

```
python -m lab.tools.teampc_kit build --out <빈 폴더>
python -m lab.tools.teampc_kit check <그 폴더>      # [통과] 꾸러미 해시·이름
```

[팀 PC 전용, admin] 꾸러미 폴더에서 `sha256sum -c SHA256SUMS` 가 모두 OK 인지 본 뒤 `sudo -v && bash dp_install.sh`.
`/opt/dp/kit` 에 root 소유·읽기 전용으로 복사하고, 작업 공간 폴더와 두 계정의 venv 를 만든다(검증자 venv 에는 torch 가 없다).

## 계정과 폴더(가이드 Phase 2)

| 계정 | 하는 일 | 가진 것 | 갖지 않는 것 |
|---|---|---|---|
| admin(본인 계정) | 설치, 점검, 매체 이동, 한 바퀴 돌리기(`dp_round.sh`) | 꾸러미, 전달 폴더 | 열쇠·가중치 |
| dpprove | 모델 파일, setup, 증명, 보조 판정 | 가중치, .pk·.vk, RNG_SEED, 전달 개인키 | 결과 서명 열쇠 |
| dpverify | 검증, 결과 JSON 서명 | .vk, tokenizer.json, 결과 서명 열쇠 | 가중치, .pk, RNG_SEED, torch |
| dpaudit(그룹) | handoff·results 폴더 공유 | | |

| 폴더 | 소유자:그룹 | 권한 |
|---|---|---|
| /srv/dp/plain(gocryptfs) | root:root | 755(마운트 지점) |
| /srv/dp/plain/prover/{inbox,tmp} | dpprove:dpprove | 700 |
| /srv/dp/plain/handoff | dpprove:dpaudit | 750 |
| /srv/dp/plain/results | dpverify:dpaudit | 750 |
| /home/dpprove, /home/dpverify | 각 계정 | 700 |

`bash dp_check.sh env` 가 이 표와 계정 분리 네 줄(모두 `Permission denied`)을 확인해 `records/check-<날짜>.json` 에 남긴다.

## 순서와 기대 출력(갭 분석 3절의 팀 PC·사람 항목)

[팀 PC 전용] 표시는 실제 팀 PC 에서만 할 수 있는 단계다. 나머지는 이 PC 의 모의 시험(`testkit/scenarios/test_teampc_kit.py`)이 같은 스크립트로 돈다.

| 단계(가이드) | 누가 | 요구사항 | 명령 | 기대 출력 | 기록 |
|---|---|---|---|---|---|
| 0-2 사용 조건 확인 | 사람(지도교수) | NFR-DPC-01, RA-DP-04, RC-DP-01 | `license-check.txt` 틀을 채움 | 확인 일시·확인자·해석·LICENSE 해시가 채워짐 | %USERPROFILE%\dp-records\license-check.txt |
| 1 WSL 자원 [팀 PC 전용] | admin | NFR-DPR-01, RA-DP-01 | `.wslconfig`(memory=112GB, swap=32GB) 뒤 `bash dp_check.sh env` | `메모리: 110GB 안팎`, `swap: 32GB`, `프로세서: 16` 이상, `배포판: Ubuntu 24.04` | records/check-*.json |
| 2 계정·작업 공간 [팀 PC 전용] | admin | FR-DPR-05, NFR-DPS-02 | `bash dp_check.sh env` | `분리 확인 1~4: … Permission denied`, `/srv/dp/plain is a mountpoint`, 폴더 표와 같은 권한 | records/check-*.json |
| 3 무수정 빌드 [팀 PC 전용] | admin | NFR-DPR-03, NFR-DPM-01·02 | 가이드 3-1~3-3 빌드 뒤 `DP_SRC=~/src/deep-prove bash dp_check.sh build` | `커밋: cc1e8e5…`, `수정 없음: git status --porcelain 0`, `툴체인: nightly-2026-01-27`, `실행 파일: 4개`, `해시 기록: 5줄` | records/BUILD-SHA256.txt |
| 4-2 승인 모델 파일 | dpprove | FR-DPR-01 | `bash dp_model.sh gpt2` (Gemma 3 는 `gemma3`, 약관 동의 계정 필요) | 세 파일 해시가 models.json 과 같음(GPT-2 model.safetensors 248dfc39…), 리비전 607a30d… | records/model-sha256-gpt2.txt, setup-model-digest-gpt2.txt |
| 5 setup·자기 일치·거부·등록부 | admin(각 계정으로 돌림) | FR-DPR-02~04, DP-01·02 | `bash dp_register.sh gpt2` | `setup exit=0`, `자기 일치 증명 exit=0`, `검증 exit=0`, `거부: 창 +1 → …`, `거부: 키 없음 → …`, `gpt2 등록 끝: status active` | records/dp_registry-gpt2.json, DP_OUT 사본 |
| 5 열쇠 | 각 계정 | AUDIT-RESULT-01, 8-1 | `bash dp_keys.sh prover`·`verifier`·`export`·`import-ring <dp_export.json>` | `RNG_SEED 를 만들었다(값은 출력하지 않음)`, `전달 키 쌍: 공개키 age1…`, `공개 자료를 … 에 두었다` | xfer.pub, dp_result_ring.json(공개) |
| 6 성능 실측 [팀 PC 전용] | admin | NFR-DPP-01·02, FR-DPS-05, NFR-PER-06 | `bash dp_perf.sh gpt2` | `bench-llm exit=0, bench.csv 4행`, 64토큰 증명 3회·검증 3회 중앙값, 검증 10초 이내, 하루 상한 | records/perf-gpt2/perf.md(아래 실측표로 옮김) |
| 7 기준선 20건 | admin + 발표 PC | FR-DPB-01~05, DP-03 | 발표 PC `n2sf.ps1 audit force on` → GPT-2 노드에 정직한 요청 20건 → `audit pull` → `bash dp_baseline.sh gpt2 <표본 목록>` → `audit force off` | `A-OK k / compared m / target 20`, k·u·m*(20건 모두 일치면 u = 0.1391, m* = 6) | records/baseline-gpt2.json, 등록부 baseline 칸 |
| 7 표본 증명·검증·보조 판정 | admin(각 계정으로) | FR-DPP·DPV·DPC-02 | `bash dp_round.sh` | `받은 묶음 n개를 prover/inbox 로 옮겼다`, 표본마다 결과 코드, `결과 n개와 해시 목록을 … 에 두었다` | results/<sid>.result.json(서명), xfer-manifest.sha256 |
| 7 증명 파일 30일 보관 | admin | FR-DPL-02 | `bash dp_purge.sh` (cron 으로 매일) | `증명 파일 보관 기한 30일 정리 끝` | records/purge-ledger.txt(지운 파일의 해시만). 증명 전달 파일(`handoff/<sid>.bin`)의 머리에는 프롬프트·응답 원문이 들어 있어, gw 표본(7일 뒤 열쇠 삭제)보다 길게 30일 동안 암호화 작업 공간 안에 남는다(W4 C-M7, 기한을 맞출지는 CR-W4-08) |
| 8 매체 이동 | 사람 | FR-DPA-04 | 발표 PC `n2sf.ps1 audit pull` / `audit push` | gw `sha256sum -c` OK, `inbox_processed` 증가, `inbox_rejected 0` | 발표 PC dp-xfer\pulled.txt, from-teampc\sent\<시각> |
| 정지 제안 수락·거절 | 사람(보안 관리자) | FR-DPC-05 | 관리 화면 '사후 감사' 탭의 '정지 제안' 에서 사유를 적고 수락·거절(관리자 역할) | 결정 이력(작성자 ≠ 결정자) | 관리 조작 기록 |
| 시연 대본·발표 표기 | 사람 | FR-DPD-04, NFR-DPC-04, NFR-DPS-04 | 화면의 trust_mode L 표기, 가이드 부록 A 캡처 17장 | 비밀값 없는 캡처(`python scripts/check_public.py <캡처 설명 폴더>`) | 발표 자료 |
| 운영 전환 조건 | 외부·사람 | TC-DP-01~06 | 관리 화면 '사후 감사' 탭의 '신뢰 수준' 목록 | 미충족 표시 | 보고서 |
| 시간 상자 실패·라이선스 거부 | 사람 | RD-DP-05·06, RC-DP-05 | 재실행 감사 경로(`dp_aux.sh` 의 순수 탐욕 재생성) | 대체 산출물(증명 없는 재실행 대조) | 보고서 |
| FR-DPB-02·03 개정 여부 | 사람(팀) | FR-DPB-02·03, RA-DP-02 | `dp_baseline.sh --method prove-all-20` 또는 `extract-logits+5` | 개정 결정(등록부 baseline.method 에 남음) | 결정 기록 |

### 실측표(NFR-PER-06, NFR-DPP-01·02) [팀 PC 전용]

`dp_perf.sh` 가 `perf.md` 에 같은 칸으로 쓴다. 공개 README 와 논문의 수치가 서로 달라 팀 PC 값으로 확정한다.

| 항목 | README | 논문 | 팀 PC 1 | 팀 PC 2 | 팀 PC 3 | 중앙값 |
|---|---|---|---|---|---|---|
| 64토큰 1건 증명(초) | | | | | | |
| 같은 증명 검증(초) | | | | | | |
| 증명 최대 메모리(GB) | | | | | | |
| 하루 표본 상한 floor(480 ÷ 중앙값(분) ÷ 3) | | | | | | |

상한이 `config/audit/audit.json` 의 daily_cap(기본 5)보다 작으면 daily_cap 을 그 값으로 낮춘다(정책 판을 거쳐 사람이 바꾼다).

## 가이드와 달라진 것

1. **승인 모델 파일 리비전 고정**(4-2): 최신 커밋 대신 models.json 의 리비전으로 받는다(GPT-2 607a30d…). Gemma 3 도 같은 형식이다.
2. **창 크기 계산**(7-2, 결정 7): 창 = DeepProve 토크나이저로 센 프롬프트 토큰 수 + max_new_tokens. Gemma 3 는 토크나이저가 붙이는 앞의 `<bos>` 글자를
   프롬프트에서 뺀다(같은 토큰이 두 번 들어가 창이 1 커지는 것을 막음). 묶음의 window·등록 용량과 다르면 증명하지 않고 A-VRF.
3. **모델별 등록부**: 등록 번호·용량·토크나이저 해시를 모델마다 models.json 에 둔다(GPT-2, Gemma 3).
4. **결과 형식**(8-4): 결과 CSV 대신 표본마다 서명한 `<sid>.result.json`(IF-DP-08)과 해시 목록 `xfer-manifest.sha256`.
5. **gw 쪽 저장소와 전달(Phase 8 수정판)**: 아래 절.

## Phase 8 수정판: gw 봉인 저장소와 전달 경로

표본에는 프롬프트 원문이 있어 S급으로 다룬다. 원문은 gw 의 봉인 저장소와 팀 PC 의 암호화 작업 공간에만 있다. gw 쪽은 사용자 결정 8 대로
앱 수준 봉인(표본마다 AES-256-GCM 열쇠, 보관 기한이 지나면 열쇠를 지워 읽지 못하게 함)이고 위치는 `secure/sealed_audit`(core 컨테이너의
`/data/audit`)다. gocryptfs 는 팀 PC 의 작업 공간(`/srv/dp/plain`)에만 쓴다.
gw 의 감사 폴더는 봉인 저장소 안 `audit/dp/outbox`(묶음)·`audit/dp/inbox`(결과)이고 core(uid 10001)만 읽고 쓴다. SSH 사용자는 이 폴더를 직접 보지 못하므로
옮기기는 core 컨테이너 안의 `lab.tools.dp_xfer` 가 맡는다(묶음 이름·결과 이름 규칙에 맞는 파일만 통과).

| 구간 | 무엇이 | 형태 | 명령 |
|---|---|---|---|
| gw → 발표 PC | 표본 묶음 `<sid>.bundle.age` + `.sha256` | age 암호문(팀 PC 전달 공개키 수신자), 묶음 서명은 AUDIT-EXPORT-01 | `n2sf.ps1 audit pull` |
| 발표 PC → 팀 PC | 같은 암호문 | 매체(USB 등) | %USERPROFILE%\dp-xfer\to-teampc |
| 팀 PC → 발표 PC | `<sid>.result.json`(AUDIT-RESULT-01 서명) + `xfer-manifest.sha256` | 평문(원문·토큰 열 없음), 해시로 확인 | dp-xfer\from-teampc |
| 발표 PC → gw | 같은 결과 | 해시 확인 뒤 inbox | `n2sf.ps1 audit push` |

처음 한 번(등록):

1. [발표 PC] `n2sf.ps1 audit ring`: 관리 PC 상태의 묶음 서명 공개키(`admin\rings\dp_export.json`)를 `dp-xfer\to-teampc` 로 꺼낸다.
2. [팀 PC 전용, admin] `bash dp_keys.sh import-ring <dp_export.json>` → `dp_keys.sh prover`·`verifier`·`export`.
3. [팀 PC 전용] `bash dp_register.sh gpt2` 뒤 `dp_registry-gpt2.json`·`xfer.pub`·`dp_result_ring.json` 을 매체로 `dp-xfer\from-teampc` 에.
4. [발표 PC] `n2sf.ps1 audit register`: 공개 자료만인지 확인(비밀 열쇠 꼴이면 거부)하고 gw 상태(`rings/dp_result.json`, `audit/xfer_recipients.txt`,
   `audit/dp_registry/<모델>.json`)에 넣은 뒤 core 를 다시 띄운다. 발표 PC 가 build 때 받은 모델 토크나이저(등록부 고정 해시가 같은 것만)도
   `audit/tokenizers/<등록 ID>/tokenizer.json` 으로 함께 넣는다(잘린 긴 입력을 gw 가 다시 만들어야 표본으로 고른다). gw 등록부는 이미지의 항목에 팀 PC 의 vk 해시·상태·기준선만 덧씌운다
   (모델 해시·용량·토크나이저가 다르면 그 항목은 쓰지 않고 경고).

매번(한 바퀴):

1. [발표 PC] `n2sf.ps1 audit status` → `outbox_bundles` 가 1 이상이면 `audit pull`(이미 받은 표본은 pulled.txt 로 건너뜀) → 매체로 팀 PC.
2. [팀 PC 전용] `bash dp_round.sh`(intake → prove → verify → aux → result → outtake → cleanup). 이미 결과를 만든 표본은 다시 받아도 지운다.
3. [발표 PC] 매체의 결과를 `dp-xfer\from-teampc` 에 두고 `audit push` → `audit status` 의 `inbox_processed` 증가, `inbox_rejected` 0.
4. 관리 화면 '사후 감사' 탭(표본·감사 대장)과 '판정 기록' 상세의 감사 첨부(FR-LOG-09)에서 결과 코드를 본다.

## 이 PC 에서 모의로 시험하기

```
.venv/Scripts/python -m pytest -q testkit/scenarios/test_teampc_kit.py           # GPT-2·Gemma 3 모의 전 과정 포함(약 4분)
bash scripts/vm_rehearsal.sh                                                     # VM 모의에서 audit ring·register·pull·push
```

모의 증명기는 모델 형식 `n2sf-mock` 만 받으므로 실제 모델 폴더로는 돌지 않는다(실수로 실제 증명처럼 보이는 결과를 만들지 않게).

## 끄기·백업·재등록(Phase 10) [팀 PC 전용]

- 끄기 전에 작업 공간 안에서 도는 작업이 없는지 보고 gocryptfs 를 내린다. 다시 켜면 마운트 지점인지 `dp_check.sh env` 로 본다.
- 잃으면 안 되는 것: RNG_SEED, .pk·.vk, 전달 개인키, 결과 서명 열쇠, 작업 공간 비밀번호와 설정, records. 가이드 10-4 처럼 age 암호로 묶어 외부 매체에 둔다.
- DeepProve 커밋·모델 파일·용량·ZKML_BIT_LEN·RNG_SEED 중 하나라도 바뀌면 새 등록 번호로 `dp_register.sh` 를 다시 하고, 이전 항목은 status retired 로 남긴다.
  이전 증명은 이전 .vk 로만 검증되므로 이전 .vk 는 지우지 않는다.
