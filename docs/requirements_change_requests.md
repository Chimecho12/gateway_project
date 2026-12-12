# 요구사항 변경 요청(사후 표본 감사 도입)

요구사항 원문은 옮기지 않고 ID 와 요지만 적는다. 승인은 소유자가 한다. 이 문서는 D7(게이트웨이·노드 쪽)에서 만들었고, 팀 PC 쪽 항목은 D8 에서 더한다.

## CR-D7-01 노드 디코딩을 순수 탐욕으로(결정 7)

| 항목 | 내용 |
|---|---|
| 관련 ID | FR-LAB-07(출력 길이 32~64 토큰), EV04(같은 입력 10회 같은 출력), FR-DPA-01·02(증명과 같은 디코딩) |
| 바뀐 것 | GPT-2 서빙에서 `min_new_tokens`(32)를 뺐다. 탐욕(do_sample=False, num_beams=1), EOS(50256)에서 멈춤, max_new_tokens 는 요청 값을 32~64 로 맞춘 고정값(기본 48). Gemma 3 는 원래 최소 길이가 없었고 `<end_of_turn>`(106)·eos(1)에서 멈춘다 |
| 이유 | DeepProve 는 최소 길이 강제 없이 EOS 에서 멈추는 탐욕 디코딩만 증명한다. 서빙이 EOS 를 막고 더 생성하면 증명 출력과 토큰 열이 달라져 정직한 노드도 불일치가 된다 |
| 충돌 | FR-LAB-07 의 '32 토큰 이상' 하한. 순수 탐욕에서는 모델이 32 토큰 전에 EOS 를 내면 그대로 멈춘다. 상한(64)과 기본값(48)은 그대로다 |
| 요청 | FR-LAB-07 의 하한을 '상한 64, 하한 없음(EOS 에서 멈춤)'으로 바꾼다. EV04 기대를 '10회 출력 글과 출력 토큰 ID 가 같다'로 바꾼다(옛 기대: 디코드 뒤 16~64 토큰) |

### EV04 다시 잰 값

`bash scripts/container_tests.sh`(노드 이미지 안 heavy, CPU 1개)에서 `test_ev04_gpt2_greedy_ten_identical_outputs` 가 junit 속성으로 남긴 값이다.

| 값 | 옛(min_new_tokens=32) | 새(순수 탐욕, 2026-12-12 측정) |
|---|---|---|
| 10회 같은 출력(글·출력 토큰 ID) | 통과(글만 비교) | 통과 |
| 입력 토큰 수 | - | 24 |
| 출력 토큰 수(멈춤 토큰 포함) | 32 이상(강제), 시험 기대 16~64 | 48(= max_new_tokens) |
| 멈춤 이유 | - | length(48 토큰 안에 EOS 없음) |
| 출력 글 길이 | - | 198자 |

이 시험 입력에서는 순수 탐욕도 상한까지 생성해 FR-LAB-07 의 하한(32)을 결과적으로 넘었다. 다만 하한을 강제하지 않으므로 다른 입력에서 모델이 일찍 EOS 를 내면 32 토큰보다 짧게 끝날 수 있다. 시험 기대는 '같은 입력 10회에 글·출력 토큰 ID 가 같고, 1 ≤ 출력 토큰 수 ≤ 48, 멈춤 이유가 마지막 토큰과 맞다'로 바꿨다(`testkit/scenarios/test_serving.py`). Gemma 3 의 EV04(`test_ev04_gemma3_greedy_ten_identical_outputs`)는 이 PC 에 Gemma 가중치가 없어(Hugging Face 토큰이 필요한 내려받기) 건너뛰었다.

## CR-D7-02 노드 생성 메타데이터(n2sf_gen)에 입력 토큰 ID 를 더함

| 항목 | 내용 |
|---|---|
| 관련 ID | IF-DP-09(노드 생성 메타데이터), FR-DPS-03(표본 재료), FR-DPA-03(창 계산) |
| 바뀐 것 | 계약의 네 칸(output_token_ids, finish_reason, max_new_tokens, model_input_sha256)에 `input_ids` 를 더했다(`backend/common/schemas/node_gen.schema.json`) |
| 이유 | core 에는 GPT-2·Gemma 토크나이저가 없다(무거운 선택 의존성). 증명 창(입력 토큰 + max_new_tokens)이 등록 용량을 넘는지 표본 선정 때 알아야 하고, 팀 PC 가 다시 토큰화한 결과와 맞댈 기준이 필요하다. 응답 본문에 있으므로 노드 서명(response_digest) 범위 안이다 |
| 노출 | 토큰 ID 는 응답 본문(노드 → 게이트웨이)과 암호화한 감사 묶음에만 있고, 판정 기록·대장·화면·관제 API 에는 넣지 않는다(시험 DP12) |

## CR-D7-03 등록 ID(dp_reg_id)를 정책 묶음 대신 등록부에 둠

| 항목 | 내용 |
|---|---|
| 관련 ID | FR-DPR-03·06(등록 항목), IF-DP-01, 정책 묶음 approved_models 의 deepprove_commitment |
| 바뀐 것 | 정책 묶음 판(v8)을 바꾸지 않고, `config/audit/dp_registry/*.json`(이미지 안 읽기 전용, 스키마 `dp_registry.schema.json`)이 (model_id, 가중치 해시) → dp_reg_id·용량·규칙·vk_sha256·기준선을 정한다. 정책의 deepprove_commitment 는 계속 비워 둔다 |
| 이유 | 정책 판을 올리면 2인 승인·관리 PC 서명·VM 배포 전체가 바뀐다. 감사는 실시간 판정에 끼지 않으므로 등록부를 따로 둬도 판정 경로가 그대로다 |
| 사람 확인 필요 | 운영에서 등록부 변경(활성화·vk 등록·기준선)도 2인 승인을 거칠지 |

## CR-D7-04 표본 보관을 현재 봉인 저장소로(결정 8)

| 항목 | 내용 |
|---|---|
| 관련 ID | FR-DPS-04(표본 보관), NFR-DPS-01·03(암호 삭제), FR-DPL-03 |
| 바뀐 것 | 표본마다 무작위 열쇠로 AES-GCM 봉인하고, 그 열쇠를 core 의 봉인 저장소 열쇠(DP-STORE-01, `backend/common/sealed.py`)로 감싼다. 결과 반입·만료·결속 실패 때 감싼 열쇠를 먼저 지운다(암호 삭제). 대장에는 상태·해시·참조값만 |

## CR-D7-05 Gemma 3 를 감사 대상에 넣음(결정 9)

| 항목 | 내용 |
|---|---|
| 관련 ID | FR-DPR-01(대상 모델), FR-DPV-04(대조 규칙), FR-DPB-01(기준선) |
| 바뀐 것 | 등록 항목 dp-gemma3(용량 256, 대안 128). 대조는 서빙 출력이 `<end_of_turn>`(106)으로 끝나고 증명 출력이 그 전체로 시작할 때만 일치로 보는 좁은 trailing 규칙을 Gemma 에만 둔다. 정직 일치율 기준선은 팀 PC 에서 잰다 |
| 제약 | core 는 입력을 공용 규칙으로 다시 만들 수 있을 때만 표본으로 고른다. Gemma 는 창(256 - n)을 넘어 앞을 자른 입력이, GPT-2 는 core 에 토크나이저가 없을 때 256 토큰을 넘어 자른 입력이 `input_not_reproducible` 로 빠진다 |
