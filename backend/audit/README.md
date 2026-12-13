# audit — 사후 표본 감사(DeepProve)의 게이트웨이 쪽(D7)

외부 AI 노드가 승인 모델로 생성했는지를 응답 뒤에 표본으로 확인한다. 실시간 판정(9단계)과 따로이며, 결과는 판정을 바꾸지 않고
판정 기록에 첨부만 하고 정지는 제안만 한다(사람이 control 에서 결정). DeepProve 실행(증명·검증)은 팀 PC 가 한다(D8).

```
노드(n2sf_gen, 서명 범위 안) → core 응답 → [응답 뒤] 표본 선정 → 봉인 보관 → 묶음(Ed25519 서명 + age 암호) → outbox
                                                                                       ↓ (사람이 옮김)
판정 기록 첨부·집계·제안 ← 결과 반입(서명·묶음 해시·vk 대조) ← inbox ← 팀 PC(증명·검증·대조·보조 판정, D8)
```

| 파일 | 내용 |
|---|---|
| `sampler.py` | 표본 선정(비율 또는 강제 모드, 하루 상한), 생성 메타데이터 스키마·등록부 일치·입력 재현·용량 확인, 봉인 보관, 내보내기 |
| `store.py` | 표본 봉인 저장소(표본마다 무작위 열쇠로 AES-GCM, 그 열쇠를 DP-STORE-01 로 감쌈). 지울 때 감싼 열쇠를 먼저 지운다(암호 삭제) |
| `bundle.py` | 결속 확인(노드 서명·증거 해시·확인서·요청·응답 다이제스트·모델·입력 해시·창)과 묶음(IF-DP-02) 서명·암호화. 서명 뒤 암호화이므로 수신자 문맥(`recipient_fps`, age 공개키마다 SHA-256)을 서명 범위에 넣어, 받은 팀 PC 가 자기 앞으로 온 묶음인지 확인한다 |
| `report.py` | 결과(IF-DP-08) 반입·거부, 판정 기록 첨부(FR-LOG-09), 최근 n건 집계(G-*), 정지·점검 제안, 만료(A-EXP) |
| `registry.py` | 설정(`config/audit/audit.json`)과 등록부(`config/audit/dp_registry/*.json`: 모델 → dp_reg_id·용량·규칙·vk·기준선) |
| `baseline.py` | 정직 일치율 기준선(Clopper–Pearson 95%, 불일치 단측 상한 u)과 경보 임계 m*(P(X ≥ m) ≤ 0.05 인 가장 작은 m) |
| `classify.py` | 토큰 단위 대조(Gemma 만 좁은 trailing 규칙)와 개별 코드(A-OK·A-QNT·A-MDL·A-UNK·A-VRF). 팀 PC 꾸러미도 쓴다 |
| `agefile.py` | age 형식 암호(pyrage). 자체 암호를 만들지 않는다 |
| `service.py` | core 안 조립(`AuditService.build`), 응답 뒤 처리, 주기 작업, 읽기 보기 |

코드 사전은 실시간 판정 코드와 따로다(`backend/common/codes_audit.py`, 화면 생성물 `frontend/shared/generated/audit_codes.json`).

## 열쇠와 폴더(core 에만)

- `keys/dp_store_key.json`(DP-STORE-01), `keys/dp_export_signing.json`(AUDIT-EXPORT-01): provision 이 만든다.
- `rings/dp_result.json`(AUDIT-RESULT-01 공개키), `audit/xfer_recipients.txt`(age 수신자): 팀 PC 등록 뒤에 채운다. 비어 있으면 표본만 보관하고 내보내지 않는다.
- 폴더: `N2SF_DP_DIR`(기본 `<감사 저장소>/dp`), `N2SF_DP_OUTBOX`, `N2SF_DP_INBOX`. DeepProve 실행 파일·키·증명과 묶음은 저장소·이미지·VM 묶음에 넣지 않는다.

## 표본이 되지 않는 경우(대장 excluded 의 reason)

`no_gen_meta`(노드가 생성 메타데이터를 내지 않음. 등록 모델로 응답했으면 등록 ID 를 붙여 남긴다), `not_registered`(등록부에 활성 항목 없음:
status active 이고 vk_sha256 이 있어야 활성), `no_tokenizer`(등록 항목의 토크나이저가 core 에 없음: 출력 글 ↔ 출력 토큰 결속을 확인할 수 없어
고르지 않는다), `input_not_reproducible`(core 가 공용 규칙으로 모델 입력을 다시 만들 수 없음: Gemma 3 창을 넘어 앞을 자른 입력 등),
`capacity`(창 = 입력 토큰 + max_new_tokens 가 등록 용량을 넘음).

## 노드 점검 제안과 주기 작업

- 노드가 감사에 협조하지 않는 경우(n2sf_gen 을 빼거나 틀리게 냄)는 실시간 판정이 PASS 라 감사로만 보인다. 같은 목적지에서 등록 모델의
  메타데이터 누락이 최근 window_n 건 중 3건 이상이거나 같은 등록 항목의 A-BND 가 창 안에 2건 이상이면 노드 점검 제안(`check_node`)을
  한 번 만든다(제안만, 사람이 control 에서 결정). 주간 대장(`weekly`)의 `node_checks` 에 목적지별 건수가 있다.
- 주기 작업(`tick`)은 내보내기·결과 반입·만료·쓸어내기를 단계·표본마다 따로 실패를 잡아 돈다. 열리지 않는 표본 하나가 있어도 나머지는
  진행하고, 보관 기한이 지나면 A-EXP 로 닫는다. 대장은 닫혔는데 삭제가 실패해 남은 봉인 표본·outbox 묶음은 쓸어내기가 다시 지운다.
- 토크나이저가 놓였는지는 운영 점검(`audit status`)의 `tokenizer_ready`(활성 항목 중 토크나이저가 놓인 수)로 본다.

## 모델별 기준선 계획(20건)

등록 항목마다 정직한 노드 출력 20건으로 기준선을 잰다(측정은 팀 PC, D8). 게이트웨이는 결과를 `baseline` 칸(`baseline_record`)에 받아 집계에 쓴다.

| 항목 | dp-gpt2 | dp-gemma3 |
|---|---|---|
| 용량(창 상한) | 512 | 256(대안 128) |
| 입력 | 실습 데이터셋 O급 템플릿에서 길이를 섞어 20개(각 256 토큰 이하) | 같은 20개를 대화 형식으로, 창 256 - max_new_tokens 안 |
| 노드 조건 | 공격 훅 끔, 기동 결정성 점검 통과, `N2SF_NODE_GEN_META=1` | 같음 |
| 대조 | 완전 일치 | 좁은 trailing 규칙(서빙 출력이 106 으로 끝나고 증명 출력이 그 전체로 시작) |
| 기록 | k/20, Clopper–Pearson 95% 구간, 단측 상한 u, m*(n=20) | 같음. 어휘 262,144 라 extract-logits 출력이 크다(진단은 몇 건만) |

0/20 불일치면 u = 0.139, n=20 창의 m* = 6 이다. 2/20 이면 u = 0.283 이고 n=50 창의 m* = 20 이다. A-QNT 결과와 추가 측정은 같은 기준선에 더하고, 등록 항목이 바뀌면(가중치·vk·용량) 기준선을 새로 잰다.

## 남기지 않는 것

판정 기록·대장·첨부·화면·관제 API·healthz 에는 원문, 모델 입력, 토큰 열, request_id 원값, 열쇠, 파일 경로가 없다(참조값·상태·해시·수치만).
원문은 봉인한 표본과 암호화한 묶음 안에만 있고, 결과 반입·만료·결속 실패 때 지운다.

## 시험

`testkit/scenarios/test_dp_audit.py`(모의 증명기 전 흐름: GPT-2 형·Gemma 3 형, 은밀 바꿔치기, A-QNT·A-VRF·A-BND·A-EXP, 거부, 상한, 누출),
`testkit/scenarios/test_prompt_builder.py`(공용 모델 입력 규칙). 켬·끔 지연: `python -m testkit.bench.audit_latency`.
