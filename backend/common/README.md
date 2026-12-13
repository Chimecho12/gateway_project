# common — 서비스 공용 부품과 데이터 계약

서비스와 무관하게 재사용하는 부품이다. 서비스 사이 계약(JSON Schema)과 판정 코드 사전의 정본이 여기 있다. 화면(frontend)의 타입과 판정 코드 자료도 여기서 생성한다.

| 파일 | 내용 |
|---|---|
| `schemas/*.schema.json` | 데이터 계약(DR-SCH): manifest, internal_certificate, node_evidence, dlp_judge_request·response, dlp_scope, policy_bundle, telemetry_event, verdict_record, verdict_codes. `$id` 끝 숫자가 판 |
| `schema.py` | 스키마 적재·검증 |
| `codes.py` | 판정 코드 사전(부록 6): 코드 → 단계·조치·의미·통제 ID·근거. 원문 확인 전 통제는 "부록 1 확인 필요" |
| `grade.py`, `declaration.py`, `text.py` | C/S/O 등급 격자, 작성자 선언, 문자열 정규화 |
| `canonical.py`, `binding.py`, `signing.py`, `refs.py` | JCS 정규화·해시, 확인서·증거·응답 묶음 해시, Ed25519 서명, 기관 HMAC 참조값 |
| `policy.py`, `policy_live.py` | 정책 묶음 서명·검증·목적지 상태, 운영 중 정책 다시 읽기(틀린 서명이면 이전 판 유지) |
| `oidc.py` | OIDC 액세스 토큰 검증(core 인증, control 관리자 확인) |
| `telemetry.py` | 텔레메트리 이벤트 v1 발행(pathmon 으로, 실패해도 판정 경로는 계속) |
| `observation.py` | 시험 관측 기록 v1(필드 '이름'과 해시만, 배너 "실제 운영에서는 볼 수 없음") |
| `http.py` | 서비스 사이 HTTP 안전장치(압축 응답 거부, 크기·시간 제한) |
| `webui.py` | 관리·관제 화면 정적 파일 제공(control·pathmon 공용). 빌드 산출물을 훑어 만든 목록의 열쇠로만 찾으므로 경로 순회가 되지 않고, CSP·nosniff 를 붙인다 |

## 생성물

| 원본 | 생성물 | 명령 |
|---|---|---|
| `schemas/*.schema.json` | `frontend/shared/types/generated/*.ts` | `cd frontend && npm run gen`(검사: `npm run gen:check`) |
| `codes.py` 의 사전 | `frontend/shared/generated/verdict_codes.json` | `python scripts/gen_ui_codes.py`(검사: `--check`) |

스키마를 바꾸면 판 규칙(`$id` 끝 숫자, 호환이 깨지면 올림)을 지키고 두 생성물을 다시 만든다. 시험: `testkit/scenarios/test_contracts.py`, `test_frontend.py`.
