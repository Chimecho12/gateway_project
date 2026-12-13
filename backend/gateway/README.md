# gateway — core(8080)와 egress(8081), 경계 VM

core 는 단말 요청을 고정 단계(인증 → 단말 상태 → 형식 → 내용 판정 → 확인서 → 송신 → 반입 판정 → 전달 → 기록)로 처리하고, egress 는 core 가 넘긴 요청을 경로 방식에 맞춰 기관 밖으로 보낸다. 등급은 core 가 계산하지 않는다(내용 판정은 dlp-svc). 원문과 사용자·단말 식별자 원값은 판정 기록·텔레메트리에 남기지 않는다(기관 HMAC 참조값만).

| 폴더·파일 | 내용 |
|---|---|
| `core/pipeline.py` | `PipelineOrchestrator`: 고정 단계 실행, 단계마다 텔레메트리 이벤트 v1 |
| `core/auth.py`, `core/posture.py` | 인증(OIDC, 구현은 `backend/common/oidc.py`), 단말 상태 |
| `core/manifest/`, `core/labels/` | 매니페스트 재조립·피복 검사, 문서 라벨 읽기 |
| `core/dlp_client.py` | dlp-svc 호출(IF-API-04, 실패하면 B-ERR) |
| `core/certificate.py` | 내부 확인서 v3(기관 확인서 키 서명), 외부용 확인서(`backend/common/xcert.py`, 분석서 4.6.2 계약 xcert_version "1", 스키마 판 3, 공용 경계 키 서명, 기관 식별 필드는 `cert_commitment` 안에만) |
| `core/import_judge.py` | 응답 반입 판정(처리 증거·모델 해시·노드 키·확인서 결속과 커밋먼트 열기·응답 해시) |
| `core/records.py`, `core/statement.py` | 판정 기록 v2, 등급 근거서·안내문 |
| `core/policy_store.py` | 정책 묶음·목적지 상태 |
| `egress/guard/` | 송신 검사(TransportGuard, B-PTH·B-KEY·B-IDN, README 따로) |
| `lab/services/core_app.py`, `lab/services/egress_app.py` | HTTP 서비스 |

## 계약

| 방향 | 형식 |
|---|---|
| 단말 → core | `POST /v1/chat/completions`, `authorization: Bearer <OIDC>`, `x-n2sf-transport: ohttp(기본) / ohttp-only / plain`, `x-n2sf-terminal-id`, `x-n2sf-certificate-profile: external(기본) / current(O1 실험)`. 본문은 매니페스트(`backend/common/schemas/manifest.schema.json`) |
| core 읽기 | `GET /v1/verdicts?limit&action&code&dest_id&path_mode&since`, `GET /v1/verdicts/{request_ref}`(관리자 전용 판정 기록), `GET /v1/codes`(판정 코드 사전) |
| core → egress | `POST /send`: 노드로 보낼 확인서 + `certificate_profile` + 재조립 본문. 외부용 확인서면 `salt` 는 null(확인서 안에 있음). egress 는 등록부·서명 키를 갖지 않고 공용 경계 공개키 링만 갖는다 |
| egress → 릴레이 | 경로 ③ `ohttp`(외부용 확인서를 캡슐 안 BHTTP 헤더 `n2sf-certificate` 하나에), ② `ohttp-only`(실험 정책), ① `plain`(비교용, 정책 `transport.mode = plain_allowed` 일 때만) |
| core·egress → pathmon | 텔레메트리 이벤트 v1(`telemetry_event.schema.json`), 실패해도 판정 경로는 계속 |

판정 기록 읽기 API는 `n2sf-admin` 토큰을 검증한다. 관리망의 control도 같은 토큰을 검증하고 core에 전달한다. v2 기록은 구성요소별 규칙 ID를 포함하며 기존 v1 기록도 읽을 수 있다.

외부 송신 요청은 core와 egress 사이의 전용 키로 인증한다. 경로 ①·②에는 서명된 실험 정책과 `n2sf-experimenter` 역할이 필요하다.

경로 ①·③의 외부 노드는 외부용 확인서(FR-CRT-03~08, DR-SCH-04, 분석서 4.6.2 계약 xcert_version "1")만 받는다. dest_id 는 정책 목적지의 `xcert_dest_id`(노드 공용 식별자, 예 node-01, 모든 기관이 같은 값), nonce·salt 는 내부 확인서와 같은 바이트를 base64url 로 적고(16·32바이트), 유효기간은 60초다. 담기는 필드는 11개다: xcert_version, nonce, issued_at, expires_at, dest_id, grade_ceiling, salt, body_digest, cert_commitment, boundary_kid, boundary_sig.
- 기관 확인서 키 ID, 세션 연쇄, 정책·등록부·카탈로그 판, 사용자·단말·요청 참조값은 넣지 않는다. 대신 `cert_commitment = SHA-256(c_salt ‖ JCS(내부 확인서))` 로만 가리킨다.
- c_salt 는 요청마다 32바이트 무작위다. core 의 내부 확인서 보관소(`S_STORE/commitment_salts.jsonl`)에만 두며 판정 기록·읽기 API·텔레메트리에는 넣지 않는다.
- 서명은 승인된 기관 게이트웨이들이 함께 쓰는 공용 경계 키(`state/core/keys/boundary_shared_signing.json`, 키 ID `bnd-2026-12`)로 한다. 시각은 10초 단위로 내리고 유효기간은 120초로 모든 기관이 같다.
- 반입 판정 4단계(D-SWP)는 처리 증거와 송신한 외부용 확인서·본문의 결속을 본다. 디렉터리 저장소에서는 송신 전에 봉인한 내부 확인서와 열기 재료를 다시 읽으며, 메모리 저장소에서는 복사본을 대조한다. 열기는 송신부터 반입까지 보관소의 훼손·누락을 확인한다. 노드 응답은 외부용 확인서 해시, 요청 결속, 응답 해시로 대조한다.

현행 확인서(기관 키 서명·세션 연쇄, FR-CRT-09 의 O1 구성)를 노드에 보내려면 두 조건이 모두 필요하다. 하나는 서명된 실험 정책 `experiments.current_certificate`, 다른 하나는 `n2sf-experimenter` 역할이다. 그리고 경로 ③ 이어야 한다. 아니면 B-IDN 이다. 이렇게 보낸 요청은 판정 기록에 `experimental = true` 와 단계 메모로 남는다.

공용 경계 키는 승인된 기관 수(익명 집합 N)만큼만 기관을 가린다. 클라이언트 익명 인증(Privacy Pass 등)은 범위 밖이다.

세션 하한은 매니페스트 세션 안에서 적용된다. 다른 세션에서도 이전 응답의 등급은 응답 원장에서 읽는다. 단말 참조값은 토큰에 결속된 단말 ID의 기관 HMAC이다. 단말 상태는 미확인으로 기록한다.

## 실행

```bash
# scripts/local_up.sh 가 하는 일과 같다(나머지 서비스 주소는 그 파일 참고)
N2SF_STATE=state/core N2SF_EGRESS_URL=http://127.0.0.1:8081 N2SF_INTERNAL_NODE_URL=http://127.0.0.1:8084 N2SF_DLP_URL=http://127.0.0.1:8085 \
  N2SF_PATHMON_URL=http://127.0.0.1:8086 N2SF_POLICY_LIVE_DIR=state/policy_live N2SF_POLICY_STATUS_DIR=state/policy_status N2SF_AUDIT_DIR=.run/audit \
  python -m uvicorn lab.services.core_app:app --host 127.0.0.1 --port 8080
N2SF_STATE=state/egress N2SF_RELAY_URL=http://127.0.0.1:8082 N2SF_PATHMON_URL=http://127.0.0.1:8086 N2SF_POLICY_LIVE_DIR=state/policy_live \
  python -m uvicorn lab.services.egress_app:app --host 127.0.0.1 --port 8081
```

| 설정 | 뜻 |
|---|---|
| `N2SF_STATE` | provision 이 만든 서비스별 상태 폴더(열쇠·등록부·정책) |
| `N2SF_DLP_URL`, `N2SF_DLP_TIMEOUT_MS` | dlp-svc 주소와 제한 시간(기본 2000) |
| `N2SF_PATHMON_URL` | 비우면 텔레메트리를 보내지 않는다 |
| `N2SF_POLICY_LIVE_DIR`, `N2SF_POLICY_STATUS_DIR` | 서명된 운영 중 정책과 정지·재개 상태의 각 폴더. 정책 서명이 틀리면 이전 판 유지 |
| `N2SF_OIDC_ISSUER`, `N2SF_OIDC_AUDIENCE`, `N2SF_OIDC_JWKS_URL` | 실제 Keycloak 으로 바꿀 때만. 비우면 시험 발급자. JWKS URL 은 https 만 받는다 |
| `N2SF_OIDC_JWKS_HTTP`, `N2SF_OIDC_JWKS_PINS` | 내부망 http 로 JWKS 를 받을 때만: `N2SF_OIDC_JWKS_HTTP=1` 과 RFC 7638 열쇠 지문(쉼표 구분)을 함께 줘야 한다. 지문이 없으면 기동하지 않고, 지문에 없는 열쇠는 버린다(R1-L9) |
| `N2SF_RUNTIME_DIR` | 재전송 장부(텔레메트리·반입 nonce·봉투·위임)를 파일로 남기는 곳. 비우면 기동 시각 이전 값을 거부하는 울타리로 동작(R2-L1) |
| `N2SF_STORE_RECHECK_SECONDS` | 쓰기 실패 후 봉인 사슬을 재검증할 수 있는 최소 간격(기본 5초, 유한한 양수). 기다리는 동안에는 쓰기를 거부한다 |
| `N2SF_STORE_LOCK_WAIT_SECONDS` | core 기동 시 사용 중인 봉인 저장소 잠금의 최대 대기 시간(기본 5초, 유한한 0 이상). 0이면 즉시 거부한다 |
| `N2SF_GUARD_CHECKS` | 예전 설정과의 호환용. egress 송신 검사는 설정과 무관하게 path → key → idn 이 늘 들어간다(D1). 비었거나 모르는 이름이면 egress 가 기동하지 않는다(R2-M3) |

저장소 3판은 판정 기록·내부 확인서·열기 재료를 AES-256-GCM으로 봉인한다. 기동 시 파일 종류마다 순번·사슬 해시·봉인한 마지막 위치를 검증한다. 판 1·2는 읽을 수 있고 다음 쓰기부터 사슬에 포함된다. 기본 경로는 `./secure/sealed_audit` 이다. 열쇠와 암호문에 모두 접근할 수 있는 호스트 사용자는 복호할 수 있다. 운영에서는 별도 보호를 적용한 호스트 볼륨을 `S_STORE`로 지정한다.

비정상 종료로 마지막 표식 뒤에 완전한 행 한 개가 남으면 순번, 직전 사슬 해시, AEAD를 모두 검증한 후 표식을 올리고 기동한다. 끊긴 끝줄에는 core를 중지하고 감사 폴더(숨김 표식 포함)를 백업한 뒤 다음 명령을 실행한다. 마지막 표식까지 온전할 때만 활성 파일의 끊긴 끝줄을 자른다. 중간 훼손·누락은 기동과 복구를 거부하므로 운영자는 검증된 백업을 확인한다.

```sh
# 호스트에서 직접 실행한 core와 같은 환경에서 복구. 로컬 스크립트의 첫 경로는 .run/audit
python -m backend.gateway.core.repair_records ./secure/sealed_audit ./state/core/keys/store_key.json

# Compose로 띄웠다면 같은 프로젝트 설정으로 실행
docker compose stop gateway_core
MSYS_NO_PATHCONV=1 docker compose run --rm --no-deps -T gateway_core \
  python -m backend.gateway.core.repair_records /data/audit /state/keys/store_key.json
docker compose start gateway_core
```

core와 복구 도구는 같은 폴더를 동시에 열 수 없다. 배타 잠금은 프로세스가 종료되면 풀리며 `.verdict-store.lock` 폴더는 그대로 둔다. core는 사용 중인 잠금만 설정된 시간 동안 다시 시도한다. 복구 도구는 즉시 거부한다. Docker Desktop에서는 서비스 이미지로 복구한다.

잠금 환경이 다르다는 오류가 나면 core와 실행 중인 복구 도구를 끄고 감사 폴더를 백업한 뒤 `.verdict-store.lock` 폴더를 옮기고(삭제하지 않는다) core와 같은 환경에서 다시 연다. 백업·이관 때 `.verdict-store.lock`은 복사하지 않는다. Windows와 Linux 사이에 저장소를 이관하려면 core를 끄고 백업한 뒤 봉인 파일과 숨김 사슬 표식을 새 경로에 복사한다. 잠금 폴더는 새 경로의 첫 개방에서 만들어진다.

core를 다시 켜고 `/healthz`의 `ok`를 확인한다. `store.write_failed`가 참이거나 `pc02.pending`이 0보다 크면 `ok=false`다. 쓰기가 실패한 뒤 재검증 간격이 지나면 `/healthz`가 디스크를 읽어 봉인 사슬을 재검증한다. 검증이 성공하거나 이후 쓰기가 재검증과 저장에 성공하면 쓰기 실패 래치가 해제된다. 관제의 텔레메트리 전달 표에는 PC02 미완료 수와 봉인 저장소 쓰기 실패 여부가 함께 표시된다. 발급한 내부 확인서와 열기 재료는 송신 준비 전에 저장한다. 저장 완료 전에 실패한 판정은 `cert_hash`가 비어 있다.

관리자 조회는 control의 위임 주장(`x-n2sf-delegation`, CTL-DELEG-01 서명, 30초, 1회용)과 GET의 경로·쿼리를 확인한다. PC02 반입 차단은 관제 전송 전에 공유 상태에 정지를 기록한다. 공유 파일 쓰기가 실패하면 core의 런타임 폴더에 미완료 정지를 남겨 재시작 뒤에도 해당 목적지를 차단한다. 상태 저장 실패가 표시되면 쓰기 경로를 복구하고 필요 시 control에서 수동 정지를 기록한 뒤 두 계정으로 재개를 승인한다. 정지 실패 뒤에 기록한 유효한 서명 재개를 읽으면 core의 미완료 표식이 해제된다.

## 판정 지연 측정

`python -m testkit.bench.latency --n 200`으로 8KB 이내 내용 판정과 외부용 확인서 반입 판정을 각각 200회 측정했다. 반입은 디렉터리 저장소에서 봉인 행을 다시 읽고, `--file-nonces`를 주면 배포와 같은 파일 nonce 장부를 사용한다. HTTP 왕복은 측정 범위 밖이다.

| 환경 | 내용 판정 p95 (8KB, 기준 100ms) | 반입 판정 p95 (기준 30ms) |
| --- | ---: | ---: |
| Windows · 메모리 nonce 장부 | 52.55ms | 21.09ms |
| Windows · 파일 nonce 장부 | 44.80ms | 45.84ms (초과) |
| Docker Desktop Linux · 파일 nonce 장부 | 55.03ms | 10.52ms |

확인서와 열기 재료의 송신 전 봉인 쓰기 p95는 같은 순서로 18.45ms, 27.37ms, 35.86ms였다. 이 시간은 반입 판정 시간과 별도로 측정했다.

시험: `testkit/scenarios/test_gateway_core.py`, `test_manifest_scenarios.py`, `test_import_judge.py`, `test_ohttp.py`, `test_path_control.py`. 회귀: `bash scripts/suite.sh local`.
