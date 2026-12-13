# control — 관리 제어(8087, 관리망 n2sf-mgmt + 경계 내부망 zone_b)

정책 보기, 목적지 정지·재개, 판정 기록·경로 관제 중계, 시험 관측 보관을 맡는다. 모든 관리 API 는 Keycloak(또는 시험 발급자) 토큰의 `n2sf-admin` 역할을 요구하고, 망 배치로 관리망에서만 닿는다(E07). 외부 VM(relay, node)은 제어하지 않는다(FR-OPS-06).

| 파일 | 내용 |
|---|---|
| `approvals.py` | `ApprovalBook`은 역할을 확인해 정지·재개 요청·승인을 처리한다. 같은 계정의 승인은 GOV-POL-01로 거부한다. 요청과 승인은 control에서 확인하고 상태 항목에는 control의 재개 전용 서명이 들어간다. 이력은 JSONL로 남는다 |
| `observations.py` | 시험 관측 v1 필드만 남기고(`clean`) 중복을 걸러 보관. 보기에는 "실제 운영에서는 볼 수 없음" 배너 |
| `lab/services/control_app.py` | HTTP 서비스 |

행위자는 원 ID 대신 `actor_ref`(HMAC-SHA256 앞 16자리)로만 기록한다.

## API(모두 `authorization: Bearer <토큰>`, `/healthz` 만 예외)

| 메서드 | 경로 | 역할 | 설명 |
|---|---|---|---|
| GET | `/v1/policy` | admin | 정책 판, 범위표 판, 묶음 해시, 서명 키, 전송 정책, 실험 정책, 자동 규칙, 목적지(등급 상한, 상태, 승인 노드 키·모델 해시) |
| POST | `/v1/destinations/{dest_id}/suspend` | admin | 수동 정지 |
| POST | `/v1/destinations/{dest_id}/resume` | user 또는 admin | 재개 요청 `{"reason": "..."}` → 202 `proposal_id`(작성자) |
| GET | `/v1/approvals` | admin | 재개 요청과 승인 이력 |
| POST | `/v1/approvals/{id}/approve` | admin | 승인(작성자와 다른 계정만). 403 `GOV-POL-01`, 409 정책 판 바뀜 |
| POST | `/v1/approvals/{id}/reject` | admin | 거부 |
| GET | `/v1/verdicts`, `/v1/verdicts/{request_ref}` | admin | core 판정 기록 중계(원문 없음) |
| GET | `/v1/pathmon/{flow,requests,ohttp,rules,actions,alerts}`, `/v1/pathmon/requests/{ref}` | admin | pathmon 읽기 중계 |
| POST | `/v1/observations` | admin | 시험 관측 올리기 `{"records": [...]}`(호스트 수집기) |
| GET | `/v1/observations?observer=relay` | admin | 시험 관측 보기(배너, resource `test-observations`) |
| GET | `/v1/experiments` | admin | 실험 결과(O01, O01+, FR-TST-05 축소판, 경로 비교표). `docs/observation/*.json`(또는 `N2SF_EXPERIMENTS_DIR`)을 읽기만 한다. 배너, resource `test-experiments` |
| GET | `/ui/admin/`, `/ui/pathctl/` | 없음(화면 안 API 가 토큰 요구) | 관리 대시보드·경로 관제 화면(`frontend/dist`, `N2SF_UI_DIR`). CSP·nosniff·frame-ancestors none |

토큰이 없거나 틀리면 401, 역할이 모자라면 403 이다. 화면 정적 파일만 토큰 없이 받는다(빌드 산출물을 훑어 만든 목록의 열쇠로만 찾으므로 경로 순회가 되지 않는다).

## 실행

```bash
N2SF_STATE=state/control N2SF_POLICY_LIVE_DIR=state/policy_live N2SF_CONTROL_DATA=.run/control \
  N2SF_CORE_URL=http://127.0.0.1:8080 N2SF_PATHMON_URL=http://127.0.0.1:8086 python -m uvicorn lab.services.control_app:app --port 8087
```

정책 서명 키는 `state/admin/keys/policy_signing.json`(또는 `N2SF_POLICY_SIGNING_KEY`)에서 읽는다. 시험: `test_path_control.py`(CT01~CT03, PC02), `test_frontend.py`(UI02~UI05: 정적 파일·경로 순회·실험 결과 API).
