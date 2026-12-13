# control — 관리 제어(8087, 관리망 n2sf-mgmt + 경계 내부망 zone_b)

정책 보기, 정책 초안·차이 보기·2인 승인(서명·배포는 관리 PC 도구), 정책 판 보존, 검사 범위표 현황, 목적지 정지·재개, 판정 기록·경로 관제 중계, 시험 관측 보관을 맡는다. 모든 관리 API 는 Keycloak(또는 시험 발급자) 토큰의 `n2sf-admin` 역할을 요구하고, 망 배치로 관리망에서만 닿는다(E07). 외부 VM(relay, node)은 제어하지 않는다(FR-OPS-06).

| 파일 | 내용 |
|---|---|
| `approvals.py` | `ApprovalBook`은 역할을 확인해 정지·재개 요청·승인을 처리한다. 같은 계정의 승인은 GOV-POL-01로 거부한다. 요청과 승인은 control에서 확인하고 상태 항목에는 control의 재개 전용 서명이 들어간다. 이력은 JSONL로 남는다 |
| `policy_drafts.py` | `DraftBook`: 정책 초안(쓰기 한 번 파일 + 조작 기록 행)·차이·2인 승인(GOV-POL-01). 승인하면 근거 칸을 채우고 승인 전용 열쇠(POL-APPROVE-01)로 승인서를 서명한다. 적재 기록으로 배포됨·지난 판·적재 거부를 정한다. `PolicyArchive`: 적재한 서명 묶음과 그때 범위표를 판마다 보존(GOV-POL-02) |
| `observations.py` | 시험 관측 v1 필드만 남기고(`clean`) 중복을 걸러 보관. 보기에는 "실제 운영에서는 볼 수 없음" 배너 |
| `terminals.py` | 단말 상태 보고 수신(IF-API-02 상태 보고, D4): `TerminalIntake` 가 mTLS 로 확인한 단말 인증서 신원과 보고(terminal_report 판 1, 16KiB 이하)를 받아 단말 상태 등록부(terminal_record 판 1)에 쓴다. 단말 ID 는 terminal-ref 하위 키로만 참조값을 만들고 원값·규칙 원문은 남기지 않는다. 이 수신은 업무망 전용 `lab/services/agent_app.py`(8089, `/agent/*` 만)가 띄운다 |
| `lab/services/control_app.py` | HTTP 서비스 |

행위자는 원 ID 대신 `actor_ref`(HMAC-SHA256 앞 16자리)로만 기록한다.

## API(모두 `authorization: Bearer <토큰>`, `/healthz` 만 예외)

관리 API 의 정본 경로는 `/admin/*` 이고, 아래 `/v1/*` 경로는 같은 처리의 옛 별칭으로 남긴다(결정 5). 새 화면은 `/admin/*` 를 부른다.

| 메서드 | 경로 | 역할 | 설명 |
|---|---|---|---|
| GET | `/admin/policy`(`/v1/policy`) | admin | 정책 판·발행 번호·묶음 판, 범위표 판·해시, 묶음 해시, 서명 키, 2인 승인서 요약, 전송 정책, 실험 정책, 자동 규칙, 목적지(등급 상한, 상태, 승인 노드 키·모델 해시와 근거), 적재 상태(`loader`: 거부 수, 마지막 거부) |
| GET | `/admin/policy/draft-template` | admin | 지금 적재된 판의 초안 내용(발행 번호·승인서·서명 뺀 것) |
| GET·POST | `/admin/policy/drafts` | admin | 초안 목록 / 초안 만들기 `{"proposed", "reason", "origin"}` 또는 경로 관제 제안(핀 갱신 PC03·릴레이 전환 PC05·목적지 보류 PC07, 반영 안 된 것만)에서 `{"from_proposal": N}` → 201(모르는 종류·반영된 제안 409) |
| GET | `/admin/policy/drafts/{id}` | admin | 초안 요약·내용·승인서(관리 PC 도구가 받아 서명) |
| POST | `/admin/policy/drafts/{id}/approve`, `/reject` | admin | 승인(작성자와 다른 계정만, 403 `GOV-POL-01`, 바탕 판이 바뀌면 409 `stale`) / 거절 |
| GET | `/admin/policy/versions?issue=N\|at=시각\|policy_version=V` | admin | 적재한 판 이력, 그 판의 서명 묶음 그대로(GOV-POL-02) |
| GET | `/admin/policy/scope/{sha256}` | admin | 그 판이 묶은 범위표 원문(YAML) |
| GET | `/admin/dlp-scope` | admin | 검사 범위표 현황(FR-OPS-08): 칸 상태·칸 수·묶음 대조·기본값 칸 판정 건수(core `/v1/scope-usage` 위임 조회) |
| POST | `/v1/destinations/{dest_id}/suspend` | admin | 수동 정지 |
| POST | `/v1/destinations/{dest_id}/resume` | user 또는 admin | 재개 요청 `{"reason": "..."}` → 202 `proposal_id`(작성자) |
| GET | `/v1/approvals` | admin | 재개 요청과 승인 이력 |
| POST | `/v1/approvals/{id}/approve` | admin | 승인(작성자와 다른 계정만). 403 `GOV-POL-01`, 409 정책 판 바뀜 |
| POST | `/v1/approvals/{id}/reject` | admin | 거부 |
| GET | `/v1/verdicts`, `/v1/verdicts/{request_ref}` | admin | core 판정 기록 중계(원문 없음) |
| GET | `/v1/pathmon/{flow,requests,ohttp,rules,actions,alerts,conditions}`, `/v1/pathmon/requests/{ref}` | admin | pathmon 읽기 중계 |
| POST | `/v1/observations` | admin | 시험 관측 올리기 `{"records": [...]}`(호스트 수집기) |
| GET | `/v1/observations?observer=relay` | admin | 시험 관측 보기(배너, resource `test-observations`) |
| GET | `/admin/terminals`(`/v1/terminals`) | admin | 단말 상태 목록(FR-OPS-01, FR-ICN-01): 등록부의 단말마다 core 와 같은 판단(허용·미확인·시한 초과·격리)과 이유, 마지막 보고, 규칙 해시 일치, 자체 점검, 서명 정책 terminals 칸. 단말 참조값만(원값·인증서 지문 없음). 열람은 조작 기록 `terminal_view` |
| GET | `/admin/dp-audit/{samples\|registry\|baseline\|ledger\|proposals\|stats\|weekly}`(`/v1/dp-audit/...`) | auditor(`n2sf-auditor`) | 사후 표본 감사 읽기(D7, `backend/audit/README.md`): 표본 상태·등록부·기준선과 최근 n건 집계·감사 대장·정지 제안·주간 대장(코드별 수, 증명 시간 중앙값, 선정 → 첨부 시간). core `/v1/dp-audit/*` 위임 조회. 참조값·상태·해시·수치만(원문·토큰 열 없음). 열람은 조작 기록 `dp_audit_view`, 역할이 없으면 403·`access_denied` |
| POST | `/admin/dp-audit/proposals/{id}/decide` | admin | 정지·점검 제안 결정 `{"decision": "accept"\|"reject", "reason"}`(한 번만, 이미 결정하면 409). 수락한 목적지 정지 제안은 목적지 보류(MANUAL)로 이어진다. 조작 기록 `dp_proposal_decision` |
| GET | `/v1/experiments` | admin | 실험 결과(O01, O01+, FR-TST-05 축소판, 경로 비교표). `docs/observation/*.json`(또는 `N2SF_EXPERIMENTS_DIR`)을 읽기만 한다. 배너, resource `test-experiments` |
| GET | `/ui/admin/`, `/ui/pathctl/` | 없음(화면 안 API 가 토큰 요구) | 관리 대시보드·경로 관제 화면(`frontend/dist`, `N2SF_UI_DIR`). CSP·nosniff·frame-ancestors none |

토큰이 없거나 틀리면 401, 역할이 모자라면 403 이다. 화면 정적 파일만 토큰 없이 받는다(빌드 산출물을 훑어 만든 목록의 열쇠로만 찾으므로 경로 순회가 되지 않는다).

## 실행

```bash
N2SF_STATE=state/control N2SF_POLICY_LIVE_DIR=state/policy_live N2SF_CONTROL_DATA=.run/control \
  N2SF_CORE_URL=http://127.0.0.1:8080 N2SF_PATHMON_URL=http://127.0.0.1:8086 python -m uvicorn lab.services.control_app:app --port 8087
```

control 에는 정책 묶음 서명 키가 없다(R2-M4). 2인 승인서는 `state/control/keys/policy_approval_signing.json`(POL-APPROVE-01)으로 서명하고, 관리 PC 도구(`lab.tools.policy sign`, `n2sf.ps1 policy-sign`)가 그 승인서와 내용 해시를 확인한 뒤에만 `state/admin/keys/policy_signing.json` 으로 묶음을 서명한다. 서명 전에 관리 PC 가 자기 보관 판과 직접 비교한 차이를 모두 보이고 `yes`(콘솔이 아니면 `--yes`·`-Yes`)를 받는다(CR-W4-06). 변경이 200건을 넘는 초안은 승인하지 않는다(409 `too_many_changes`, CR-W4-07).

한계(검토 B M-1·M-2, 코드는 그대로):
- 승인서(POL-APPROVE-01) 확인은 control 과 관리 PC 도구가 한다. 서명 단말 정책을 읽는 core·에이전트 수신(`lab/services/runtime.py`·`agent_app.py` 의 `terminal_policy_watcher(state)`)과 단말 에이전트(`lab/agent/__main__.py` `load_policy(…, self.ring)`)는 정책 서명 키만 확인한다. 소비 쪽 최종 방어선은 정책 서명 키다.
- 단말 상태 보고는 단말의 자기 신고다. 규칙 해시는 적용기가 그 프로필이 걸렸다고(synced) 하면 템플릿 해시를 보내며 실제 nft 목록을 해시한 값이 아니다. 수신 쪽은 `seq` 증가를 확인하지 않고, 단말 컨테이너와 에이전트가 같은 단말 열쇠(`device.key`, `lab/tools/provision.py` KEY_PLACEMENT)를 쓴다. 침해된 단말은 정상 보고를 직접 낼 수 있다. 시험: `test_policy_flow.py`(PF01~PF12). 시험: `test_path_control.py`(CT01~CT03, PC02), `test_frontend.py`(UI02~UI05: 정적 파일·경로 순회·실험 결과 API).
