# pathmon — 경로 관제(8086, 경계 VM 내부망 zone_b)

core·egress의 텔레메트리 이벤트 v3(`backend/common/telemetry.py`)를 받아 요청별·구간별·릴레이별·목적지별로 모으고, 경로 위험 규칙(부록 11)을 판정한다. 각 발행자는 별도 키로 이벤트를 인증한다. 이벤트에는 기관 HMAC 참조값만 담는다.

| 파일 | 내용 |
|---|---|
| `monitor.py` | `EventCollector`(스키마 검사), `PathAggregator`(구간 5개·릴레이·목적지 집계, 요청 추적 최근 1000건), `RiskRuleEngine`(PC01~PC09), `Pathmon` |
| `lab/services/pathmon_app.py` | HTTP 서비스 |

## 규칙(부록 11)

| 규칙 | 구현 | 동작 |
|---|---|---|
| PC01 평문 격하 | 예 | B-PTH 이벤트를 규칙 적중으로 기록(이벤트·정책 판 포함). 차단 자체는 egress TransportGuard 가 이미 했다 |
| PC02 처리 출처 위반 | 예 | 반입 판정 D-FNO 또는 D-DRF 1건이면 core가 관제 전송 전에 목적지를 정지한다(정책 `auto_rules.suspend_on`). pathmon은 저장된 상태를 확인해 `applied_by`에 적용 주체를 표시하고 재개를 제안한다. control의 승인과 재개 전용 서명이 있어야 다시 송신할 수 있다 |
| PC03 키 설정 불일치 | 예 | egress 키 핀 검사의 B-KEY 이벤트를 적중으로 기록하고(차단은 egress 가 이미 함), 관측한 key_id·키 설정 SHA-256(공개 값)으로 핀 갱신 제안(`update_pin`, `detail`)을 남긴다. 핀 갱신은 이 제안을 control 이 정책 초안으로 불러와(`POST /admin/policy/drafts {"from_proposal": N}`) 다른 관리자가 승인하고 관리 PC 도구가 서명한 새 정책 판으로만 한다(`lab.tools.policy pin-proposal`) |
| PC04 식별 정보 포함 | 예 | egress 식별 위생 검사의 B-IDN 이벤트를 적중으로 기록한다 |
| PC05~PC07 | 아니오 | `state: not_implemented`. PC05 입력인 최근 1분 비캡슐 응답 수는 `/v1/ohttp` 에 나온다 |
| PC08 키 설정 분할 | 예 | egress 가 실제로 쓴 키 설정(이벤트 `key_config_sha256`)이 등록 때 나눈 공용 게시값 사본(pathmon 상태 `ohttp_key_config.json`)과 다르면 (목적지, 해시)마다 한 번 경고한다. 정책 `transport.key_posting.on_mismatch = suspend` 이면 목적지를 정지한다(기본 warn) |
| PC09 크기 분석 | 예 | 정책 패딩이 꺼진 채 캡슐을 보내면 정책 판마다 한 번 패딩 권고(코드 없음, 동작 없음). 시연 기본값(끔)에서는 첫 OHTTP 요청 뒤 적중으로 보이는 것이 정상이다 |

규칙의 구현 표시는 실제 송신 검사와 같다(FR-PTH-05): 송신 검사(egress TransportGuard)는 path → key → idn 이 늘 켜져 있다.

자동 동작은 닫는 쪽(정지·차단)만 할 수 있다. `AutoAction` 은 여는 동작을 만들면 예외를 내고, 여는 동작(`ControlProposal`)은 적용하지 않은 제안으로만 남는다.

## API

| 메서드 | 경로 | 설명 |
|---|---|---|
| POST | `/v1/events` | 이벤트 1건(16KiB 이하). 202 수락, 400 스키마 위반 |
| GET | `/v1/flow` | 구간 5개(`terminal-core`, `core-egress`, `core-node_int`, `egress-relay`, `relay-node`)의 보호 방식·각 지점이 보는 것·건수·판정·코드·`health`(ok/warn/bad), 릴레이·목적지 집계(목적지는 `status` active/suspended) |
| GET | `/v1/requests?limit=50` | 최근 요청 요약(request_ref, last_stage, verdict, codes, dest_id, transport, policy_version) |
| GET | `/v1/requests/{request_ref}` | 요청 추적: 단계별 판정·코드·통제(controls)·지연 |
| GET | `/v1/ohttp` | 키 ID, KEM/KDF/AEAD, 키 설정 해시와 핀 일치 여부, 공용 게시값 상태(`posting`: 등록 때 사본과 egress 가 쓴 키 설정, match/split), 정책 패딩, ohttp-req/res 건수, 캡슐 아닌 응답 수(누적과 최근 1분) |
| GET | `/v1/rules` | PC01~PC09 상태(idle/triggered/not_implemented), 적중 수, 마지막 코드·정책 판, 목적지 상태 |
| GET | `/v1/actions` | 자동 동작(닫는 쪽)과 제안(재개, 핀 갱신. 핀 갱신 제안의 `detail` 은 관측한 key_id·키 설정 SHA-256) |
| GET | `/v1/alerts` | 규칙 적중 기록 |
| GET | `/healthz` | 상태 |
| GET | `/v1/pathmon/{flow,requests,ohttp,rules,actions,alerts}`, `/v1/pathmon/requests/{ref}` | 위 읽기 API 의 별칭(control 중계와 같은 경로). 경로 관제 화면이 어느 서버에서 열려도 같은 경로를 쓰게 한다 |
| GET | `/ui/pathctl/` | 경로 관제 화면(`frontend/dist`, `N2SF_UI_DIR`). 읽기만, 승인·시험 관측 없음. 정적 파일은 빌드 목록의 열쇠로만 찾는다(`backend/common/webui.py`) |

읽기 API 는 경계 VM 밖에 열지 않는다. 관리망에서는 control 의 `/v1/pathmon/*` 중계로 본다(관리자 토큰 필요).

## 실행

```bash
N2SF_STATE=state/pathmon N2SF_POLICY_LIVE_DIR=state/policy_live python -m uvicorn lab.services.pathmon_app:app --port 8086
```

시험: `testkit/scenarios/test_path_control.py`(PM01~PM04, PC02).
