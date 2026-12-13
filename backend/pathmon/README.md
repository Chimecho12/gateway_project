# pathmon — 경로 관제(8086, 경계 VM 내부망 zone_b)

core·egress의 텔레메트리 이벤트 v3(`backend/common/telemetry.py`)를 받아 요청별·구간별·릴레이별·목적지별로 모으고, 경로 위험 규칙(부록 11)을 판정한다. 각 발행자는 별도 키로 이벤트를 인증한다. 이벤트에는 기관 HMAC 참조값만 담는다.

| 파일 | 내용 |
|---|---|
| `monitor.py` | `EventCollector`(스키마 검사), `PathAggregator`(구간 5개·릴레이·목적지 집계, 요청 추적 최근 1000건, 릴레이별·목적지별 최근 창 표본), `RiskRuleEngine`(PC01~PC09), `Pathmon`(흐름도·제안·비식별 조건판) |
| `lab/services/pathmon_app.py` | HTTP 서비스 |

## 규칙(부록 11)

| 규칙 | 구현 | 동작 |
|---|---|---|
| PC01 평문 격하 | 예 | B-PTH 이벤트를 규칙 적중으로 기록(이벤트·정책 판 포함). 차단 자체는 egress TransportGuard 가 이미 했다 |
| PC02 처리 출처 위반 | 예 | 반입 판정 D-FNO 또는 D-DRF 1건이면 core가 관제 전송 전에 목적지를 정지한다(정책 `auto_rules.suspend_on`). pathmon은 저장된 상태를 확인해 `applied_by`에 적용 주체를 표시하고 재개를 제안한다. control의 승인과 재개 전용 서명이 있어야 다시 송신할 수 있다 |
| PC03 키 설정 불일치 | 예 | egress 키 핀 검사의 B-KEY 이벤트를 적중으로 기록하고(차단은 egress 가 이미 함), 관측한 key_id·키 설정 SHA-256(공개 값)으로 핀 갱신 제안(`update_pin`, `detail`)을 남긴다. 핀 갱신은 이 제안을 control 이 정책 초안으로 불러와(`POST /admin/policy/drafts {"from_proposal": N}`) 다른 관리자가 승인하고 관리 PC 도구가 서명한 새 정책 판으로만 한다(`lab.tools.policy pin-proposal`) |
| PC04 식별 정보 포함 | 예 | egress 식별 위생 검사의 B-IDN 이벤트를 적중으로 기록한다 |
| PC05 릴레이 이상 | 예 | 릴레이별 최근 창(정책 `risk_thresholds.pc05`, 시작값 60초·표본 3·오류율 0.5·p95 20000ms·비캡슐 5)에서 오류율 또는 p95 가 임계 이상이거나 비캡슐 응답이 임계 이상이면 경고한다. 나쁜 동안 같은 릴레이의 요청은 한 경보에 묶고(`count`, `last_request_ref`) 창이 회복되면 다시 발화할 수 있다. 그 릴레이가 주 릴레이이고 운영 주체가 다른 예비가 있으면(IF-NET-05) 전환 제안(`switch_relay`, `detail` 은 from·to·to_operator)을 남긴다. egress 는 스스로 예비로 바꾸지 않는다(T-NET). 전환은 제안을 control 초안으로 불러와 2인 승인 → 관리 PC 서명(`lab.tools.policy relay-proposal`, `n2sf.ps1 relay switch`)으로만 한다(GOV-POL-03) |
| PC06 비공모 조건 | 예 | 요청이 지난 릴레이의 운영 주체 라벨이 목적지(AI 쪽) 운영 주체와 같으면 경고(정책 판·릴레이·목적지마다 한 번). 비식별 조건판 C1 이 같은 비교를 보인다 |
| PC07 증거 위반 비율 | 예 | 목적지별 최근 창(`risk_thresholds.pc07`, 시작값 600초·표본 5·비율 0.2)의 반입 판정 가운데 D-EVI·D-RPL 비율이 임계 이상이면 경고하고 보류 제안(`hold_destination`: 그 목적지를 정지한 정책 판)을 남긴다. 나쁜 동안은 한 경보에 묶는다 |
| PC08 키 설정 분할 | 예 | egress 가 실제로 쓴 키 설정(이벤트 `key_config_sha256`)이 등록 때 나눈 공용 게시값 사본(pathmon 상태 `ohttp_key_config.json`)과 다르면 (목적지, 해시)마다 한 번 경고한다. 정책 `transport.key_posting.on_mismatch = suspend` 이면 목적지를 정지한다(기본 warn) |
| PC09 크기 분석 | 예 | 정책 패딩이 꺼진 채 캡슐을 보내면 정책 판마다 한 번 패딩 권고(코드 없음, 동작 없음). 시연 기본값(끔)에서는 첫 OHTTP 요청 뒤 적중으로 보이는 것이 정상이다 |

규칙의 구현 표시는 실제 송신 검사와 같다(FR-PTH-05): 송신 검사(egress TransportGuard)는 path → key → idn 이 늘 켜져 있다.

자동 동작은 닫는 쪽(정지·차단)만 할 수 있다. `AutoAction` 은 여는 동작을 만들면 예외를 내고, 여는 동작과 정책 변경(`ControlProposal`: 재개·핀 갱신·릴레이 전환·목적지 보류)은 적용하지 않은 제안으로만 남는다. 운영 중 판이 제안 내용을 담게 되면(주 릴레이가 전환 대상, 핀이 관측 값, 목적지가 정지) 제안에 `applied`·`applied_in`(그 판)을 표시한다.

PC05·PC07 의 임계는 문서에 수치가 없어 서명 정책 칸 `risk_thresholds`(판 8)에 시작값으로 두었다. 바꾸려면 정책 초안 → 2인 승인 → 관리 PC 서명이다. 판 4~7 묶음은 시작값으로 읽는다.

## API

| 메서드 | 경로 | 설명 |
|---|---|---|
| POST | `/v1/events` | 이벤트 1건(16KiB 이하). 202 수락, 400 스키마 위반 |
| GET | `/v1/flow` | 구간 5개(`terminal-core`, `core-egress`, `core-node_int`, `egress-relay`, `relay-node`)의 보호 방식·각 지점이 보는 것·건수·판정·코드·`health`(ok/warn/bad), 주 릴레이(`primary_relay`), 릴레이 행(정책의 주·예비 먼저, 역할·운영 주체 라벨·PC05 창 `window`·`pc05` ok/bad/idle, 정책에 없는 관측 릴레이는 `unlisted`), 목적지 집계(목적지는 `status` active/suspended) |
| GET | `/v1/requests?limit=50` | 최근 요청 요약(request_ref, last_stage, verdict, codes, dest_id, transport, policy_version) |
| GET | `/v1/requests/{request_ref}` | 요청 추적: 단계별 판정·코드·통제(controls)·지연 |
| GET | `/v1/ohttp` | 키 ID, KEM/KDF/AEAD, 키 설정 해시와 핀 일치 여부, 공용 게시값 상태(`posting`: 등록 때 사본과 egress 가 쓴 키 설정, match/split), 정책 패딩, ohttp-req/res 건수, 캡슐 아닌 응답 수(누적과 최근 1분) |
| GET | `/v1/rules` | PC01~PC09 상태(idle/triggered/not_implemented), 적중 수, 마지막 코드·정책 판, 목적지 상태 |
| GET | `/v1/actions` | 자동 동작(닫는 쪽)과 제안(재개, 핀 갱신, 릴레이 전환, 목적지 보류. `detail` 은 공개 값·라벨·건수, 반영되면 `applied_in`) |
| GET | `/v1/conditions` | 비식별 조건판 C1~C4(FR-PTH-09): C1 릴레이·AI 쪽 운영 주체 분리, C2 같은 릴레이·같은 키 설정(게시값 대조), C3 캡슐 안 식별 정보 없음(egress 송신 검사 path·key·idn), C4 내용 속 식별 정보 없음(범위표 AGY_ID 칸). 상태와 근거 라벨·건수·해시만 |
| GET | `/v1/alerts` | 규칙 적중 기록 |
| GET | `/healthz` | 상태 |
| GET | `/v1/pathmon/{flow,requests,ohttp,rules,actions,alerts,conditions}`, `/v1/pathmon/requests/{ref}` | 위 읽기 API 의 별칭(control 중계와 같은 경로). 경로 관제 화면이 어느 서버에서 열려도 같은 경로를 쓰게 한다 |
| GET | `/ui/pathctl/` | 경로 관제 화면(`frontend/dist`, `N2SF_UI_DIR`). 읽기만, 승인·시험 관측 없음. 정적 파일은 빌드 목록의 열쇠로만 찾는다(`backend/common/webui.py`) |

읽기 API 는 경계 VM 밖에 열지 않는다. 관리망에서는 control 의 `/v1/pathmon/*` 중계로 본다(관리자 토큰 필요).

## 실행

```bash
N2SF_STATE=state/pathmon N2SF_POLICY_LIVE_DIR=state/policy_live python -m uvicorn lab.services.pathmon_app:app --port 8086
```

시험: `testkit/scenarios/test_path_control.py`(PM01~PM04, PC02), `testkit/scenarios/test_relay_ab.py`(RA01~RA09: 릴레이 규칙·판 8·송신 검사·PC05~PC07·조건판·제안 → 초안 → 서명).
