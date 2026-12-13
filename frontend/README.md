# frontend — 관리 대시보드(admin), 경로 관제 대시보드(pathctl), 업무 단말 화면(termui)

npm 프로젝트 하나에 화면 세 개를 둔다. 같은 일을 하는 부품은 `shared/` 에 모은다(NFR-MAI-02). 빌드 산출물 `dist/` 는 control(관리망, `/ui/admin/`·`/ui/pathctl/`)과 pathmon(경계 VM 내부, `/ui/pathctl/`)이, `dist/termui`(와 그것이 읽는 `dist/assets`)는 업무 단말 화면 서버(`python -m lab.terminal.termui`, 단말 이미지의 `/ui`)가 `/` 에서 정적 파일로 낸다. 화면은 서버 응답을 HTML 로 해석하지 않는다(`dangerouslySetInnerHTML` 을 쓰지 않는다).

| 폴더 | 내용 | 요구사항 |
|---|---|---|
| `admin/` | 판정 기록(필터, 요청별 단계 결과·코드·통제 ID·근거·policy_version·scope_version·defaults_used, 원문 없음), 정책(목적지 상한, 승인 노드 키·모델 해시, 상태). 단말·사용자·역할·증적 내보내기는 메뉴와 "12/7 뒤" 안내만 | IF-UI-02, FR-OPS-01 |
| `pathctl/` | 흐름도(구간별 보호 방식·건수·상태색·최근 코드, '누가 무엇을 보는가'), 요청 추적, OHTTP 상태, 위험·통제(규칙, 제안, 승인 버튼, 이력), 시험 관측(배너, 릴레이·노드 나란히, 바이트 비교, 2×2 결과판, 경로 전환 표) | IF-UI-03·04, FR-PTH-02·03·04·10, NFR-USE-03·04 |
| `pathctl/` 실시간 | 1초 주기 증분 조회(`/v1/pathmon/live?since&epoch`)로 새 요청만 받아 맨 위에 강조, 가장 최근 요청의 지난·멈춘 단계 색, 코드와 한국어 설명, OHTTP 여부, 목적지 상태(정지 사유), 최근 1분 요청·차단·보류 수, 관리자 토큰이 있으면 재개 승인 대기 링크, 끊기면 "연결 끊김" | 시연 |
| `termui/` | 업무 단말 화면(시연, 한국어, 큰 글자): 질문 입력, 시연용 자료 첨부(표지 등급), 등급 선언, 목적지, 보내기, 진행 표시(결과가 오면 판정 위치), 결과 카드(판정·코드 설명·모델 응답은 텍스트로만·걸린 시간), 지난 질의(그 탭에서만), 발표용 예시 버튼(입력창만 채움). `/api/info`·`/api/ask` 만 부른다 | 시연 |
| `shared/` | 디자인 토큰(`tokens.css`), 등급 표지, 판정 코드 배지, 흐름도·표·단계 줄 부품, 실험 정책·시험 관측 배너, 토큰 입력, API 호출, 주장 수위 문구(`claims.ts`) | NFR-USE-05, NFR-POL-06 |
| `shared/types/generated/` | `backend/common/schemas` 의 JSON Schema 에서 만든 타입(직접 고치지 않는다) | NFR-MAI-04 |
| `shared/generated/verdict_codes.json` | `backend/common/codes.py` 판정 코드 사전에서 만든 자료(코드 → 의미·통제 ID) | DR-SCH-10 |
| `tests/` | vitest + Testing Library(jsdom). 고정 자료는 로컬 실행에서 받은 실제 응답을 줄인 것 | |

판(고정, `package-lock.json` 커밋): react·react-dom 19.3.1, @xyflow/react 13.0.3, vite 8.4.1, @vitejs/plugin-react 6.3.1, typescript 7.0.2, vitest 5.1.2, jsdom 31.0.1, @testing-library/react 16.3.3, json-schema-to-typescript 16.0.0. Node 22.12 이상(검증 24.21.0), npm 11.19.0 에서 확인.

## 명령

```bash
npm ci
npm run typecheck   # tsc --noEmit
npm test            # vitest run(감시 모드 아님)
npm run build       # dist/admin, dist/pathctl, dist/termui, dist/assets
npm run gen         # 스키마 → 타입 다시 만들기(검사만: npm run gen:check)
python ../scripts/gen_ui_codes.py   # 판정 코드 자료 다시 만들기(검사만: --check)
npm run dev         # 127.0.0.1:5173 에만 묶임. /v1 은 N2SF_CONTROL_URL(기본 http://127.0.0.1:8087), /api 는 N2SF_TERMUI_URL(기본 http://127.0.0.1:8090)로 넘긴다
```

## 계약(화면이 읽는 API)

| 화면 | API(control 8087, `authorization: Bearer <n2sf-admin 토큰>`) |
|---|---|
| 판정 기록 | `GET /v1/verdicts?limit&action&code&dest_id&path_mode`, `GET /v1/verdicts/{request_ref}` |
| 정책 | `GET /v1/policy` |
| 흐름도·추적·OHTTP·규칙 | `GET /v1/pathmon/{flow,requests,ohttp,rules,actions,alerts}`, `GET /v1/pathmon/requests/{ref}`(ETag·If-None-Match → 304) |
| 실시간 | `GET /v1/pathmon/live?since=<seq>&epoch=<hex>&limit` (처음이거나 epoch 가 다르면 reset=true 와 최근 요청 전체) |
| 업무 단말 화면(termui 서버, 관리자 토큰 아님) | `GET /api/info`, `POST /api/ask {text, docs[], declare O·S·C·none, model, transport}` |
| 승인 | `GET /v1/approvals`, `POST /v1/approvals/{id}/approve`, `POST /v1/approvals/{id}/reject`, `POST /v1/destinations/{dest}/resume` |
| 시험 관측 | `GET /v1/observations`, `GET /v1/experiments`(docs/observation 의 실험 결과) |

pathmon(8086)에서 연 경로 관제는 토큰 없이 같은 `/v1/pathmon/*` 경로를 읽는다(pathmon 이 같은 이름으로 받는다). 승인·시험 관측은 control 에서 연 화면에서만 된다.

토큰은 탭의 sessionStorage 에만 둔다. 화면은 토큰의 역할을 표시에만 쓰고, 권한 판단은 control 이 매 요청 한다.

## 설정

| 환경 변수(서버 쪽) | 뜻 |
|---|---|
| `N2SF_UI_DIR` | control·pathmon 이 낼 빌드 폴더. 비우면 `frontend/dist` |
| `N2SF_EXPERIMENTS_DIR` | control 의 `/v1/experiments` 가 읽는 폴더. 비우면 `docs/observation` |

시험 범위: 공용 부품(배지, 등급 표지, 배너), 요청 추적 세 번 이내 도달, 실시간 관제(새 행 강조·증분 합치기·연결 끊김), 업무 단말 화면(응답을 HTML 로 해석하지 않음·판정 위치·토큰 안내·예시는 입력창만 채움), 시험 관측 배너, 원문 필드가 있는 응답을 그리지 않음, 흐름도 명세, 승인 버튼, 생성물 최신 여부, 주장 수위. 서버 쪽 정적 파일 제공은 `testkit/scenarios/test_frontend.py` 가 본다.
