# dlp — 내용 판정 서비스 dlp-svc(8085, 경계 VM 내부망 zone_b 전용)

core 가 넘긴 구성요소(첨부 문서, 자유 입력, 이전 대화)의 등급을 판정한다. 판정만 하고 내용을 바꾸거나 보관하지 않는다. 검출값은 응답·로그 어디에도 넣지 않고 요약 해시와 규칙 ID 만 돌려준다. 업무망·외부망에서는 닿지 않는다.

| 파일 | 내용 |
|---|---|
| `judge.py` | 판정기(`POST /v1/dlp/judge` 본체, contract 1.1) |
| `combiner.py` | 등급 결합기(구성요소 등급·라벨·선언을 C/S/O 격자로 결합) |
| `scope.py` | 검사 범위표(부록 10) 적재. 빈칸은 시험 기본값으로 채우고 `defaults_used` 에 남긴다 |
| `engines/baseline/` | 정적 근거 기준집·문구 지문 |
| `engines/risk/` | 위험 요청 규칙(B-RSK) |
| `engines/presidio/` | 선택 엔진(Presidio, `requirements-dlp.txt`). 없어도 시험·회귀는 통과 |
| `lab/services/dlp_app.py` | HTTP 서비스 |

## 계약

| 메서드 | 경로 | 형식 |
|---|---|---|
| POST | `/v1/dlp/judge` | 요청 `backend/common/schemas/dlp_judge_request.schema.json`, 응답 `dlp_judge_response.schema.json`(판정, 사유 코드, 탐지 요약 해시, 엔진 정보, 범위표 판, defaults_used). 스키마가 틀리면 400 |
| GET | `/healthz` | 범위표 판, 빈칸 현황, 엔진 판 |

core는 dlp-svc가 실패하거나 제한 시간을 넘기면 B-ERR로 끝낸다. 판정 기록 v2에는 판정 사유, 범위표 판, 기본값 칸, 구성요소별 등급과 규칙 ID가 남는다. 관리 대시보드 판정 기록 상세의 DLP 단계에서 읽을 수 있다.

## 실행

```bash
N2SF_STATE=state/dlp python -m uvicorn lab.services.dlp_app:app --host 127.0.0.1 --port 8085
```

| 설정 | 뜻 |
|---|---|
| `N2SF_DLP_SCOPE` | 범위표 파일. 비우면 `config/dlp_scope/scope.yaml`(8 항목 × 5 대상, 시험 기본값) |

시험: `testkit/scenarios/test_dlp_svc.py`, `test_evidence.py`.
