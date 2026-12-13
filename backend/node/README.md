# node — AI 추론 노드(외부 ext 8083, 내부 int 8084)

역할 ext 는 기관 밖 외부 AI(OHTTP 캡슐을 열고 처리), 역할 int 는 기관 안 내부 AI(평문)다. 노드는 추론 전에 확인서를 검증하고(사전 확인), 처리 뒤 처리 증거 v1 을 서명해 응답에 넣는다. 기동 때 모델 가중치 파일의 SHA-256 을 계산해 증거의 `model_hash` 로 쓴다. 원격 증명(TEE)은 이 환경에 없다.

| 파일 | 내용 |
|---|---|
| `precheck.py` | 사전 확인. 외부 노드는 외부용 확인서(분석서 4.6.2 계약 xcert_version "1")만 받는다: 공용 경계 공개키 링으로 `boundary_sig` 검증(기관별 키·기관 확인서 키·금지 필드는 N-SIG), 목적지가 노드 공용 식별자(`N2SF_NODE_ID`, 기본 node-01)가 아니면 N-DST, 등급 상한 N-GRD, 시한 N-EXP, nonce N-RPL, 확인서 안 salt 로 본문 결속 N-DIG. 내부 노드는 기관 확인서 키로 서명한 내부 확인서 |
| `evidence.py` | 처리 증거 v1(`backend/common/schemas/node_evidence.schema.json`) |
| `runtime.py` | 노드 처리 흐름과 공격 훅: `model_swap`(R01), `stale_replay`(R02), `replay_verbatim`(R02 변형), `foreign_key`(R03), `skip_precheck`(R04), `swap_response`(C07), `no_evidence`, `tamper_body`(경로 비교) |
| `weights.py` | 모델 파일 해시 |
| `serving/` | 채팅 완성 형식의 최소 API(공개 소형 언어 모델 고정 리비전 또는 모의 모델, README 따로) |
| `lab/services/node_app.py` | HTTP 서비스 |

## 계약

| 메서드 | 경로 | 설명 |
|---|---|---|
| POST | `/gateway` | OHTTP 게이트웨이(`message/ohttp-req` → `message/ohttp-res`). 캡슐 안 BHTTP 요청 헤더 `n2sf-certificate`(외부용 확인서, salt 포함)로 사전 확인. 외부 노드의 키 링은 `boundary_shared_ring.json`(공용 경계 공개키)뿐이다 |
| POST | `/plain` | 평문 경로(① 비교용, 내부 AI) |
| GET | `/healthz` | 역할, 목적지, 노드 키 ID, 모델 ID·해시 |
| GET·POST | `/admin/state`, `/admin/mode/{mode}`, `/admin/uncertified/{on,off}`, `/admin/observed`, `/admin/clear` | 실험자 콘솔(`lab/tools/ctl`) 전용, 루프백에서만(FR-OPS-06) |

시험 관측 기록 v2(출발 주소, Content-Type, 바이트, 본문 해시, 기관 식별 필드 '이름': 관측 기준 2판 `inst_fields` 와 비교용 1판 `inst_fields_prev`)는 `N2SF_OBS_DIR` 에 남는다. 실제 운영에서는 볼 수 없는 실험자 자료이며, 호스트 수집기가 control 에 올린다.

## 실행

```bash
N2SF_STATE=state/node N2SF_NODE_ROLE=ext N2SF_OBS_DIR=.run/obs python -m uvicorn lab.services.node_app:app --host 127.0.0.1 --port 8083
N2SF_STATE=state/node_int N2SF_NODE_ROLE=int python -m uvicorn lab.services.node_app:app --host 127.0.0.1 --port 8084
```

| 설정 | 뜻 |
|---|---|
| `N2SF_NODE_ROLE` | `ext` 또는 `int` |
| `N2SF_NODE_ACCEPT_UNCERTIFIED` | `1` 이면 확인서 없는 요청 처리(경로 ② 실험 때만, 기본 0) |
| `N2SF_OBS_DIR`, `N2SF_OBSERVER_ID` | 시험 관측 기록 폴더와 관측자 이름(비우면 역할 이름) |

시험: `testkit/scenarios/test_node_hooks.py`, `test_serving.py`. 반입 공격: `bash scripts/attacks.sh local`.
