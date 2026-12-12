# lab/services — 영역별 HTTP 서비스 진입점

각 파일은 `backend/` 의 부품을 FastAPI 로 감싼 서비스다. 로컬에서는 `scripts/local_up.sh` 가 여덟 개를 127.0.0.1 에 띄우고, Docker·VM 에서는 `docker-compose.yml` 과 `deploy/` 가 영역별 망에 놓는다.

| 파일 | 서비스 | 포트 | 영역(망) | 설명 |
|---|---|---|---|---|
| `core_app.py` | gateway-core | 8080, 8088(mTLS) | 경계 VM(zone_a·zone_b) | `backend/gateway/README.md`, 사후 표본 감사 `backend/audit/README.md`. 단말 요청은 8088(단말 인증서 필수)로만 받는다. 8080 은 경계 안 읽기·건강 확인(단말 요청이 오면 B-AUT) |
| `agent_app.py` | control-agent | 8089(mTLS), 8189(루프백 평문, 건강 확인) | 경계 VM zone_a(업무망)만 | 업무망 에이전트 수신: `POST /agent/report`(단말 상태 보고) 하나. 관리 API 는 없다(관리 API 는 관리망 control 8087). `backend/control/README.md` |
| `serve.py` | 평문·mTLS 두 수신 실행기 | - | - | `python -m lab.services.serve <앱> --port P --tls-port T --tls-dir D`. 확인한 단말 인증서를 ASGI TLS 확장으로 넘기고 폐기 확인은 앱이 한다 |
| `egress_app.py` | gateway-egress | 8081 | 경계 VM(zone_b·사업자 구간) | 같은 README |
| `relay_app.py` | relay | 8082 | 사업자 구간(기관 밖) | 아래 |
| `node_app.py` | node(ext), node_int(int) | 8083, 8084 | 외부 AI 구간, 경계 VM 내부 | `backend/node/README.md` |
| `dlp_app.py` | dlp-svc | 8085 | 경계 VM zone_b | `backend/dlp/README.md` |
| `pathmon_app.py` | pathmon | 8086 | 경계 VM zone_b | `backend/pathmon/README.md`, `/ui/pathctl/` |
| `control_app.py` | control | 8087 | zone_b + 관리망 | `backend/control/README.md`, `/ui/admin/`·`/ui/pathctl/` |
| `admin.py` | 루프백 전용 제어 의존성 | - | - | `/admin/*` 를 같은 호스트에서만 받는다(FR-OPS-06) |
| `runtime.py`, `model.py` | 공용 실행 설정, 모의 모델 | - | - | 같은 입력에 같은 답을 내는 모의 모델 |

## relay(8082)

기관 밖 중계자를 흉내 낸다. 받은 것을 노드로 넘기기만 하고, 자기가 본 것을 기록한다. 기관이 통제하지 않는 쪽이므로 경계 서비스·대시보드는 relay 를 제어하지 않는다. 모드 전환은 실험자 콘솔(`python -m lab.tools.ctl relay mode <모드>`)로만 한다.

릴레이 A·B(FR-LAB-08): 같은 앱을 운영 주체가 다른 두 릴레이로 띄운다. 로컬은 A 8082·B 8091(`N2SF_RELAY_PORT=8091` 로 B 에 ctl), Docker·VM 은 `relay`·`relay_b` 컨테이너(둘 다 안에서 8082). 송신부는 서명 정책의 주 릴레이(`relays[].role = primary`)로만 보내고(`N2SF_RELAY_URLS` 의 `이름=주소` 목록에서 고른다), 주 릴레이가 멈춰도 예비로 스스로 바꾸지 않는다(T-NET). 바꾸는 것은 경로 관제의 PC05 제안 → 초안 → 2인 승인 → 관리 PC 서명뿐이다(GOV-POL-03). 예전 이름 relay-lab-1 은 relay-a 의 별칭이다.

| 메서드 | 경로 | 설명 |
|---|---|---|
| POST | `/relay` | 경로 ②③: `message/ohttp-req` 캡슐을 노드 `/gateway` 로 넘김 |
| POST | `/plain` | 경로 ①(비교용): 평문 본문을 노드 `/plain` 으로 넘김. 중계자가 내용을 읽을 수 있다 |
| GET·POST | `/admin/state`, `/admin/mode/{mode}`, `/admin/observed`, `/admin/clear` | 루프백 전용 |

모드: `normal`, `tamper_request`(C03·C06), `tamper_response`(C04), `replay`(C05), `drop`. 시험 관측 기록 v1 은 `N2SF_OBS_DIR/<N2SF_OBSERVER_ID>.jsonl`(relay-a·relay-b, 비우면 relay-a)에 남는다(필드 이름과 해시만, 실제 운영에서는 볼 수 없음).

```bash
N2SF_STATE=state/relay N2SF_NODE_URL=http://127.0.0.1:8083 N2SF_OBS_DIR=.run/obs python -m uvicorn lab.services.relay_app:app --host 127.0.0.1 --port 8082
```

## 공통 설정

`lab/config.py` 가 `N2SF_*` 환경 변수를 읽는다. 서비스 주소(`N2SF_CORE_URL` 등), 상태 폴더(`N2SF_STATE`), 운영 중 정책(`N2SF_POLICY_LIVE_DIR`), 시험 관측(`N2SF_OBS_DIR`)을 여기서 정한다. 화면 빌드 위치(`N2SF_UI_DIR`, 비우면 `frontend/dist`)와 실험 결과 위치(`N2SF_EXPERIMENTS_DIR`, 비우면 `docs/observation`)는 control·pathmon 이 직접 읽는다.
