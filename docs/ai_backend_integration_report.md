# 외부 AI(Gemma 3·GPT-2 모사)·내부 AI(Ollama) 연동 전제 검증 결과보고서

- 작성일: 2026-12-14
- 대상: `develop`(PR #5 병합 시점) + PR #6(업무 단말 입력부 레이아웃) 기준 저장소
- 방법: 정적 코드 분석(설정·구동 스크립트·서빙 엔진·정책 묶음·테스트 모드 코드). 이 PC 에는 Docker 엔진이 꺼져 있고 Ollama 가 없어 스택을 실제로 띄워 보지는 못했다.

## 1. 결론

**전제는 현재 코드로 충족되지 않는다.**

> 전제: "실제 구동 PC 에서는 Gemma 3 또는 GPT-2 를 기반으로 모사한 외부 AI 서비스에 접근하거나, Ollama 기반 내부 AI 서비스에 접근한다."

| 실행 형태 | 외부 AI(ext-ai)가 실제로 쓰는 모델 | 내부 AI(int-ai)가 실제로 쓰는 모델 | 판정 |
| --- | --- | --- | --- |
| 데스크톱 앱 **테스트 모드**(분할 시연 화면) | 없음: 게이트웨이 판정 뒤 고정 문구를 돌려준다 | 없음: 고정 문구 | 미충족 |
| Python 테스트 모드(`python -m lab.tools.test_mode`) | 없음 | 없음 | 미충족 |
| 데스크톱 앱 **게이트웨이 구동**(`scripts/hybrid_demo.sh up`) | 모의 모델 `mock-llm-1` | 모의 모델 `mock-llm-1` | 미충족 |
| 수동 구동: `docker compose -f docker-compose.yml -f deploy/compose.gemma3.yml`(또는 `compose.gpt2.yml`) + 노드 이미지·가중치·정책 준비 | Gemma 3 270M-it 또는 GPT-2 124M | `mock-llm-1` | 외부만 부분 충족 |
| 5-VM 배포(`n2sf.ps1`, node VM `n2sf-vm.sh model gemma3`) | Gemma 3 270M-it 또는 GPT-2 124M | `mock-llm-1` | 외부만 부분 충족 |

- 외부 AI 를 Gemma 3·GPT-2 로 돌리는 기능은 **있다**. 다만 데스크톱 앱과 시연 스크립트에 연결되어 있지 않고, 수동 단계 네 가지가 필요하다(3.2절).
- 내부 AI 를 Ollama 로 돌리는 기능은 **없다**. 저장소 어디에도 `ollama` 문자열이 없고(대소문자 무시 검색 0건), 구조상 그대로 붙일 수도 없다(3.3절).
- 이미 문서에도 적혀 있다: `docs/hybrid_gateway.md:127` "외부·내부 AI 는 시연 환경 경량화를 위해 모의 모델(`mock-llm`)로 동작한다."

## 2. 실제 요청 경로(요약)

```
업무 단말 ─mTLS→ gateway_core ─┬─(O, ext-ai)→ gateway_egress → relay(OHTTP) → node(zone_c, N2SF_NODE_ROLE=ext)
                               └─(S, int-ai)→ node_int:8084/plain (zone_b, N2SF_NODE_ROLE=int)
node·node_int 둘 다 lab/services/node_app.py → lab/services/model.py → backend/node/serving/engine.py 의 엔진을 쓴다
```

- 두 노드는 같은 코드(`lab/services/node_app.py`)이고, 어떤 모델로 답할지는 환경 변수 `N2SF_MODEL_BACKEND`(기본 `mock`) 하나로 정해진다(`lab/services/model.py:24`).
- 게이트웨이는 노드 응답에 들어 있는 처리 증거의 `model_hash`(가중치 파일 SHA-256)가 정책 묶음의 승인 모델 목록에 있는지 본다. 없으면 반입 판정 **D-DRF** 로 차단한다(`backend/gateway/core/import_judge.py:36`, `backend/common/policy.py:128`).

## 3. 원인 분석

### 3.1 테스트 모드에는 LLM 호출 경로가 없다

사용자가 본 분할 시연 화면(TEST MODE)은 Docker 없이 돌도록 만든 내장 엔진이다. 실제로 하는 일은 다음과 같다.

- SDPN 판정(등급·신뢰도·ML·NetFlow·격리)은 실제와 같은 식으로 계산한다.
- 응답 본문은 경로별 고정 문구다.
  - 내장 Rust 판: `desktop/sdpn-console/src-tauri/src/test_mode.rs` 의 `TestState::process_request_full` 안 `answer_text`. 예: "[외부 AI · OHTTP 통과] … 안전하게 처리되었습니다."
  - Python 판: `lab/tools/test_mode.py` 의 `TestModeRuntime.submit` 안 `answer`. 판정 이유 문장을 그대로 쓴다.
- 토폴로지의 `외부 AI 서비스`·`사내 LLM` 노드, NetFlow 의 `203.0.113.44:443`·`10.24.0.18:8084` 는 시연용으로 만든 값이다.

이번 PR 에서 업무 단말 첫 안내문에 "테스트 모드의 응답은 게이트웨이 판정 결과이며 실제 LLM(외부·내부 AI)을 호출하지 않습니다."를 넣어, 화면이 실제 연동처럼 읽히지 않게 했다.

### 3.2 외부 AI: Gemma 3·GPT-2 는 수동 구성으로만 켜진다

1. **데스크톱 앱 구동 경로가 덮어쓰기 파일을 쓰지 않는다.**
   - 앱의 '게이트웨이 구동'은 `bash scripts/hybrid_demo.sh up` 을 부른다(`desktop/sdpn-console/src-tauri/src/main.rs:462`).
   - 스크립트는 `docker compose -f docker-compose.yml --profile termui` 만 쓴다(`scripts/hybrid_demo.sh:25`).
   - 그래서 `node` 에 `N2SF_MODEL_BACKEND` 가 없어 기본값 `mock` 이 된다(`docker-compose.yml:286-293`).
2. **Gemma 3·GPT-2 를 켜려면 네 가지를 손으로 해야 한다.**
   - (a) 노드 이미지 빌드: `docker build -f Dockerfile.node -t n2sf-node:local .`. torch·transformers 가 `requirements-node.txt` 에만 있다.
   - (b) 가중치 받기: `python -m backend.node.serving.fetch gemma3 --out lab/models/hf/gemma-3-270m-it`.
     - Gemma 3 는 약관 동의 계정의 Hugging Face 토큰이 필요하다(`engine.py` 의 `PINS["gemma3"].gated=True`).
     - 가중치는 저장소에 넣지 않는다(`.gitignore:20`).
   - (c) 덮어쓰기 파일: `-f deploy/compose.gemma3.yml`(또는 `compose.gpt2.yml`). 이 파일은 `node` 서비스만 바꾼다.
   - (d) 정책 승인: `python -m lab.tools.policy apply gemma3`.
     - 기본 정책의 ext-ai 승인 모델은 `mock-llm-1` 뿐이다(`config/policy/policy.json:39`).
     - 승인 없이 Gemma 3 로 돌리면 응답이 D-DRF 로 차단되고, `auto_rules.suspend_on`(D-DRF)에 따라 ext-ai 목적지가 정지된다(`policy.json:54`).
3. **실패해도 조용히 모의 모델로 물러난다.**
   - `load_engine` 은 transformers 가 없거나 가중치가 없으면 경고 로그만 남기고 `MockEngine` 으로 내려간다(`backend/node/serving/engine.py:459-467`).
   - 이때 화면만 보고는 실제 모델로 도는지 알기 어렵다. 노드 `/healthz` 의 `model_id` 로만 확인할 수 있다.
4. **5-VM 배포는 이 과정을 갖추고 있다.**
   - `deploy/vm/common/n2sf-vm.sh` 의 `model <status|gpt2|gemma3|mock>` 과 PC 의 `n2sf.ps1 model` 이 덮어쓰기 전환·정책 서명을 맡는다.
   - 그래서 외부 AI 를 Gemma 3·GPT-2 로 시연하려면 지금은 5-VM 경로를 써야 한다.

### 3.3 내부 AI: Ollama 연동은 구현되어 있지 않다

1. **내부 노드도 같은 엔진 선택을 쓰고, 어느 설정도 내부 노드 모델을 바꾸지 않는다.**
   - `node_int` 에는 `N2SF_MODEL_BACKEND` 가 없다(`docker-compose.yml:250-256`).
   - `compose.gemma3.yml`·`compose.gpt2.yml`·`deploy/vm/gw/compose.override.yml` 어디에도 `node_int` 모델 설정이 없다.
   - 그래서 내부 AI 는 언제나 `mock-llm-1` 이다.
2. **엔진에 Ollama 백엔드가 없다.**
   - `load_engine` 이 받는 백엔드는 `mock | gpt2 | gemma3 | http` 뿐이다(`engine.py:454-470`).
3. **`http` 백엔드(`HttpEngine`)로 Ollama 를 가리켜도 동작하지 않는다.**
   - 주소는 루프백(127.0.0.1·localhost·::1)만 받는다(`engine.py:413-415`). 컨테이너 안 루프백에는 Ollama 가 없다.
   - 기동 때 `GET /v1/models` 응답의 `data[0]["model_hash"]` 를 읽는다(`engine.py:418-420`). Ollama 의 OpenAI 호환 `/v1/models` 응답에는 `model_hash` 필드가 없어 `KeyError` 로 노드가 기동하지 못한다.
4. **게이트웨이가 Ollama 를 직접 부를 수 없다.**
   - core 는 내부 AI 로 `N2SF_INTERNAL_NODE_URL`(기본 `http://node_int:8084`, `lab/config.py:19`)의 `/plain` 을 부른다.
   - 이 끝점은 확인서 사전 검증과 처리 증거 서명이 들어간 N2SF 노드 규약이다(`lab/services/node_app.py:140-149`).
   - 그래서 주소를 Ollama 로 바꾸면 확인서·증거가 없어 반입 판정에서 실패한다.
5. **망 구성상 내부 노드가 호스트의 Ollama 에 닿지 않는다.**
   - `node_int` 는 `zone_b` 에만 붙고, `zone_b` 는 `internal: true` 다(`docker-compose.yml:321`).
   - 호스트(Windows)에서 도는 Ollama(기본 11434)는 이 망에서 보이지 않는다.
6. **정책이 내부 모델을 하나만 승인한다.**
   - int-ai 승인 모델은 `mock-llm-1` 하나다(`config/policy/policy.json:51`).
   - 승인 모델을 더하는 도구 `lab.tools.policy apply` 는 ext-ai 에만 더한다(`lab/tools/policy.py:133`).
   - 그래서 엔진을 바꿔 다른 모델로 답하게 해도 D-DRF 로 차단되고 int-ai 목적지가 정지된다.

## 4. 영향

- 지금 시연(테스트 모드·데스크톱 앱 구동)에서 보이는 "외부 AI 처리", "내부 AI 처리"는 라우팅·판정·증거 검증의 흐름이다. 실제 언어 모델의 답은 아니다.
- 발표·평가에서 "Gemma 3/GPT-2 모사 외부 AI, Ollama 내부 AI 에 접속한다"고 설명하면 시연 내용과 맞지 않는다.
  - 외부 AI 는 5-VM 경로에서만 실제 모델이다.
  - 내부 AI 는 어느 경로에서도 실제 모델이 아니다.

## 5. 해결 방안(권장 순서)

### 5.1 외부 AI 를 데스크톱 앱에서 Gemma 3·GPT-2 로 돌리기 (기존 기능 연결, 작업량 작음)

1. `scripts/hybrid_demo.sh` 에 모델 선택을 둔다. 예: `N2SF_NODE_MODEL=gemma3|gpt2|mock`.
   - (a) `DC` 에 `-f deploy/compose.$MODEL.yml` 을 붙인다.
   - (b) `Dockerfile.node` 로 노드 이미지를 빌드한다.
   - (c) 가중치가 있는지 확인하고, 없으면 `fetch` 안내를 낸다.
   - (d) `.run/hybrid` 상태의 정책에 `policy apply $MODEL` 을 적용한다. 하이브리드 상태 폴더에서 이 도구가 그대로 도는지는 확인이 필요하다.
2. 데스크톱 앱 환경 점검에 '외부 AI 모델' 항목을 넣는다. 노드 `/healthz` 의 `model_id`·해시 앞 12자를 보이고, 모의 모델로 물러났으면 빨간색으로 표시한다.
3. 메모리: Gemma 3 는 node 에 3072MB 가 필요하다(`compose.gemma3.yml` 주석). Docker Desktop 메모리 설정을 안내한다.

### 5.2 내부 AI 를 Ollama 로 돌리기 (신규 개발)

1. **엔진**: `backend/node/serving/engine.py` 에 `OllamaEngine` 을 추가한다.
   - 기존 엔진과 같은 모양(`model_id`, `model_hash`, `generate`, `generate_meta`)을 맞춘다.
   - Ollama `/api/chat` 을 `stream: false`, `options.temperature: 0`, 고정 `seed` 로 부른다.
   - `model_hash` 는 Ollama 모델 다이제스트(`/api/tags` 의 `digest`) 또는 GGUF 블롭 SHA-256 으로 정한다.
2. **주소 허용**: 루프백 제한(`HttpEngine`)과 별도로, 설정한 내부 호스트 하나만 받는다. 예: `N2SF_OLLAMA_URL=http://ollama:11434`.
3. **배치**: `deploy/compose.ollama-int.yml` 을 새로 만든다.
   - `ollama` 서비스를 `zone_b`(인터넷 없음)에만 붙인다.
   - 모델은 미리 받아 둔 볼륨으로 넣는다.
   - `node_int` 에 `N2SF_MODEL_BACKEND=ollama` 를 준다.
   - 호스트 Ollama 를 쓰려면 `tcp_gate` 같은 상태 없는 중계를 둔다. 이 경우 망 분리 설명을 다시 써야 한다.
4. **정책**: `lab/tools/policy.py` 의 모델 판(`MODEL_VARIANTS`)이 int-ai 에도 승인 모델을 더하게 한다. 예: `apply ollama-int`.
5. **결정성·감사**:
   - 노드 기동 때 결정성 확인(`NodeRuntime.determinism_check`)이 있다. Ollama 가 같은 입력에 같은 출력을 내는지 실측해야 한다.
   - 생성 메타데이터(`n2sf_gen`)를 내지 않으면 그 응답은 사후 표본 감사에서 빠진다.
6. **시간 제한**: 단말 요청 시간 제한은 약 20초다(`deploy/vm/node/compose.mock.yml` 주석). CPU 추론이면 1B 급 소형 모델을 쓰거나 GPU 를 쓴다.
7. **시험**: `testkit/scenarios` 에 Ollama 응답을 흉내 내는 가짜 서버로 엔진·D-DRF·정지 규칙 시험을 더한다.

### 5.3 전제 충족 뒤 화면 가시화

- 실제 업무 단말(`lab/terminal/termui.py`)은 이미 반입 검증을 통과한 응답의 `model_id` 를 받는다(`model_display: True`).
- 남은 일:
  - 분할 시연 토폴로지의 외부 AI 서비스·사내 LLM 노드에 노드 `/healthz` 의 `model_id`(예: `gemma-3-270m-it`, `ollama:gemma3:1b`)를 표시한다.
  - 응답 말풍선에 "응답 모델: …"을 붙인다.
- 테스트 모드: 로컬 Ollama(127.0.0.1:11434)가 있으면 ext-ai·int-ai 경로의 답을 Ollama 모델로 받고, 없으면 모의 응답으로 돌아간다. 단말에 어느 쪽인지 표시한다([실제 AI 환경 가이드 1.1](real_ai_environment_guide.md#11-테스트-모드에서-ollama-모델의-답-받기)). 실제 모드의 내부 AI Ollama 노드(5.2절)는 아직 없다.

## 6. 이번 PR(#7)에서 함께 한 일

- **안내문**: 업무 단말 첫 안내문에 "테스트 모드의 응답은 실제 LLM 을 호출하지 않는다"를 표시했다(3.1절).
- **등급별 예시 첨부 파일과 📎 첨부**: `lab/datasets/attachments/` 에 O·S·C 각 2건(txt·csv·md)을 두었다.
  - 업무 단말의 📎 메뉴나 'PC에서 파일 선택'으로 붙인다.
  - 테스트 모드 게이트웨이는 첨부마다 표지(보안등급 줄·파일명)와 내용 판정으로 등급을 정한다.
  - 요청 등급은 max(신고 등급, 첨부 등급)이다. 예: O 신고 + S 첨부 → 내부 AI(S-INT), C 첨부 → B-GRD.
  - 판정 근거와 등급 상향은 응답 말풍선에 보인다. 규칙은 `lab/datasets/attachments/README.md`.
