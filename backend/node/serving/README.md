# node/serving — 노드 안 모델 서빙(FR-LAB-06·07, IF-API-10)

노드 VM 안 127.0.0.1 에서만 듣는 OpenAI 호환 최소 API(`POST /v1/chat/completions`)와 엔진. 노드 서비스(`lab/services/node_app.py`)는 엔진을 직접 부르거나(`N2SF_MODEL_BACKEND`) 이 서빙을 HTTP 로 부른다(`N2SF_NODE_SERVING_URL`, 루프백만).

| 파일 | 내용 |
|---|---|
| `engine.py` | `MockEngine`(모의 모델, 기본), `HfCausalEngine`(gpt2·distilgpt2 고정 리비전, 이어 쓰기), `HfChatEngine`(Gemma 3 270M-it 고정 리비전, 대화 형식), `HttpEngine`(루프백 서빙), `load_engine`(가중치·의존성이 없으면 모의 모델로 물러남. 해시가 다르면 읽지 않음), `PINS`(모델마다 받을 파일·폴더·표시 이름) |
| `app.py` | `/healthz`, `/v1/models`, `/v1/chat/completions`(64KiB 이하, 같은 입력이면 같은 id) |
| `__main__.py` | `python -m backend.node.serving --backend mock|gpt2|gemma3 --model-dir DIR --port 8089`(호스트는 루프백만 허용) |
| `fetch.py` | `python -m backend.node.serving.fetch gpt2 --out lab/models/hf/gpt2`(고정 리비전, safetensors 해시 대조, 틀리면 지움). `gemma3 --out lab/models/hf/gemma-3-270m-it` 은 약관 동의 계정의 Read 토큰이 필요하다(`--check-token` 은 있음/없음과 HTTP 상태만) |

## 안전 설정

- safetensors 만 읽고 `trust_remote_code=False`, `local_files_only=True`. 기동 중에는 내려받지 않는다.
- greedy(`do_sample=False`), 출력 64 토큰 이하, 입력은 마지막 256 토큰까지(FR-LAB-07).
  - GPT-2: 순수 탐욕(결정 7). max_new_tokens 는 본문 `max_tokens` 를 32~64 로 맞춘 고정값(없으면 48)이고, EOS(50256)가 나오면 그 전에 멈춘다(최소 길이 강제 없음. 옛 `min_new_tokens=32` 는 DeepProve 증명 출력과 달라져 뺐다. EV04 기대와 FR-LAB-07 하한 충돌은 `docs/requirements_change_requests.md` CR-D7-01).
  - Gemma 3: 받은 본문의 `[입력]`/`[/입력]` 표지를 벗겨 user 메시지로 넣고 토크나이저의 chat template(`add_generation_prompt=True`)을 적용한다. 게이트웨이 틀의 역할 문장(system)은 넣지 않는다. `<end_of_turn>`(106)과 eos(1) 둘 다에서 멈추고 특수 토큰은 출력에 남기지 않는다. 출력 64 토큰 이하(본문에 `max_tokens` 가 있으면 그 값, 최소 길이 없음), 템플릿을 적용한 프롬프트와 출력을 합해 256 토큰 이하(나중 DeepProve 용량 256). 넘으면 오래된 대화부터, 그다음 마지막 사용자 글의 앞부분을 자르고 자른 사실은 토큰 수만 기록한다. float32 로 읽고 저장소의 `generation_config.json`(top_k·top_p)은 쓰지 않는다.
- 표지 벗기기와 템플릿은 **모델 입력을 만들 때만** 한다. 노드가 받은 본문(표지 포함)으로 계산하는 요청 해시·사전 확인(N-DIG)·처리 증거의 `request_digest` 는 그대로다. 모델 입력 규칙은 `backend/common/prompt_builder.py`(GPT-2 평문 규칙 `render_gpt2`, Gemma 대화 규칙 `render_gemma`, 표지 벗기기)와 `backend/common/tokenizer.py`(토큰화 어댑터) 한 곳에 있고, 감사 묶음·모의 증명기도 같은 것을 쓴다(옮기기 전과 모델 입력 글이 바이트 단위로 같음: `test_prompt_builder.py`).
- `model_hash` 는 가중치 파일의 SHA-256. 승인 모델 해시(정책 묶음)와 비교된다(D-DRF).
- R01 훅(`model_swap`)은 gpt2·gemma3 일 때 distilgpt2(승인 목록 밖), 모의 모델일 때 `lab/models/mock-llm-2.weights.json` 으로 처리한다.
- 무거운 의존성은 `requirements-node.txt`, `Dockerfile.node` 에만 있다. 가중치는 저장소에 넣지 않는다(`.gitignore`).
- 고정 판·해시·라이선스는 `docs/versions.md`.

## 생성 메타데이터(n2sf_gen, 사후 표본 감사 재료)

`generate_meta` 는 응답 글과 함께 `GenMeta`(출력 토큰 ID(멈춤 토큰 포함), 멈춤 이유, max_new_tokens, 모델 입력 글 SHA-256, 입력 토큰 ID)를 낸다.
루프백 서빙 응답과 노드 응답 최상위에 `n2sf_gen` 으로 실리고(`node_gen.schema.json`, 노드 서명 `response_digest` 범위 안), 노드는 `N2SF_NODE_GEN_META=1`(compose 기본)일 때만 싣는다.
모델 입력이 다시 토큰화해 같은 ID 가 되지 않거나(왕복 실패) Gemma 의 템플릿이 공용 규칙과 다르면 메타데이터를 내지 않는다(그 응답은 표본이 되지 않음).
감사용 모의 모델(가중치 JSON 에 `flavor`)은 모의 토크나이저로 같은 메타데이터를 내고, 기존 모의 모델(mock-llm-1·2)은 내지 않는다.
은밀 바꿔치기 훅 `model_swap_signed` 는 승인되지 않은 모델로 생성하고 승인 모델 해시로 서명한다(실시간 판정은 PASS, 사후 감사에서 A-MDL).
노드는 기동할 때 메타데이터가 켜져 있으면 고정 입력을 세 번 생성해 글·출력 토큰 ID 가 같은지 본다(NFR-DPL-02, `NodeRuntime.determinism_check`). 다르면 `n2sf_gen` 을 끄고(core 는 그 응답을 `no_gen_meta` 로 빼므로 감사가 멈춘다) healthz 의 `determinism` 에 `outputs_differ` 를 남긴다. 실시간 판정은 그대로다.

## 응답 예

```json
{"id": "chatcmpl-1f0c...", "object": "chat.completion", "model": "gpt2",
 "choices": [{"index": 0, "message": {"role": "assistant", "content": "..."}, "finish_reason": "length"}]}
```

`GET /v1/models` 는 `{"object": "list", "data": [{"id": "gpt2", "object": "model", "model_hash": "248dfc39..."}]}` 이다.

시험: `testkit/scenarios/test_serving.py`(기본 3건, heavy 2건: EV04 같은 입력 10회 같은 출력, distilgpt2 해시 다름), `testkit/scenarios/test_gemma3.py`(표지·템플릿·멈춤·길이·결정성은 아주 작은 무작위 Gemma3 로 노드 이미지 안에서, heavy 1건: Gemma 3 EV04).
