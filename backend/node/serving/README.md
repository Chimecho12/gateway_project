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
  - GPT-2: 출력 32~64 토큰(본문에 `max_tokens` 가 없으면 48, 최소 32 토큰이라 그 전에는 끝 토큰으로 멈추지 않는다). 이 출력은 바꾸지 않았다(EV04 기대값, 비교 화면의 기준선).
  - Gemma 3: 받은 본문의 `[입력]`/`[/입력]` 표지를 벗겨 user 메시지로 넣고 토크나이저의 chat template(`add_generation_prompt=True`)을 적용한다. 게이트웨이 틀의 역할 문장(system)은 넣지 않는다. `<end_of_turn>`(106)과 eos(1) 둘 다에서 멈추고 특수 토큰은 출력에 남기지 않는다. 출력 64 토큰 이하(본문에 `max_tokens` 가 있으면 그 값, 최소 길이 없음), 템플릿을 적용한 프롬프트와 출력을 합해 256 토큰 이하(나중 DeepProve 용량 256). 넘으면 오래된 대화부터, 그다음 마지막 사용자 글의 앞부분을 자르고 자른 사실은 토큰 수만 기록한다. float32 로 읽고 저장소의 `generation_config.json`(top_k·top_p)은 쓰지 않는다.
- 표지 벗기기와 템플릿은 **모델 입력을 만들 때만** 한다. 노드가 받은 본문(표지 포함)으로 계산하는 요청 해시·사전 확인(N-DIG)·처리 증거의 `request_digest` 는 그대로다. 증명 표본에는 템플릿을 적용한 뒤의 프롬프트(`HfChatEngine.prompt_text`)를 따로 남겨야 한다(이번에 증거 형식은 바꾸지 않았다. `deploy/README.md` 'GPT-2 → Gemma 3 전환 근거와 DeepProve 대응 메모').
- `model_hash` 는 가중치 파일의 SHA-256. 승인 모델 해시(정책 묶음)와 비교된다(D-DRF).
- R01 훅(`model_swap`)은 gpt2·gemma3 일 때 distilgpt2(승인 목록 밖), 모의 모델일 때 `lab/models/mock-llm-2.weights.json` 으로 처리한다.
- 무거운 의존성은 `requirements-node.txt`, `Dockerfile.node` 에만 있다. 가중치는 저장소에 넣지 않는다(`.gitignore`).
- 고정 판·해시·라이선스는 `docs/versions.md`.

## 응답 예

```json
{"id": "chatcmpl-1f0c...", "object": "chat.completion", "model": "gpt2",
 "choices": [{"index": 0, "message": {"role": "assistant", "content": "..."}, "finish_reason": "length"}]}
```

`GET /v1/models` 는 `{"object": "list", "data": [{"id": "gpt2", "object": "model", "model_hash": "248dfc39..."}]}` 이다.

시험: `testkit/scenarios/test_serving.py`(기본 3건, heavy 2건: EV04 같은 입력 10회 같은 출력, distilgpt2 해시 다름), `testkit/scenarios/test_gemma3.py`(표지·템플릿·멈춤·길이·결정성은 아주 작은 무작위 Gemma3 로 노드 이미지 안에서, heavy 1건: Gemma 3 EV04).
