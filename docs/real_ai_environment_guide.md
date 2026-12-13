# 실제 AI 환경 구성·시연 가이드: 외부 AI(Gemma 3·GPT-2)·내부 AI(Ollama)·등급별 자료 첨부

- 작성일: 2026-12-14
- 대상: 시연 PC 에 실제 언어 모델을 붙여, 업무 단말 입력 화면에서 다음 네 가지를 보이려는 운영자·개발자
  1. 외부 AI = Gemma 3 또는 GPT-2 로 모사한 외부 AI 서비스
  2. 내부 AI = Ollama 기반 내부 AI 서비스
  3. 질의가 어느 AI 로 갔고 어떤 모델이 답했는지가 화면에 보임
  4. 등급(O·S·C)별 예시 자료를 질의에 첨부
- 함께 읽을 문서
  - 왜 지금은 실제 모델이 아닌지: [연동 전제 검증 결과보고서](ai_backend_integration_report.md)
  - 단일 PC 시연 전반: [hybrid_gateway.md](hybrid_gateway.md)
  - 5-VM 배포·모델 근거: [deploy/README.md](../deploy/README.md) 'GPT-2 → Gemma 3 전환', [deploy/virtualbox/README.md](../deploy/virtualbox/README.md)
- 이 문서의 명령은 저장소 코드를 읽고 정리한 것이다. 작성한 PC 에는 Docker 엔진이 꺼져 있고 Ollama 가 없어서, 아래 절차를 이 PC 에서 처음부터 끝까지 돌려 보지는 못했다. 처음 구성할 때 각 단계의 '확인' 항목으로 결과를 본다.

## 0. 한눈에 보기

| 요구 | 지금 상태 | 이 문서에서 하는 일 |
| --- | --- | --- |
| 1. 외부 AI = Gemma 3·GPT-2 | 기능은 있다. 데스크톱 앱 '게이트웨이 구동'은 모의 모델로만 띄운다 | 3장 절차(이미지·가중치·정책 승인·노드 전환)로 켠다. 코드 수정 없음 |
| 2. 내부 AI = Ollama | **구현되어 있지 않다** | 5장의 개발 항목을 구현한 뒤 5.5 절차로 켠다 |
| 3. 화면에 연동이 보임 | 실제 업무 단말 화면(8090)이 응답 카드에 '모델' 이름과 SDPN 결정을 이미 보인다 | 1장(어느 화면이 실제인지), 3.6·5.5(확인 방법) |
| 4. 등급별 자료 첨부 | 실제 환경은 등록부에 등록한 자료만 첨부한다(기본 5건) | 6장: 기본 자료 쓰는 법, 테스트 모드 예시 파일을 등록부에 넣는 법 |

## 1. 시연 화면 두 가지: 테스트 모드와 실제 모드

데스크톱 앱 분할 시연 탭의 **업무 단말 입력**은 모드에 따라 다른 화면을 띄운다(`desktop/sdpn-console/ui/launcher.js` 의 `activeTermUrl`).

| 모드 | 띄우는 화면 | 응답 |
| --- | --- | --- |
| 테스트 모드(Docker 없이) | 앱에 내장된 단말(`<테스트 서버>/termui/`) | 게이트웨이 판정 결과 문구와 **로컬 Ollama 모델의 답**(1.1절). Ollama 가 없으면 모의 응답(외부 `gpt2`·내부 `int-sim`, '모의'로 표시). 질의가 끝나면 분할 시연 오른쪽에 응답 무결성 분석 창이 뜬다. 📎 첨부로 예시 파일·PC 파일을 여러 개(10건·합계 60,000자까지) 붙여 등급 판정을 시험하고, '보기'·첨부 이름으로 파일 내용을 앱 창 전체를 덮는 열람 창에서 볼 수 있다 |
| 실제 모드(게이트웨이 구동 뒤) | 실제 업무 단말 `http://127.0.0.1:8090/` | 게이트웨이 → OHTTP → 외부 AI 노드, 또는 내부 AI 노드가 만든 답. 응답 카드의 '모델' 칸에 답한 모델이 나온다 |

게이트웨이·OHTTP 릴레이·노드 서명·DeepProve 증명까지 실제로 거치는 연동은 **실제 모드에서만** 보인다. 테스트 모드는 판정·경로를 모의로 두고 모델의 답만 로컬 Ollama 에서 받는다. 1.1절 밖의 절차는 모두 실제 모드 기준이다.

### 1.1 테스트 모드에서 Ollama 모델의 답 받기

1. Ollama 를 설치하고 모델을 받는다(인터넷이 되는 동안 한 번).

   ```powershell
   ollama pull gemma3:270m   # 외부 AI 자리(실제 모드 외부 노드의 Gemma 3 270M 과 같은 계열)
   ollama pull gemma3:1b     # 내부 AI 자리
   ```

2. 앱에서 테스트 모드를 켠다. 단말 첫 안내문 아래에 `외부 AI gemma3:270m · 내부 AI gemma3:1b · Ollama 127.0.0.1:11434` 처럼 고른 모델이 나온다.
3. 모델 고르기(`lab/tools/test_mode_answer.py`, `desktop/sdpn-console/src-tauri/src/answer_lab.rs`)

   | 환경 변수 | 기본값 | 뜻 |
   | --- | --- | --- |
   | `N2SF_OLLAMA_URL` | `http://127.0.0.1:11434` | Ollama 주소(`http://호스트:포트` 만) |
   | `N2SF_EXT_MODEL` | 없음 | 외부 AI 모델 이름. 없으면 설치된 모델에서 `gemma3:270m` → `gpt2` → `gemma3:1b` → `gemma3` 순서로 고른다 |
   | `N2SF_INT_MODEL` | 없음 | 내부 AI 모델 이름. 없으면 `gemma3:1b` → `gemma3` → `llama3.2` → `qwen2.5` → `qwen3` 순서 |
   | `N2SF_TEST_MODEL_BACKEND` | `auto` | `mock` 이면 Ollama 를 부르지 않는다 |

   - 호출: `/api/chat`, `stream: false`, `temperature 0`, `seed 42`, `num_predict 256`. 모델 입력은 질의 뒤에 첨부를 `[자료 n: 이름]` 으로 붙여 8,000자에서 자른다.
   - GPT-2 는 Ollama 공식 목록에 없다. GGUF 를 `ollama pull hf.co/<저장소>` 로 받아 이름에 `gpt2` 가 들어가면 외부 AI 후보가 된다.
   - Ollama 에 닿지 못하거나 오류가 나면 그 요청은 모의 응답으로 돌아가고 단말에 'Ollama 오류'가 붙는다.
4. 응답 무결성 분석 창(`desktop/sdpn-console/ui/integrity_overlay.js`): 단말이 요청 ID 만 앱에 알리고, 앱이 테스트 서버의 `GET /test/analysis?req=` 를 읽어 그린다. 분할 시연 오른쪽 위 **무결성 분석**으로 마지막 분석을 다시 연다.

   | 칸 | 실제 계산 | 모의 |
   | --- | --- | --- |
   | 오간 경로 | 바이트 수·모델 생성 시간 | 경로 자체(게이트웨이·릴레이는 테스트 서버 안) |
   | 실시간 검증 | SHA-256(모델 입력·노드 출력·받은 응답), Ed25519 서명·검증, AES-128-GCM 봉인·열기 | 노드 키·캡슐 키는 세션마다 만든 시험 키 |
   | 변조 위치 | 노드 출력과 받은 응답의 단어 단위 diff, 첫 불일치 위치 | 변조는 정해진 규칙(첫 문장 뒤 문장 삽입·뒤 숫자 10배, 캡슐 바이트 하나 ⊕ 0x20) |
   | DeepProve | 다짐값 C_M(모델 다이제스트)·C_x·C_y(SHA-256), 증명 출력 ≟ 받은 응답 대조 | 증명 π 와 그 검증(약 4초 뒤 A-OK) |

   - 프리셋: 응답 캡슐 변조(T-RES), 서명과 다른 응답(D-EVI), 외부 응답위협(R-THR)은 질의는 정상으로 보내고 응답 쪽에서 문제를 만든다.
   - 질의·응답 원문은 테스트 서버 메모리의 최근 30건에만 있다. SDPN 이벤트·스냅숏·파일에는 넣지 않는다.

실제 단말 화면의 응답 카드는 이미 다음을 보인다.

- 판정(통과·차단·보류)과 코드
- SDPN 결정: 외부 허용, 내부 배정 S-INT, Restrict S-RST 등
- 답한 모델(`frontend/shared/models.ts` 의 `modelLabel`). 표시 예:
  - `GPT-2 124M`
  - `Gemma 3 270M-it`
  - `모의 모델(mock-llm-1)`
  - 표에 없는 식별자는 그대로 나온다

그래서 3·5장대로 모델을 바꾸면 화면에서 바로 구분된다.

## 2. 준비물

| 항목 | 내용 |
| --- | --- |
| OS·도구 | Windows 11, Docker Desktop(WSL2), Git Bash, Node.js LTS(단말 화면 빌드), Python 3.11 이상 |
| Python 환경 | `bash scripts/hybrid_demo.sh setup` 이 `.venv` 를 만들고 `requirements.txt` 를 설치한다. 가중치 받기용으로 `.venv/Scripts/python.exe -m pip install huggingface_hub==2.5.0` 을 더 한다(`requirements-node.txt` 와 같은 판) |
| Docker 메모리 | 외부 AI 노드: Gemma 3 3072MB, GPT-2 2048MB 권장(`deploy/compose.gemma3.yml` 주석). 나머지 컨테이너와 Ollama(1B 급 약 1.5~2GB, 추정)를 더해 Docker Desktop 에 8GB 이상을 권장한다 |
| Gemma 3 | Hugging Face 계정으로 google/gemma-3-270m-it 모델 페이지에서 약관에 동의하고 Read 토큰을 만든다. 토큰은 `HF_TOKEN` 환경 변수나 `%USERPROFILE%\.cache\huggingface\token` 에 둔다. 토큰은 커밋하지 않는다 |
| 디스크 | 가중치: gemma3 약 0.54GB, gpt2 약 0.55GB, distilgpt2 약 0.35GB. 노드 이미지(torch CPU 포함)는 수 GB |
| Ollama(5장) | 모델을 받을 때만 인터넷이 필요하다. 시연 중 내부 AI 망은 인터넷에 닿지 않는다 |

## 3. 외부 AI 를 Gemma 3·GPT-2 로 (단일 PC Docker)

아래 명령은 저장소 루트의 Git Bash 에서 실행한다. 예시는 Gemma 3 이다. GPT-2 는 `gemma3` → `gpt2`, 폴더 `gemma-3-270m-it` → `gpt2` 로 바꾼다.

### 3.1 기본 스택을 먼저 띄운다

데스크톱 앱에서 **게이트웨이 구동**을 누르거나, 아래를 실행한다.

```bash
bash scripts/hybrid_demo.sh setup   # 처음 한 번
bash scripts/hybrid_demo.sh up      # 상태(.run/hybrid) 만들기 → 빌드 → 기동. 이때 외부·내부 AI 는 mock-llm-1
```

### 3.2 노드 이미지를 만든다

공통 이미지에는 torch·transformers 가 없어서 노드 전용 이미지가 따로 필요하다.

```bash
docker build -f Dockerfile.node -t n2sf-node:local .
```

### 3.3 가중치를 받는다

가중치는 저장소에 넣지 않는다(`.gitignore` 의 `lab/models/hf/`).

```bash
.venv/Scripts/python.exe -m backend.node.serving.fetch gemma3 --check-token              # 토큰 있음/없음과 HTTP 상태만 본다
.venv/Scripts/python.exe -m backend.node.serving.fetch gemma3 --out lab/models/hf/gemma-3-270m-it
.venv/Scripts/python.exe -m backend.node.serving.fetch distilgpt2 --out lab/models/hf/distilgpt2  # 선택: R01(모델 바꿔치기) 시연용
```

- 받은 `model.safetensors` 의 SHA-256 과 크기를 고정값(`engine.PINS`)과 대조하고, 다르면 지운다.
- 401·403 이면 모델 페이지에서 약관에 동의했는지, 토큰이 Read 권한인지 본다.

### 3.4 정책에서 모델을 먼저 승인한다

**노드를 바꾸기 전에** 승인한다. 순서를 바꾸면 그 사이의 응답이 승인 목록 밖 모델(D-DRF)로 차단되고, 자동 규칙(`auto_rules.suspend_on`)에 따라 ext-ai 목적지가 정지된다.

```bash
N2SF_LAB_ONLY=1 .venv/Scripts/python.exe -m lab.tools.policy apply gemma3 \
  --state .run/hybrid/state --live .run/hybrid/state/policy_live
```

- 시험 조립용 자동 2인 승인이다. 초안(작성자) → 승인(승인자) → 서명이 한 번에 된다. control(`127.0.0.1:8087`)이 떠 있어야 한다.
- 판은 정책 원본(`config/policy/policy.json`)에 고른 판만 얹어 만든다. 다른 실험 판을 쓰고 있었으면 함께 적는다. 예: `apply ohttp_only gemma3`.
- 확인: `... -m lab.tools.policy show --live .run/hybrid/state/policy_live` 의 판 이름에 `-gemma3` 가 붙는다. 관제 대시보드의 정책 화면에서도 승인 모델이 보인다.

### 3.5 외부 AI 노드만 바꾼다

```bash
export COMPOSE_PROJECT_NAME=n2sf-hybrid N2SF_STATE_ROOT=./.run/hybrid/state \
       S_STORE=./.run/hybrid/audit N2SF_UI_SOCK_DIR=./.run/hybrid/ui N2SF_LAB_ONLY=1
DCM="docker compose -f docker-compose.yml -f deploy/compose.gemma3.yml --profile termui"
$DCM up -d --no-build --wait --wait-timeout 300 node
```

- 환경 변수 다섯 개는 `scripts/hybrid_demo.sh` 와 같은 값이다. 빠뜨리면 compose 가 저장소의 `./state` 를 보고 다른 상태로 뜬다.
- 노드가 건강해지기까지 Gemma 3 는 약 41초, GPT-2 는 약 29초 걸렸다(2026-12-06 단일 PC 실측, `deploy/README.md`).

> **`--no-build` 를 꼭 붙인다.** 덮어쓰기 파일은 node 의 이미지 이름만 `n2sf-node:local` 로 바꾸고, 빌드 설정은 공통 이미지(`Dockerfile` target runtime)를 그대로 물려받는다. 그래서 이 조합으로 `build` 나 `up --build` 를 하면 3.2 의 노드 이미지가 torch 없는 공통 이미지로 덮인다. 그러면 노드는 경고만 남기고 모의 모델로 물러난다.

### 3.6 확인

1. 노드가 실제 모델로 떴는지 본다.

   ```bash
   $DCM exec -T node python -c "import json,urllib.request;h=json.load(urllib.request.urlopen('http://127.0.0.1:8083/healthz'));print(h['model_id'],h['model_hash'][:12])"
   ```

   - 기대값: `gemma-3-270m-it 700b710a9a99`(GPT-2 는 `gpt2 248dfc391186`)
   - `mock-llm-1` 이 나오면 모의 모델로 물러난 것이다. `$DCM logs node` 에서 '모의 모델로 내려간다'를 찾는다(8장).
2. 명령줄로 한 건 보낸다.

   ```bash
   bash scripts/hybrid_demo.sh ask --text "What is the capital of France?"
   ```

3. 화면으로 본다.
   - 데스크톱 앱 '업무 단말 입력'(실제 모드) 또는 `http://127.0.0.1:8090/` 를 연다.
   - 로그인: 계정 `lab-user`. 비밀번호는 `.run/hybrid/state/iam/keycloak.env` 의 `N2SF_KC_PW_LAB_USER`.
   - 목적지 '외부 AI(ext-ai)', 등급 O 로 질문한다.
   - 응답 카드의 '모델'이 `Gemma 3 270M-it` 이고, SDPN 결정이 외부 허용이면 된다.

### 3.7 되돌리기

```bash
docker compose -f docker-compose.yml --profile termui up -d --no-build --wait node   # 덮어쓰기 없이 → mock-llm-1
N2SF_LAB_ONLY=1 .venv/Scripts/python.exe -m lab.tools.policy apply default --state .run/hybrid/state --live .run/hybrid/state/policy_live
```

### 3.8 주의

- **데스크톱 앱의 '게이트웨이 구동'을 다시 누르면** 외부 AI 노드가 모의 모델로 돌아간다. `hybrid_demo.sh up` 은 덮어쓰기 파일 없이 `build`·`up` 을 하기 때문이다.
  - 그 뒤에는 3.5 를 다시 한다.
  - 정책 승인은 상태 폴더(`.run/hybrid`)에 남으므로 다시 하지 않아도 된다.
  - `bash scripts/hybrid_demo.sh model gemma3`(또는 `gpt2`)로 3.2~3.5 를 한 번에 하면 고른 모델을 `.run/hybrid/node_model` 에 남기고, 그 뒤의 `up` 이 같은 덮어쓰기 파일로 노드를 띄운다. `model mock` 은 3.7 과 같다. 환경 변수 `N2SF_NODE_MODEL` 로도 고를 수 있다.
- **입력 길이**: 노드는 Gemma 3 에서 템플릿 적용 프롬프트와 출력을 합해 256토큰, GPT-2 에서 입력 256토큰까지만 쓴다(`backend/common/prompt_builder.py`, DeepProve 용량).
  - 넘으면 **앞부분부터** 자른다.
  - 긴 자료를 붙이면 모델은 자료의 뒷부분만 본다(6.4).
- **답의 품질**
  - GPT-2 는 영어 이어 쓰기 모델이다. 한국어 질문에서 깨진 글자나 되풀이가 나온다.
  - Gemma 3 270M-it 은 답의 모양은 나오지만 정확도가 낮다.
  - 시연 질문은 짧은 영어 지시형(분류, 추출, 한 문장 요약)이 안정적이다(`deploy/README.md` '한계').
- **시간 제한**: 모든 구간이 20초(`N2SF_HTTP_TIMEOUT`)이고, 넘으면 그 요청은 오류로 닫힌다. 단일 PC 실측 기준은 다음과 같다.
  - 짧은 질문: Gemma 3 0.9~3.9초, GPT-2 3.4~10.9초
  - 문서 첨부 요약: 1 CPU 리허설에서 최대 16.3초

## 4. 5-VM 배포에서

5-VM 경로는 이미지·가중치·정책 서명을 도구가 함께 처리한다.

| 할 일 | 명령(관리 PC PowerShell) |
| --- | --- |
| 묶음에 모델 넣기 | `deploy/virtualbox/n2sf.config.json` 의 `"model"` 을 `"gemma3"` 또는 `"gpt2"` 로 두고 `n2sf.ps1 build`. Gemma 3 는 PC 의 Hugging Face 토큰이 필요하다 |
| 운영 중 바꾸기 | `n2sf.ps1 model gemma3` / `model gpt2` / `model mock`. 열쇠·이미지를 그대로 두고 정책과 node 모델을 바꾼다 |
| 상태·시간 확인 | `n2sf.ps1 model status`(node 모델과 gw 승인 모델), `n2sf.ps1 model test`(기준: 모의 10초, GPT-2 15초, Gemma 3 18초 미만) |

내부 AI(Ollama)는 5-VM 경로에서도 5장의 개발이 먼저 필요하다.

## 5. 내부 AI 를 Ollama 로 (개발 필요)

### 5.1 설정만으로 되지 않는 이유

자세한 근거는 [결과보고서 3.3](ai_backend_integration_report.md#33-내부-ai-ollama-연동은-구현되어-있지-않다)에 있다.

- 엔진 선택에 `ollama` 가 없다.
- `HttpEngine` 은 루프백 주소만 받는다. 또 Ollama 응답에 없는 `model_hash` 를 요구한다.
- 내부 노드가 붙은 `zone_b` 는 `internal: true` 라 호스트의 Ollama 에 닿지 않는다.
- int-ai 정책의 승인 모델이 `mock-llm-1` 하나다. 그래서 다른 모델의 응답은 D-DRF 로 차단되고 int-ai 가 정지된다.
- 게이트웨이(core)는 Ollama 를 직접 부를 수 없다. 내부 노드의 `/plain`(확인서 사전 검증·처리 증거 서명)을 거쳐야 한다.

### 5.2 목표 구성

```
gateway_core ─(zone_b)→ node_int:8084/plain ─(int_ai, internal)→ ollama:11434
                         └ 확인서 검증·처리 증거 서명은 지금처럼 node_int 가 한다. Ollama 는 답만 만든다
```

- 게이트웨이와 노드 사이의 규약·증거·D-DRF 판정은 바꾸지 않는다.
- 노드의 엔진만 Ollama 를 부르게 한다.
- Ollama 는 `node_int` 만 닿는 전용 내부망(`int_ai`)에 둔다.

### 5.3 개발 항목(파일별)

아래 코드는 설계 스케치다. Ollama 응답 형식(특히 가중치 해시를 읽는 곳)은 구현할 때 실제 응답으로 확인한다.

**(1) `backend/node/serving/engine.py`: `OllamaEngine` 추가, `load_engine` 에 `ollama` 백엔드 추가**

```python
class OllamaEngine:
    """내부 AI 전용망의 Ollama 를 부른다. 설정한 주소 하나만 쓰고, 기동 때 가중치(GGUF) 해시를 승인값과 대조한다."""

    def __init__(self, base_url: str, model: str, expect_sha256: str, timeout: float = 15.0) -> None:
        self.base_url, self.model = base_url.rstrip("/"), model
        self.model_id, self.kind = f"ollama/{model}", "ollama"
        self._client = httpx.Client(timeout=timeout)
        show = safe_http.request(self._client, "POST", f"{self.base_url}/api/show", json={"model": model}).json()
        found = re.search(r"sha256-([0-9a-f]{64})", show.get("modelfile", ""))  # FROM …/blobs/sha256-<GGUF 해시>
        if not found or found.group(1) != expect_sha256:
            raise RuntimeError("Ollama 모델 가중치 해시가 승인값과 다르다")  # 모의 모델로 물러나지 않고 기동 실패
        self._hash = found.group(1)

    @property
    def model_hash(self) -> str:
        return self._hash

    def generate_meta(self, messages: list[dict], max_new_tokens: int | None = None) -> tuple[str, GenMeta | None]:
        body = {"model": self.model, "messages": chat_messages(messages), "stream": False,
                "options": {"temperature": 0, "seed": 0, "num_predict": OLLAMA_NUM_PREDICT, "num_ctx": OLLAMA_NUM_CTX}}
        r = safe_http.request(self._client, "POST", f"{self.base_url}/api/chat", json=body)
        if r.status_code != 200:
            raise RuntimeError(f"ollama {r.status_code}")
        return r.json()["message"]["content"], None  # 토큰 ID 가 없어 생성 메타데이터(n2sf_gen)는 내지 않는다

    def generate(self, messages: list[dict], max_new_tokens: int | None = None) -> str:
        return self.generate_meta(messages, max_new_tokens)[0]
```

- HTTP 호출은 저장소 규칙대로 `safe_http.request` 로만 한다(`test_hardening` ht01).
- `chat_messages` 는 Gemma 3 와 같은 전처리다. `[입력]` 표지를 벗기고 사용자 질문만 넣는다. 노드의 요청 해시·처리 증거는 받은 본문 그대로라 영향이 없다.
- 해시가 다르거나 Ollama 에 닿지 못할 때 모의 모델로 물러나면 화면이 실제 연동처럼 보인다. 그래서 **기동 실패**로 둔다. 노드가 건강해지지 않으니 compose `--wait` 에서 바로 드러난다.

**(2) `lab/services/model.py`: 환경 변수 연결**

- `N2SF_MODEL_BACKEND=ollama` 일 때 `OllamaEngine` 을 만든다.
- `N2SF_OLLAMA_URL`, `N2SF_OLLAMA_MODEL`, `N2SF_OLLAMA_SHA256` 값을 쓴다.

**(3) `deploy/compose.ollama-int.yml`: 새 덮어쓰기 파일**

```yaml
# 내부 AI 노드를 Ollama 로. 단일 PC: docker compose -f docker-compose.yml -f deploy/compose.ollama-int.yml ...
services:
  ollama:
    image: ollama/ollama:<버전>@sha256:<다이제스트>   # 다른 기반 이미지처럼 다이제스트로 고정하고 docs/versions.md 에 적는다
    labels: {n2sf.check.owner: "${N2SF_CHECK_OWNER:-}"}
    environment: {OLLAMA_HOST: "0.0.0.0:11434", OLLAMA_KEEP_ALIVE: "-1"}   # 모델을 메모리에 계속 둔다(첫 요청 지연 방지)
    volumes: ["./lab/models/ollama:/root/.ollama"]                         # 5.4 에서 미리 받은 모델
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    healthcheck: {test: ["CMD", "ollama", "list"], interval: 15s, timeout: 5s, retries: 20, start_period: 30s}
    networks: [int_ai]                                                     # 포트를 호스트에 공개하지 않는다
  node_int:
    environment:
      N2SF_MODEL_BACKEND: ollama
      N2SF_OLLAMA_URL: http://ollama:11434
      N2SF_OLLAMA_MODEL: gemma3:1b
      N2SF_OLLAMA_SHA256: <5.4 에서 확인한 GGUF 해시>
    depends_on: {ollama: {condition: service_healthy}}
    networks: [zone_b, int_ai]
networks:
  int_ai: {internal: true}
```

- `.gitignore` 에 `lab/models/ollama/` 를 더한다(모델 파일은 커밋하지 않는다).
- Ollama 컨테이너에 `read_only`·`cap_drop` 을 두었을 때 동작하는지는 구현할 때 확인한다.

**(4) `lab/tools/policy.py`: int-ai 승인 모델 판 추가**

- `MODEL_VARIANTS` 는 지금 ext-ai 에만 더한다. 같은 방식으로 int-ai 에 더하는 판(예: `ollama-int`)을 만든다.
- 판이 승인하는 모델은 고정표(모델 ID·GGUF 해시·출처)로 둔다. `SUFFIX` 에 판 이름 꼬리(예: `ollama-int`)를 더한다.

```python
INT_MODEL_PINS = {"ollama-int": ("ollama/gemma3:1b", "<GGUF sha256>", "Ollama gemma3:1b GGUF")}
...
elif v in INT_MODEL_PINS:
    model_id, sha, source = INT_MODEL_PINS[v]
    for d in src["destinations"]:
        if d["dest_id"] == config.INT_DEST and not any(m["model_id"] == model_id for m in d["approved_models"]):
            d["approved_models"].append({"model_id": model_id, "file_sha256": sha, "deepprove_commitment": None,
                                         "provenance": {"source": source, "registered_by": None, "approved_by": None, "approved_in": None}})
```

**(5) `frontend/shared/models.ts`: 표시 이름**

- `LABELS` 에 `"ollama/gemma3:1b": "Ollama gemma3:1b(내부)"` 처럼 더한다.
- 더하지 않아도 식별자가 그대로 나오므로 구분은 된다.

**(6) 시험(`testkit/scenarios`)**

- Ollama 를 흉내 내는 가짜 서버(`/api/show`, `/api/chat`)를 둔다.
- 다음을 확인한다.
  - 해시가 같으면 기동하고 답한다.
  - 해시가 다르면 기동하지 않는다.
  - 승인 판이 없으면 D-DRF 와 int-ai 정지가 된다.
  - S 자료 질의가 S-INT 로 `ollama/…` 모델 답을 받는다.

### 5.4 모델 준비(인터넷이 되는 동안 한 번)

내부 AI 망은 인터넷에 닿지 않는다. 그래서 모델을 볼륨 폴더에 미리 받는다. 아래는 PowerShell 기준이다.

```powershell
docker run -d --name n2sf-ollama-pull -v "${PWD}\lab\models\ollama:/root/.ollama" ollama/ollama:<버전>@sha256:<다이제스트>
docker exec n2sf-ollama-pull ollama pull gemma3:1b
docker exec n2sf-ollama-pull ollama show gemma3:1b --modelfile   # FROM …/blobs/sha256-<64자리> 가 승인할 GGUF 해시
docker rm -f n2sf-ollama-pull
```

- 모델은 한국어가 되는 1B~3B 급을 권장한다. 예: `gemma3:1b`.
- 모델마다 라이선스가 다르다. 쓰기 전에 확인한다.
- 해시는 `Get-FileHash lab\models\ollama\models\blobs\sha256-<64자리>` 로 한 번 더 대조한다.

### 5.5 개발 뒤 운용 절차

```bash
# 1) int-ai 승인 먼저(3.4 와 같은 이유)
N2SF_LAB_ONLY=1 .venv/Scripts/python.exe -m lab.tools.policy apply ollama-int \
  --state .run/hybrid/state --live .run/hybrid/state/policy_live
# 외부 AI 도 실제 모델이면 함께: apply gemma3 ollama-int

# 2) 내부 노드 전환(3.5 의 환경 변수 다섯 개를 먼저 export)
DCM="docker compose -f docker-compose.yml -f deploy/compose.gemma3.yml -f deploy/compose.ollama-int.yml --profile termui"
$DCM up -d --no-build --wait --wait-timeout 300 ollama node_int node

# 3) 확인: 내부 노드 모델
$DCM exec -T node_int python -c "import json,urllib.request;h=json.load(urllib.request.urlopen('http://127.0.0.1:8084/healthz'));print(h['model_id'],h['model_hash'][:12])"
# → ollama/gemma3:1b <GGUF 해시 앞 12자>

# 4) S 자료로 내부 배정 확인
bash scripts/hybrid_demo.sh ask --text "이 문서를 한 문장으로 요약해 줘" --doc D-2001
```

화면에서는 업무 단말에 D-2001(S)을 붙여 외부 AI 로 보낸다. SDPN 결정이 **내부 배정(S-INT)** 이고 '모델'이 `ollama/gemma3:1b` 로 나오면 요구 2·3 이 화면에서 보이는 것이다.

### 5.6 주의

- **결정성**: `temperature 0` 과 고정 `seed` 를 써도, Ollama 는 하드웨어·판이 바뀌면 같은 출력을 보장하지 않는다.
  - 내부 노드는 생성 메타데이터를 내지 않는다. 그래서 사후 표본 감사(IF-DP-09)에서 빠진다.
  - 이 점을 문서·발표에 적는다.
- **해시의 뜻**: Ollama 목록의 `digest`(매니페스트 해시)와 GGUF 가중치 파일 해시는 다르다.
  - 승인 목록 `file_sha256` 에는 **가중치 파일(GGUF blob) 해시**를 쓴다(FR-NOD-04 의 뜻과 같다).
- **시간 제한 20초**: CPU 추론은 자료가 길수록 느려진다.
  - `num_predict`(출력 상한)와 `num_ctx` 를 작게 둔다. 시작값 예: 128·2048.
  - 첫 요청 전 한 번 불러 두거나 `OLLAMA_KEEP_ALIVE=-1` 로 둔다.
- **호스트 Ollama 를 쓰는 안**: 이미 PC 에 깔린 Ollama 를 쓰려면 내부 노드에서 호스트로 나가는 길을 새로 열어야 한다.
  - 망 분리 설명(내부 AI 는 경계 내부망 안)이 달라지므로 권장하지 않는다.
  - 쓴다면 문서의 망 구성도와 위협 모델을 함께 고친다.

## 6. 등급별 자료 첨부를 실제 환경에서

### 6.1 기본 자료와 예상 판정

실제 환경의 첨부는 **등록부(서명된 등급 목록)에 있는 자료만** 된다.

- 처음 상태(provision)가 등록부와 단말 자료 폴더를 함께 만든다.
- 게이트웨이는 신고 등급이 아니라 **등록부 등급**으로 판정한다(`backend/gateway/core/labels/reader.py`).

| 자료 | 등급 | 글자 수 | 외부 AI 로 보낼 때 예상 판정 |
| --- | --- | --- | --- |
| D-1001 보도자료: 하반기 시민 안전 교육 | O | 135 | 외부 허용 → 외부 AI(Gemma 3 등)가 답 |
| D-1002 공개 통계: 시민안전 교육 참여 | O | 97 | 외부 허용 |
| D-2001 내부 검토: 교육 위탁 사업자 선정 | S | 166 | 내부 배정(S-INT) → 내부 AI 가 답 |
| D-2002 민원 처리 대상자 명단(가명) | S | 64 | 내부 배정(S-INT) |
| D-3001 대외비 시험 문서(합성) | C | 52 | 차단(B-GRD), AI 경로 없음 |

- 여러 자료를 붙이면 가장 높은 등급을 따른다. 예: D-1001 + D-2001 → S → 내부 배정.
- 신뢰도가 낮으면 O 자료도 내부로 돌린다(Restrict, S-RST).

### 6.2 쓰는 법

1. 실제 VM의 업무 단말에서 **첨부**를 누르고 서로 다른 등록 자료를 최대 10건 선택한다. 사용 가능한 자료와 상한은 단말의 `/api/info`가 알려 준다.
   - 기본 자료 5건 중 D-1001, D-1002, D-2001, D-2002를 함께 선택해 S 등급으로 외부 AI에 요청하면 사내 AI로 전환된다. D-3001까지 첨부하면 기밀 등급 정책이 적용된다.
   - 테스트 모드에서는 10건·합계 60,000자까지 붙인다. 실제 VM의 첨부 한도는 모델 입력 길이와 별개다. 노드로 본문이 전달돼도 GPT-2는 입력의 마지막 256토큰만 사용한다(3.8).
2. 템플릿은 '자동'으로 둔다. 자료가 있으면 '자료 근거 질의응답'(TPL-QA-DOC-01)이 된다. '자료 요약'(TPL-SUMMARY-01)을 골라 길이·언어를 정할 수도 있다.
3. 등급 신고와 목적지를 고르고 질문한다.
4. 응답 카드에서 다음을 본다.
   - SDPN 결정
   - 반입 라벨 등급
   - '모델'(외부 AI 의 실제 모델 또는 내부 AI)

### 6.3 테스트 모드 예시 파일을 실제 등록부에 넣기

테스트 모드용 예시 파일 9건(`lab/datasets/attachments/`, 등급마다 txt·csv·md 한 건씩)을 실제 환경에서도 쓰려면 등록부에 넣고 상태를 새로 만든다.

```bash
PY=.venv/Scripts/python.exe; A=lab/datasets/attachments
$PY -m lab.tools.add_document --id D-1101 --grade O --file "$A/O_보도자료_2026하반기_시민안전교육.txt"       --law "공표된 공공데이터(기본지침 제2조 공개등급 가목)" --detail "보도자료"
$PY -m lab.tools.add_document --id D-1102 --grade O --file "$A/O_공개통계_2025_시민안전교육_참여현황.csv"    --law "공표된 공공데이터(기본지침 제2조 공개등급 가목)" --detail "연간 공개 통계"
$PY -m lab.tools.add_document --id D-1103 --grade O --file "$A/O_안내_시민안전교육_자주묻는질문.md"         --law "공표된 공공데이터(기본지침 제2조 공개등급 가목)" --detail "시민 안내(FAQ)"
$PY -m lab.tools.add_document --id D-2101 --grade S --file "$A/S_내부검토_2027_교육위탁사업자_선정.txt"       --law "정보공개법 제9조제1항제5호" --detail "입찰계약·내부검토 과정"
$PY -m lab.tools.add_document --id D-2102 --grade S --file "$A/S_민원처리_대상자명단_가명.csv"               --law "정보공개법 제9조제1항제6호" --detail "개인에 관한 사항"
$PY -m lab.tools.add_document --id D-2103 --grade S --file "$A/S_회의록_2026-12_시민안전과_업무조정.md"      --law "정보공개법 제9조제1항제5호" --detail "의사결정 과정(회의록)"
$PY -m lab.tools.add_document --id D-3101 --grade C --file "$A/C_대외비_비상대비_자원배치계획(안).txt"       --law "보안업무규정 시행규칙 제16조제3항" --detail "대외비"
$PY -m lab.tools.add_document --id D-3102 --grade C --file "$A/C_대외비_정보시스템_침해사고_대응보고.md"     --law "보안업무규정 시행규칙 제16조제3항" --detail "대외비"
$PY -m lab.tools.add_document --id D-3103 --grade C --file "$A/C_대외비_비상연락망_2026-4분기.csv"           --law "보안업무규정 시행규칙 제16조제3항" --detail "대외비(비상연락망)"
```

- 이 도구는 `lab/datasets/registry_source.json` 을 고치고 `lab/datasets/documents/` 에 파일을 복사한다. 시연 PC 에서만 쓸지, 저장소에 커밋할지 정한다.
- **상태를 새로 만들어야 반영된다.**
  - `hybrid_demo.sh up` 은 상태가 이미 있으면 새로 만들지 않는다.
  - `bash scripts/hybrid_demo.sh down` → `.run/hybrid` 폴더를 다른 이름으로 옮겨 보관 → `bash scripts/hybrid_demo.sh up`.
  - 새 상태는 열쇠·정책이 새로 만들어진다. 그래서 3.4(와 5.5 의 1)의 승인과 3.5 의 노드 전환을 다시 한다.
- 단말 화면의 제목·표지 등급 표시는 `lab/terminal/termui.py` 의 `DOC_LABELS` 표를 따른다.
  - 표에 없으면 ID 와 '표지 없음'으로 보이고 O 로 신고된다.
  - 판정은 등록부 등급으로 하므로 결과는 같다.
  - 제목을 보이려면 표에 9건을 더한다(코드 수정).

### 6.4 길이: 외부 AI 로 갈 자료는 짧게

- 3.8 의 256토큰 창 때문에 외부 AI(Gemma 3·GPT-2)로 가는 자료는 길면 앞부분이 잘린다.
  - 기본 자료는 52~166자로 이 창에 맞춰져 있다.
  - 테스트 모드 예시 파일은 769~1,654자이고 머리 줄(문서번호·보안등급 등)도 있다. 앱의 열람 창에서 넓게 읽도록 본문·표를 갖춘 길이다.
- 외부 AI 로 가는 것은 O 자료뿐이다. 그래서 **O 예시 세 건은 본문 3~4문장(150자 안팎)으로 줄인 판**을 따로 만들어 등록한다.
- S 자료는 내부 AI 로 가고, C 자료는 AI 로 가지 않는다. 그래서 Ollama 를 붙인 뒤에는 S 예시를 그대로 써도 된다. Ollama 의 창은 `num_ctx` 로 정한다.

### 6.5 PC 파일 임의 첨부는 실제 환경에 없다

- 테스트 모드의 'PC에서 파일 선택'은 시연용이다. 파일 표지와 내용 판정으로 등급을 추정한다.
- 실제 게이트웨이는 등록부에 없는 자료의 등급 근거를 갖지 않는다. 그래서 단말 화면은 등록된 자료 ID 만 받는다(`unknown_doc`).
- 새 문서를 실제 시연에 쓰려면 6.3 처럼 등록한다.

## 7. 시연 전 점검표

- [ ] Docker Desktop 메모리 8GB 이상, `bash scripts/hybrid_demo.sh status` 가 모든 컨테이너 healthy
- [ ] 외부 노드 `/healthz` 의 `model_id` 가 `gemma-3-270m-it`(또는 `gpt2`), `mock-llm-1` 아님(3.6)
- [ ] `policy show` 판 이름에 `-gemma3`(또는 `-gpt2`)
- [ ] (Ollama 개발 뒤) 내부 노드 `model_id` 가 `ollama/…`, 판 이름에 `-ollama-int`
- [ ] 데스크톱 앱이 **실제 모드**이고, '업무 단말 입력'이 `127.0.0.1:8090` 화면을 띄움(테스트 모드 아님)
- [ ] 예행 질의
  - D-1001 + 외부 → 외부 허용, 모델 Gemma 3
  - D-2001 + 외부 → S-INT, 내부 AI 모델
  - D-3001 → B-GRD
- [ ] 예행 질의 응답 시간 18초 미만
- [ ] 예행 뒤 관제 대시보드에서 신뢰도·격리 상태를 초기화(`hybrid_demo.sh scenario` 를 돌렸다면 특히)

## 8. 문제 해결

| 증상 | 원인 | 조치 |
| --- | --- | --- |
| 외부 노드 `model_id` 가 `mock-llm-1` | 가중치 폴더가 비었거나, 노드 이미지가 아니라 공통 이미지로 떴다(3.5 경고) | `lab/models/hf/<폴더>/model.safetensors` 확인 → 3.2 다시 → 3.5(`--no-build`) |
| 노드가 healthy 가 되지 않음 | 가중치 해시가 고정값과 다름, 또는 메모리 부족 | 3.3 다시 받기, Docker 메모리 늘리기, `$DCM logs node` |
| 응답이 D-DRF 로 차단, ext-ai(또는 int-ai) 정지 | 승인하지 않은 모델로 답함(3.4·5.5 순서) | 승인 판 적용 뒤 관제 대시보드에서 두 관리자 승인으로 목적지 재개 |
| 단말 화면이 '시간 초과' 오류 | 모델 응답이 20초를 넘음 | 질문·자료를 짧게, Gemma 3 → GPT-2, Ollama 는 `num_predict` 줄이기 |
| 자료 목록에 새 자료가 없음, `unknown_doc` | 등록 뒤 상태를 새로 만들지 않음 | 6.3 의 상태 새로 만들기 |
| Gemma 3 내려받기 401·403 | 약관 미동의 또는 토큰 권한 | 모델 페이지에서 약관 동의, Read 토큰으로 다시 |
| 데스크톱 앱 화면이 실제 모델 답이 아님 | 테스트 모드 화면을 보고 있음 | 테스트 모드를 끄고 게이트웨이 구동 뒤 실제 모드로(1장) |
