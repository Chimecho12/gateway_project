# 판 고정과 라이선스(NFR-MAI-07, 2026-12-04 기준, DeepProve 2026-12-12)

판은 저장소 안 파일에 고정하고, 이 문서는 그 위치와 출처를 모은다. 판을 바꾸면 이 표와 고정한 파일을 같이 고친다.

## 외부 구성요소

| 구성요소 | 고정 판 | 고정 위치 | 라이선스 | 쓰임 |
|---|---|---|---|---|
| Keycloak | `quay.io/keycloak/keycloak:26.8.2@sha256:7e66a96e4739239070aeaf72e4c5decf0f7f682cfc725b9f7ea2b336eaba38b3` | `docker-compose.yml`(keycloak, `--profile iam`) | Apache-2.0 | ICAM 모사(FR-LAB-01). 개발 모드(start-dev), realm `config/iam/n2sf-realm.json` |
| Python 기반 이미지 | `python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b`(2026-12-04 에 받은 이미지의 저장소 다이제스트, `docker image inspect --format '{{.RepoDigests}}'`) | `Dockerfile`, `Dockerfile.node`(ARG BASE 기본값), `deploy/vm/sim/Dockerfile.nettools` | PSF-2.0(Python), 이미지 안 Debian 패키지는 각자 | 모든 서비스 공통. 실행 사용자 uid 10001(비root, R2-M7) |
| Presidio | `presidio-analyzer==2.2.366` | `requirements-dlp.txt` | MIT | dlp-svc 선택 엔진(w2-dev-a). 설치하지 않아도 기본 시험 통과 |
| 공개 소형 언어 모델 gpt2 | `openai-community/gpt2` 리비전 `607a30d783dfa663caf39e06633721c8d4cfcd7e`, `model.safetensors` SHA-256 `248dfc3911869ec493c76e65bf2fcf7f615828b0254c12b473182f0f81d3a707`(548,105,171 바이트) | `backend/node/serving/engine.py` `PINS["gpt2"]` | MIT | 노드 서빙(FR-LAB-07), 승인 모델 해시 |
| 공개 소형 언어 모델 distilgpt2 | `distilbert/distilgpt2` 리비전 `2290a62682d06624634c1f46a6ad5be0f47f38aa`, `model.safetensors` SHA-256 `e1ff18884359fe8beb795a5f414feb85a6ce3d929ad019c0d958c039d2b94a1b`(352,824,413 바이트) | `PINS["distilgpt2"]` | Apache-2.0 | R01 승인되지 않은 모델(D-DRF) |
| 지시 학습 소형 언어 모델 Gemma 3 270M-it | `google/gemma-3-270m-it` 리비전 `ac82b4e820549b854eebf28ce6dedaf9fdfa17b3`, `model.safetensors` SHA-256 `700b710a9a99c295ed546647aa81cacf9f81f4c573ea2be613a0e2517a44afab`(536,223,056 바이트, 공식 저장소 LFS oid 와 대조). 게이트 저장소(약관 동의 계정의 Read 토큰 필요) | `PINS["gemma3"]` | Gemma Terms of Use | 노드 서빙 선택 모델(`deploy/compose.gemma3.yml`), 승인 모델 해시. transformers 5.25.1 이 Gemma3 를 지원해 `requirements-node.txt` 는 그대로 |
| transformers / torch / safetensors / tokenizers / huggingface_hub / numpy | 5.25.1 / 2.15.0(CPU) / 0.8.0 / 0.23.3 / 2.5.0 / 2.5.5 | `requirements-node.txt` | Apache-2.0 / BSD-3-Clause / Apache-2.0 / Apache-2.0 / Apache-2.0 / BSD-3-Clause | 노드 서빙 선택 의존성. 기본 requirements.txt 에 없음 |
| OHTTP 구현 | 저장소 안 `backend/ohttp`(RFC 9458 캡슐, RFC 9292 Binary HTTP), HPKE 는 `pyhpke==0.6.5` | `requirements.txt` | 저장소 코드 / MIT(pyhpke) | KEM 0x0020(X25519), KDF 0x0001(HKDF-SHA256), AEAD 0x0001(AES-128-GCM) |
| cryptography | 51.0.0 | `requirements.txt` | Apache-2.0 또는 BSD-3-Clause | Ed25519 서명, HPKE 하부 |
| FastAPI / Starlette / uvicorn / httpx / pydantic | 0.165.1 / 1.10.0 / 0.55.0 / 0.29.0 / 2.14.4 | `requirements.txt` | MIT / BSD-3-Clause / BSD-3-Clause / BSD-3-Clause / MIT | 서비스·HTTP |
| PyJWT / jsonschema / PyYAML / pytest | 2.15.1 / 4.26.0 / 6.0.4 / 9.2.0 | `requirements.txt` | MIT / MIT / MIT / MIT | OIDC 검증, 스키마, 설정, 시험 |
| 화면 실행 의존성: react / react-dom / @xyflow/react | 19.3.1 / 19.3.1 / 13.0.3 | `frontend/package.json`, `frontend/package-lock.json` | MIT / MIT / MIT | 관리·관제 대시보드(IF-UI-02·03), 흐름도. 빌드 산출물에 들어가는 것은 이 셋뿐이다 |
| 화면 개발 의존성: vite / @vitejs/plugin-react / typescript / vitest / jsdom / @testing-library/react·dom / json-schema-to-typescript | 8.4.1 / 6.3.1 / 7.0.2 / 5.1.2 / 31.0.1 / 16.3.3·10.4.2 / 16.0.0 | 같은 곳 | MIT / MIT / Apache-2.0 / MIT / MIT / MIT / MIT | 빌드, 타입 검사, 화면 시험, 스키마 → 타입 생성. 간접 의존성 중 lightningcss(MPL-2.0, 빌드 때만), argparse(PSF-2.0), lru-cache(BlueOak-1.0.0)는 개발 전용이며 산출물에 들어가지 않는다. `npm audit` 0건(2026-12-04) |
| Node.js / npm | 22.12 이상(검증 24.21.0) / 검증 11.19.0 | `frontend/package.json` `engines`(node 하한) | MIT / Artistic-2.0 | 화면 빌드·시험(서비스 실행에는 필요 없음) |
| DeepProve | 커밋 `cc1e8e5a46b66070d9214bad9831f90645e36a4c`(git 의존성 dp-crypto `22e8e93`, Rust 툴체인 `nightly-2026-01-27`), 수정 없이 CPU 빌드. **저장소에 넣지 않음**(소스·실행 파일·키·증명 모두) | 팀 PC 꾸러미 `deploy/teampc/models.json`·`dp_check.sh build`(커밋·툴체인·수정 0건 확인), 꾸러미 README | Lagrange 독점 라이선스(내부 시험·평가, 무수정 사용만). 사용 조건 확인 틀 `deploy/teampc/license-check.txt`(NFR-DPC-01) | 사후 표본 감사: 팀 PC(16코어·128GB)에서만 증명·검증(IF-HW-03, NFR-ENV-11). core 는 묶음만 내보내고 결과를 받는다. 실행 파일·키·증명은 저장소·이미지·VM 묶음에 넣지 않는다(`.gitignore`, `.dockerignore`, `lab/tools/vm_bundle.py` DP_DENY·CODE_SKIP_PREFIX). 이 PC 의 시험은 모의 증명기 `testkit/audit/mock_deepprove`(시험 전용, 모델 형식 n2sf-mock 만 받음) |
| pyrage(age 형식) | 1.4.0 | `requirements.txt` | Apache-2.0 | 감사 묶음 암호화(X25519 수신자, age v1 형식). rage 바인딩이며 자체 암호를 만들지 않는다 |
| osquery | 미사용(결과 형식만 모사) | `lab/agent/collector.py`(collector `osquery-sim`), `backend/common/schemas/terminal_report.schema.json` | 미사용, 조건 확인 필요 | 모의 단말 에이전트(FR-LAB-02)가 osquery 데몬 결과와 같은 모양(name·action snapshot·unixTime·문자열 행)으로 보고한다. osquery 실행 파일은 받지도 넣지도 않는다 |
| nftables | 기반 이미지(Debian)의 배포판 패키지, 이미지 만들 때 `apt-get`(판 고정 없음, `deploy/vm/sim/Dockerfile.nettools` 와 같음). 실제 VM 은 호스트에 이미 있는 nft | `Dockerfile`(대상 terminal-fw), VM 호스트 | GPL-2.0 | 단말 방화벽 적용기(D5, `lab/agent/applier.py`): 단말 컨테이너 망에 기준·격리 프로필(`inet n2sf_term`)을 한 트랜잭션으로 건다. Docker·다중 VM 모의는 `terminal_fw` 컨테이너(NET_ADMIN 하나), 실제 VM·리허설 모의는 호스트 서비스 `n2sf-term-fw` |

2026-12-04 기준 PyPI의 httpx 최신 안정판은 0.29.0이다(`pip index versions httpx` 로 확인, 패치판 없음). 그래서 판을 올리는 대신 모든 외부·내부 HTTP 호출이 공용 `backend/common/http.py`(safe_http: `Accept-Encoding: identity`, 압축 응답 거절, 응답 크기 상한 4MiB, 시간 제한)를 쓴다. 단말 클라이언트, 공격·운영 도구(ctl·bypass·netcheck), JWKS 받기, pathmon 의 전달 상태 조회도 같다. testkit/scenarios/test_hardening.py HT01 이 그 밖의 파일에서 httpx 를 직접 부르는 코드가 없음을 고정한다. 서비스 입구는 `backend/common/service.py` 의 본문 상한(512KiB, 넘으면 413)을 쓴다. 0.29.0 이후 보안 패치 안정판이 나오면 고정값을 다시 검토한다. [PyPI httpx 릴리스](https://pypi.org/project/httpx/#history)

PyJWT 하한은 2.15.1이며 python-multipart는 설치하지 않는다.

## 모델 받기와 확인

```bash
pip install -r requirements.txt -r requirements-node.txt
python -m backend.node.serving.fetch gpt2 --out lab/models/hf/gpt2
python -m backend.node.serving.fetch distilgpt2 --out lab/models/hf/distilgpt2
# Gemma 3 270M-it: 게이트 저장소. 토큰은 HF_TOKEN 환경 변수나 %USERPROFILE%\.cache\huggingface\token 에서만 읽는다
python -m backend.node.serving.fetch gemma3 --check-token   # 있음/없음과 HTTP 상태만
python -m backend.node.serving.fetch gemma3 --out lab/models/hf/gemma-3-270m-it
```

Windows PC 에서는 `deploy/virtualbox/n2sf.ps1 build` 가 같은 도구를 노드 이미지 안에서 부른다(토큰은 환경 변수 이름이나 읽기 전용 파일 마운트로만 넘긴다). Gemma 3 는 `tokenizer.json`, `tokenizer_config.json`, `tokenizer.model`, `special_tokens_map.json`, `added_tokens.json`, `generation_config.json`, `chat_template.jinja` 를 함께 받는다(`PINS["gemma3"].files`). 401·403 이면 모델 페이지에서 약관에 동의하고 Read 토큰을 저장하라고 알린다.

받은 뒤 `model.safetensors` 의 SHA-256 이 위 값과 다르면 도구가 파일을 지우고 실패한다. 서빙은 `trust_remote_code` 를 쓰지 않고 safetensors 만 읽으며(`use_safetensors=True`, `local_files_only=True`), 출력은 순수 탐욕(결정 7: do_sample=False, num_beams=1, 최소 길이 강제 없음)이며 멈춤 토큰에서 멈춘다. GPT-2 는 max_new_tokens 가 요청 값을 32~64 로 맞춘 고정값(없으면 48)이고 EOS(50256)가 먼저 나오면 그 전에 멈춘다. 입력은 앞쪽을 잘라 256 토큰 이하로 맞춘다(공용 규칙 `backend/common/prompt_builder.py`). Gemma 3 는 64 토큰 이하이고, chat template 을 적용한 프롬프트와 출력을 합해 256 토큰 이하로 맞춘다(넘으면 프롬프트 앞쪽을 자른다). `lab/models/hf/`, `*.safetensors`, `*.bin` 은 `.gitignore` 에 있다.

## 같은 입력 10회 같은 출력(EV04)

`N2SF_GPT2_DIR=lab/models/hf/gpt2 pytest -m heavy testkit/scenarios/test_serving.py` 로 확인한다. 2026-12-04 에 위 판으로 2건 통과(gpt2 10회 같은 출력, distilgpt2 해시가 승인 해시와 다름).

순수 탐욕으로 바꾼 뒤(결정 7) EV04 의 기대는 '10회 출력 글과 출력 토큰 ID 가 같다'이다(옛 기대 '디코드 뒤 16~64 토큰'은 min_new_tokens=32 를 전제했다). `bash scripts/container_tests.sh` 가 노드 이미지 안에서 GPT-2 heavy 시험을 돌리고 잰 값(출력 토큰 수·멈춤 이유)을 `=== container_tests prop` 줄로 남긴다. 바뀐 값과 FR-LAB-07 하한(32 토큰) 충돌은 `docs/requirements_change_requests.md` CR-D7-01 에 적었다.

Gemma 3 는 `N2SF_GEMMA3_DIR=lab/models/hf/gemma-3-270m-it pytest -m heavy testkit/scenarios/test_gemma3.py` 로 확인한다(노드 이미지 안, CPU 1개 할당량). 2026-12-06 에 위 판으로 통과(템플릿을 적용한 같은 입력 10회 같은 출력, 가중치 해시 = 승인 해시). 같은 실행에서 GPT-2 의 heavy 2건도 다시 통과했다.

## 라이선스 메모

- gpt2(MIT)와 distilgpt2(Apache-2.0)는 모델 카드의 표기를 따랐다. 가중치는 저장소에 넣지 않으므로 재배포 의무는 생기지 않는다.
- Gemma 3 270M-it 는 Gemma Terms of Use 를 따른다. 가중치는 저장소에 넣지 않는다. VM 묶음(가중치 포함)은 팀 내부 VM 으로만 보낸다. 묶음을 바깥에 넘길 때는 약관 3.1 의 재배포 조건(사용 제한 조항, 약관 사본, 고지 파일)을 지킨다(`deploy/README.md` 'GPT-2 → Gemma 3 전환 근거와 DeepProve 대응 메모').
- Keycloak realm 파일에는 비밀번호가 없다(`${N2SF_KC_PW_*}` 자리표시자). provision 이 무작위 값으로 `state/iam/keycloak.env`(커밋하지 않음)를 만들고 가져오기 때 주입한다(R1-L3).
