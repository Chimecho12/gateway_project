"""노드 서빙 모델(FR-LAB-06, FR-ENC-03 의 처리 주체).

네 가지 구현이 같은 모양(model_id, model_hash, weights_path, generate)을 가진다.
  MockEngine      모의 모델. 가중치 역할의 JSON 파일에서 응답 문형을 읽는다(기본, 무거운 의존성 없음).
  HfCausalEngine  공개 소형 언어 모델(GPT-2 계열, 이어 쓰기 모델). transformers·torch 가 있을 때만 쓴다.
  HfChatEngine    지시 학습(대화용) 공개 소형 언어 모델(Gemma 3 270M-it). chat template 을 적용한다.
  HttpEngine      같은 노드 안 127.0.0.1 서빙(backend.node.serving.app)을 OpenAI 호환 API 로 부른다.
model_hash 는 언제나 가중치 파일(safetensors 또는 모의 JSON)의 SHA-256 이다(FR-NOD-04).

공통 안전 조건(w2-criteria)
  - safetensors 만 읽는다(use_safetensors=True). pickle 가중치는 받지 않는다.
  - trust_remote_code=False, local_files_only=True(기동 중 내려받지 않는다). 내려받기는 fetch 도구만 한다.
  - 리비전을 고정하고(PINS), 내려받은 파일의 SHA-256 을 고정값과 대조한다.
  - 순수 탐욕 디코딩(do_sample=False, num_beams=1), 같은 입력에는 같은 출력(EV04).
디코딩(결정 7, DeepProve one-shot 과 같은 조건): EOS 에서 바로 멈추고 min_new_tokens 로 EOS 를 막지 않는다. max_new_tokens 는
  요청값을 32~64 로 맞춘 고정값(GPT-2 기본 48, Gemma 3 기본 64)이다. 그래서 출력이 32 토큰보다 짧을 수 있다(FR-LAB-07 하한과의
  차이는 docs/requirements_change_requests.md). GPT-2 입력은 마지막 256 토큰까지만.
Gemma 3(지시 학습): 요청한 상한 안에서 <end_of_turn>(106)·eos(1) 까지, 템플릿을 적용한 프롬프트와 출력을 합한 길이 256 토큰
  이하(DeepProve 용량 256). float32 로 읽는다(결정성).
모델 입력 규칙과 토큰화는 공용 모듈(backend.common.prompt_builder·tokenizer)에 있다. generate_meta 는 글과 생성 메타데이터
(GenMeta: 출력 토큰 ID, 종료 사유, max_new_tokens, 모델 입력 해시, 입력 토큰 ID)를 함께 돌려주고, 노드는 설정(N2SF_NODE_GEN_META)이
켜져 있으면 응답 최상위 n2sf_gen 으로 내보낸다(사후 표본 감사, IF-DP-09). 모델 입력이 왕복(글 → ID → 글)되지 않으면 메타데이터를
내지 않는다(그 응답은 감사 표본에서 빠진다).
모델 입력 만들기(표지 벗기기·템플릿)는 노드 안 전처리다. 노드가 받은 본문으로 계산하는 요청 해시·처리 증거(request_digest)·
사전 확인(N-DIG)은 이것과 무관하게 받은 본문 그대로다.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
from typing import Protocol

import httpx

from backend.common import http as safe_http
from backend.common import tokenizer as toks
from backend.common.prompt_builder import (  # noqa: F401  (옛 이름을 이 모듈에서도 그대로 쓴다)
    CHAT_CONTEXT_TOKENS,
    DEFAULT_NEW_TOKENS,
    INPUT_BLOCK,
    MAX_NEW_TOKENS,
    MAX_PROMPT_TOKENS,
    MIN_NEW_TOKENS,
    GenMeta,
    ModelInput,
    chat_cap,
    chat_messages,
    clamp_tokens,
    finish_of,
    gpt2_input,
    render_gemma,
    render_gpt2,
    sha256_text,
    strip_input_markers,
)
from backend.node.weights import weights_sha256

log = logging.getLogger("n2sf.node.serving")

MOCK_NEW_TOKENS = 128  # 감사용 모의 모델(flavor 있는 모의 가중치)의 고정 출력 상한(모의 문형이 이 안에 든다)
WEIGHTS_FILE = "model.safetensors"
GPT2_FILES = ("config.json", "generation_config.json", "model.safetensors", "tokenizer.json", "tokenizer_config.json", "vocab.json", "merges.txt")
# Gemma 3 는 vocab.json·merges.txt 대신 tokenizer.json(빠른 토크나이저)과 tokenizer.model, 대화 형식(chat_template.jinja)을 둔다
GEMMA3_FILES = ("config.json", "generation_config.json", "model.safetensors", "tokenizer.json", "tokenizer_config.json", "tokenizer.model",
                "special_tokens_map.json", "added_tokens.json", "chat_template.jinja")
MODEL_FILES = GPT2_FILES  # 옛 이름(GPT-2 계열 파일 목록). 모델별 목록은 Pin.files


@dataclass(frozen=True)
class Pin:
    name: str
    repo_id: str
    revision: str
    weights_sha256: str
    weights_bytes: int
    license: str
    files: tuple[str, ...] = GPT2_FILES
    folder: str = ""      # lab/models/hf/<folder>. 비면 name
    model_id: str = ""    # 처리 증거·정책 승인 목록의 model_id. 비면 name
    gated: bool = False   # 약관 동의가 필요한 저장소(내려받을 때 Hugging Face 토큰 필요)
    display: str = ""     # 화면용 이름

    @property
    def dir_name(self) -> str:
        return self.folder or self.name

    @property
    def id(self) -> str:
        return self.model_id or self.name


# Hugging Face 공개 저장소의 고정 커밋과 model.safetensors 해시(LFS oid). gpt2·distilgpt2 는 2026-12-04, gemma3 는 2026-12-06 확인
PINS = {
    "gpt2": Pin("gpt2", "openai-community/gpt2", "607a30d783dfa663caf39e06633721c8d4cfcd7e",
                "248dfc3911869ec493c76e65bf2fcf7f615828b0254c12b473182f0f81d3a707", 548105171, "MIT", display="GPT-2 124M"),
    "distilgpt2": Pin("distilgpt2", "distilbert/distilgpt2", "2290a62682d06624634c1f46a6ad5be0f47f38aa",
                      "e1ff18884359fe8beb795a5f414feb85a6ce3d929ad019c0d958c039d2b94a1b", 352824413, "Apache-2.0", display="DistilGPT-2 82M"),
    "gemma3": Pin("gemma3", "google/gemma-3-270m-it", "ac82b4e820549b854eebf28ce6dedaf9fdfa17b3",
                  "700b710a9a99c295ed546647aa81cacf9f81f4c573ea2be613a0e2517a44afab", 536223056, "Gemma Terms of Use",
                  files=GEMMA3_FILES, folder="gemma-3-270m-it", model_id="gemma-3-270m-it", gated=True, display="Gemma 3 270M-it"),
}
HF_BACKENDS = ("gpt2", "gemma3")  # 노드 서빙으로 고를 수 있는 공개 모델(distilgpt2 는 R01 바꿔치기 전용)


class Engine(Protocol):
    model_id: str

    @property
    def model_hash(self) -> str: ...

    def generate(self, messages: list[dict], max_new_tokens: int | None = None) -> str: ...

    def generate_meta(self, messages: list[dict], max_new_tokens: int | None = None) -> tuple[str, GenMeta | None]: ...


def validate_messages(messages: object) -> list[dict]:
    if not isinstance(messages, list) or not messages:
        raise ValueError("messages")
    out = []
    for m in messages:
        if not isinstance(m, dict) or m.get("role") not in ("system", "user", "assistant") or not isinstance(m.get("content"), str):
            raise ValueError("messages")
        out.append({"role": m["role"], "content": m["content"]})
    return out


class MockEngine:
    """모의 모델. 가중치 JSON 에 flavor(gpt2 | gemma3)가 있으면 감사용 모의 모델이다: 공용 규칙으로 모델 입력을 만들고(모의
    토크나이저), 응답 글을 모델 입력만의 함수(complete)로 만들어 모의 증명기가 묶음의 model_input 만으로 같은 출력을 다시 낸다.
    flavor 가 없는 기존 모의 가중치(mock-llm-1·2)는 이전 문형 그대로이고 생성 메타데이터를 내지 않는다."""

    def __init__(self, weights_path: Path, model_id: str | None = None) -> None:
        self.weights_path = Path(weights_path)
        self._w = json.loads(self.weights_path.read_text(encoding="utf-8"))
        self.model_id = model_id or self._w["model_id"]
        self.kind = "mock"
        self.flavor = self._w.get("flavor")
        self.tokenizer = toks.toy_for(self.flavor) if self.flavor else None

    @cached_property
    def model_hash(self) -> str:
        return weights_sha256(self.weights_path)

    @property
    def stop_ids(self) -> tuple[int, ...]:
        return (106, 1) if self.flavor == "gemma3" else (50256,)

    @property
    def new_tokens(self) -> int:
        """고정 출력 상한 n. GPT-2 형은 MOCK_NEW_TOKENS, Gemma 형은 실제 대화 엔진 기본값(chat_cap)과 같은 MAX_NEW_TOKENS."""
        return MAX_NEW_TOKENS if self.flavor == "gemma3" else MOCK_NEW_TOKENS

    def model_input(self, messages: list[dict]) -> ModelInput:
        """실제 엔진과 같은 창: GPT-2 형은 앞쪽을 MAX_PROMPT_TOKENS 로 자르고, Gemma 형은 CHAT_CONTEXT_TOKENS - n 안에 두도록
        마지막 사용자 글의 앞쪽을 버린다(모의 토크나이저는 글자 하나가 토큰 하나라 글자로 자른다)."""
        assert self.tokenizer is not None
        tok = toks.adapt(self.tokenizer)
        if self.flavor != "gemma3":
            return gpt2_input(messages, tok, MAX_PROMPT_TOKENS)
        msgs = [dict(m) for m in chat_messages(messages)]
        text = render_gemma(msgs)
        ids = tok.encode(text, add_special_tokens=False)
        over = len(ids) - (CHAT_CONTEXT_TOKENS - self.new_tokens)
        if over <= 0:
            return ModelInput(text, ids)
        msgs[-1]["content"] = msgs[-1]["content"].strip()[over:]
        text = render_gemma(msgs)
        return ModelInput(text, tok.encode(text, add_special_tokens=False), truncated=True)

    def complete(self, model_input: str) -> str:
        """감사용 모의 모델의 '디코딩': 모델 입력 글만으로 정해지는 문형(모의 증명기도 같은 함수를 쓴다)."""
        suffix = "<end_of_turn>\n<start_of_turn>model\n" if self.flavor == "gemma3" else "\nAssistant:"
        body = model_input[: -len(suffix)] if model_input.endswith(suffix) else model_input
        tail = body.rstrip().replace("<end_of_turn>", "").replace("\n", " ")[-self._w["first_line_max"]:].strip()
        return self._w["template"].format(chars=len(model_input), docs=model_input.count("[자료 "), first_line=tail)

    def generate_meta(self, messages: list[dict], max_new_tokens: int | None = None) -> tuple[str, GenMeta | None]:
        if not self.flavor:
            return self.generate(messages, max_new_tokens), None
        mi = self.model_input(messages)
        text = self.complete(mi.text)
        out = toks.adapt(self.tokenizer).encode(text, add_special_tokens=False)
        if len(out) + 1 > self.new_tokens:
            return text, None
        out = out + [self.stop_ids[0]]
        return text, GenMeta(out, finish_of(out, self.stop_ids), self.new_tokens, mi.sha256, mi.ids)

    def generate(self, messages: list[dict], max_new_tokens: int | None = None) -> str:
        if self.flavor:
            return self.generate_meta(messages, max_new_tokens)[0]
        user = messages[-1]["content"]
        docs = user.count("[자료 ")
        first_line = next((line for line in user.splitlines() if line.strip()), "")
        return self._w["template"].format(chars=len(user), docs=docs, first_line=first_line[: self._w["first_line_max"]])


def transformers_available() -> bool:
    try:
        import torch  # noqa: F401
        import transformers  # noqa: F401
    except ImportError:
        return False
    return True


def render_prompt(messages: list[dict]) -> str:
    """옛 이름(backend.common.prompt_builder.render_gpt2)."""
    return render_gpt2(messages)


class HfCausalEngine:
    def __init__(self, model_dir: Path, model_id: str, pin: Pin | None = None, verify: bool = True) -> None:
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer

        self.model_dir = Path(model_dir)
        self.weights_path = self.model_dir / WEIGHTS_FILE
        if not self.weights_path.is_file():
            raise FileNotFoundError(f"safetensors 가중치가 없다: {self.weights_path}")
        self.model_id = model_id
        self.kind = "hf"
        self._hash = weights_sha256(self.weights_path)
        if verify and pin is not None and self._hash != pin.weights_sha256:
            raise ValueError(f"가중치 해시가 고정값과 다르다({pin.name})")
        self._torch = torch
        self.tokenizer = AutoTokenizer.from_pretrained(self.model_dir, local_files_only=True, trust_remote_code=False)
        self.tokenizer.truncation_side = "left"
        self.model = AutoModelForCausalLM.from_pretrained(self.model_dir, local_files_only=True, trust_remote_code=False, use_safetensors=True)
        self.model.eval()

    @property
    def model_hash(self) -> str:
        return self._hash

    @property
    def stop_ids(self) -> tuple[int, ...]:
        return (int(self.tokenizer.eos_token_id),)

    def model_input(self, messages: list[dict]) -> ModelInput:
        mi = gpt2_input(messages, toks.adapt(self.tokenizer), MAX_PROMPT_TOKENS)
        if mi.truncated:  # 원문은 남기지 않는다(토큰 수만)
            log.info("모델 입력을 앞에서 잘랐다(%s: → %d 토큰)", self.model_id, MAX_PROMPT_TOKENS)
        return mi

    def generate_meta(self, messages: list[dict], max_new_tokens: int | None = None) -> tuple[str, GenMeta | None]:
        """순수 탐욕(결정 7): EOS 에서 멈추고 min_new_tokens 를 주지 않는다. max_new_tokens 는 고정값 n."""
        from transformers import GenerationConfig

        n = clamp_tokens(max_new_tokens)
        mi = self.model_input(messages)
        input_ids = self._torch.tensor([mi.ids], dtype=self._torch.long)
        eos = self.stop_ids[0]
        gen = GenerationConfig(do_sample=False, num_beams=1, max_new_tokens=n, eos_token_id=[eos], pad_token_id=eos)
        with self._torch.inference_mode():
            out = self.model.generate(input_ids=input_ids, attention_mask=self._torch.ones_like(input_ids), generation_config=gen)
        new = out[0][len(mi.ids):].tolist()
        for i, t in enumerate(new):  # 멈춤 토큰까지(그 뒤는 없다. 하나짜리 묶음이라 채움도 없다)
            if t in self.stop_ids:
                new = new[: i + 1]
                break
        visible = new[:-1] if new and new[-1] in self.stop_ids else new
        text = self.tokenizer.decode(visible, skip_special_tokens=True).strip()
        meta = GenMeta(new, finish_of(new, self.stop_ids), n, mi.sha256, list(mi.ids)) if mi.roundtrip else None
        return text, meta

    def generate(self, messages: list[dict], max_new_tokens: int | None = None) -> str:
        return self.generate_meta(messages, max_new_tokens)[0]


END_OF_TURN = "<end_of_turn>"


class HfChatEngine:
    """지시 학습 모델(Gemma 3 270M-it). 받은 본문의 표지를 벗겨 user 메시지로 넣고 tokenizer 의 chat template 을 적용한다.
    <end_of_turn> 과 eos 둘 다에서 멈추고, 출력에 특수 토큰을 남기지 않는다."""

    def __init__(self, model_dir: Path, model_id: str, pin: Pin | None = None, verify: bool = True, context: int = CHAT_CONTEXT_TOKENS) -> None:
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer

        self.model_dir = Path(model_dir)
        self.weights_path = self.model_dir / WEIGHTS_FILE
        if not self.weights_path.is_file():
            raise FileNotFoundError(f"safetensors 가중치가 없다: {self.weights_path}")
        self.model_id = model_id
        self.kind = "hf-chat"
        self.context = int(context)
        self._hash = weights_sha256(self.weights_path)
        if verify and pin is not None and self._hash != pin.weights_sha256:
            raise ValueError(f"가중치 해시가 고정값과 다르다({pin.name})")
        self._torch = torch
        self.tokenizer = AutoTokenizer.from_pretrained(self.model_dir, local_files_only=True, trust_remote_code=False)
        if not getattr(self.tokenizer, "chat_template", None):
            raise ValueError("chat template 이 없다(지시 학습 모델 폴더가 아니다)")
        # 결정성: float32 로 읽는다(체크포인트는 bf16). 스레드 수는 기존 설정(OMP_NUM_THREADS 등)을 따른다
        self.model = AutoModelForCausalLM.from_pretrained(self.model_dir, local_files_only=True, trust_remote_code=False, use_safetensors=True,
                                                          dtype=torch.float32)
        self.model.eval()
        self.stop_ids = self._stop_ids()
        self.pad_id = self.tokenizer.pad_token_id if self.tokenizer.pad_token_id is not None else self.stop_ids[0]
        self.last_truncated = False
        # 저장소의 generation_config.json(표본 추출용 top_k·top_p)을 기본값으로 쓰지 않는다: 탐욕 디코딩만 둔다
        from transformers import GenerationConfig

        self.model.generation_config = self._greedy(GenerationConfig, MAX_NEW_TOKENS)

    def _greedy(self, cls, n: int):
        return cls(do_sample=False, num_beams=1, max_new_tokens=n, eos_token_id=list(self.stop_ids), pad_token_id=self.pad_id,
                   bos_token_id=self.tokenizer.bos_token_id)

    def _stop_ids(self) -> tuple[int, ...]:
        """<end_of_turn>(Gemma 3 는 106)과 eos(1). 가중치 쪽 config.json 은 eos(1)만 적으므로 둘 다 직접 모은다."""
        ids: list[int] = []
        eot = self.tokenizer.convert_tokens_to_ids(END_OF_TURN)
        unk = self.tokenizer.unk_token_id
        if isinstance(eot, int) and eot != unk:
            ids.append(eot)
        for v in (self.tokenizer.eos_token_id, getattr(self.model.config, "eos_token_id", None)):
            for i in (v if isinstance(v, (list, tuple)) else [v]):
                if isinstance(i, int) and i not in ids:
                    ids.append(i)
        if not ids:
            raise ValueError("멈춤 토큰을 찾지 못했다")
        return tuple(ids)

    @property
    def model_hash(self) -> str:
        return self._hash

    def template_ids(self, msgs: list[dict]) -> list[int]:
        text = self.tokenizer.apply_chat_template(msgs, add_generation_prompt=True, tokenize=False)
        return list(self.tokenizer(text, add_special_tokens=False)["input_ids"])

    def prompt_text(self, messages: list[dict], max_new_tokens: int | None = None) -> str:
        """템플릿을 적용하고 길이를 맞춘 뒤의 프롬프트(증명 표본에 남길 모델 입력). 원문을 담으므로 기록하지 않는다."""
        return self.model_input(messages, max_new_tokens).text

    def fit(self, msgs: list[dict], budget: int) -> list[int]:
        """템플릿을 적용한 프롬프트를 budget 토큰 안에 둔다. 넘으면 GPT-2 와 같이 앞부분을 자른다: 오래된 대화부터 빼고,
        그래도 넘으면 마지막 사용자 글의 앞쪽 토큰을 버린다(대화 형식의 머리·꼬리 표지는 남긴다). 자른 사실은 토큰 수만 남긴다."""
        msgs = [dict(m) for m in msgs]
        ids = self.template_ids(msgs)
        before = len(ids)
        self.last_truncated = False
        while len(ids) > budget and len(msgs) > 1:
            msgs = msgs[2:] if len(msgs) > 2 else msgs[1:]
            while msgs and msgs[0]["role"] != "user":
                msgs.pop(0)
            ids = self.template_ids(msgs)
        for _ in range(32):
            if len(ids) <= budget:
                break
            content = msgs[-1]["content"]
            offs = self.tokenizer(content, add_special_tokens=False, return_offsets_mapping=True)["offset_mapping"]
            if len(offs) <= 1:
                msgs[-1]["content"] = ""
            else:
                cut = min(len(ids) - budget, len(offs) - 1)
                start = offs[cut][0]
                if start <= 0:
                    start = offs[min(cut + 1, len(offs) - 1)][0] or len(content)
                msgs[-1]["content"] = content[start:]
            ids = self.template_ids(msgs)
        if len(ids) > budget:
            raise ValueError("템플릿 표지만으로 길이 상한을 넘는다")
        if len(ids) != before:
            self.last_truncated = True
            log.info("모델 입력을 앞에서 잘랐다(%s: 템플릿 적용 뒤 %d → %d 토큰, 상한 %d. 원문은 남기지 않음)", self.model_id, before, len(ids), budget)
        return ids

    def model_input(self, messages: list[dict], max_new_tokens: int | None = None) -> ModelInput:
        """템플릿·길이 맞춤 뒤의 모델 입력. 글은 ID 를 되돌린 것(특수 토큰 포함)이고, 다시 토큰화해 같은 ID 가 되어야 왕복이다.
        자르지 않았으면 공용 규칙(render_gemma)과 토크나이저 chat template 결과가 같아야 한다(다르면 메타데이터를 내지 않는다)."""
        msgs = chat_messages(messages)
        ids = self.fit(msgs, self.context - chat_cap(max_new_tokens))
        text = self.tokenizer.decode(ids, skip_special_tokens=False)
        ok = list(self.tokenizer(text, add_special_tokens=False)["input_ids"]) == ids
        if ok and not self.last_truncated:
            ok = self.tokenizer.apply_chat_template(msgs, add_generation_prompt=True, tokenize=False) == render_gemma(msgs)
        return ModelInput(text, ids, truncated=self.last_truncated, roundtrip=ok)

    def generate_meta(self, messages: list[dict], max_new_tokens: int | None = None) -> tuple[str, GenMeta | None]:
        from transformers import GenerationConfig

        n = chat_cap(max_new_tokens)
        mi = self.model_input(messages, max_new_tokens)
        ids = mi.ids
        input_ids = self._torch.tensor([ids], dtype=self._torch.long)
        gen = self._greedy(GenerationConfig, n)
        with self._torch.inference_mode():
            out = self.model.generate(input_ids=input_ids, attention_mask=self._torch.ones_like(input_ids), generation_config=gen)
        new = out[0][len(ids):].tolist()
        for i, t in enumerate(new):
            if t in self.stop_ids:
                new = new[: i + 1]
                break
        visible = new[:-1] if new and new[-1] in self.stop_ids else new
        text = self.tokenizer.decode(visible, skip_special_tokens=True).strip()
        meta = GenMeta(new, finish_of(new, self.stop_ids), n, mi.sha256, list(ids)) if mi.roundtrip else None
        return text, meta

    def generate(self, messages: list[dict], max_new_tokens: int | None = None) -> str:
        return self.generate_meta(messages, max_new_tokens)[0]


class HttpEngine:
    """같은 노드 안 서빙을 부른다. 127.0.0.1 주소만 받는다."""

    def __init__(self, base_url: str, timeout: float = 60.0) -> None:
        host = httpx.URL(base_url).host
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("서빙 주소는 루프백만 쓴다")
        self.base_url = base_url.rstrip("/")
        self._client = httpx.Client(timeout=timeout)
        info = safe_http.request(self._client, "GET", f"{self.base_url}/v1/models").json()["data"][0]
        self.model_id = info["id"]
        self._hash = info["model_hash"]
        self.kind = "http"

    @property
    def model_hash(self) -> str:
        return self._hash

    def generate_meta(self, messages: list[dict], max_new_tokens: int | None = None) -> tuple[str, GenMeta | None]:
        body = {"model": self.model_id, "messages": messages}
        if max_new_tokens is not None:
            body["max_tokens"] = clamp_tokens(max_new_tokens)
        r = safe_http.request(self._client, "POST", f"{self.base_url}/v1/chat/completions", json=body)
        if r.status_code != 200:
            raise RuntimeError(f"serving {r.status_code}")
        data = r.json()
        gen = data.get("n2sf_gen")
        meta = None
        if isinstance(gen, dict):
            try:
                meta = GenMeta([int(i) for i in gen["output_token_ids"]], str(gen["finish_reason"]), int(gen["max_new_tokens"]),
                               str(gen["model_input_sha256"]), [int(i) for i in gen.get("input_ids", [])])
            except (KeyError, TypeError, ValueError):
                meta = None
        return data["choices"][0]["message"]["content"], meta

    def generate(self, messages: list[dict], max_new_tokens: int | None = None) -> str:
        return self.generate_meta(messages, max_new_tokens)[0]


def model_folder(models: Path, name: str) -> Path:
    """lab/models/hf 아래 그 모델 폴더(gpt2, distilgpt2, gemma-3-270m-it)."""
    return Path(models) / PINS[name].dir_name


def load_engine(backend: str, *, weights: Path | None = None, model_dir: Path | None = None, model_id: str | None = None,
                pin_name: str | None = None, serving_url: str | None = None, fallback_weights: Path | None = None) -> Engine:
    """backend: mock | gpt2 | gemma3 | http. 공개 모델인데 transformers 가 없거나 가중치가 없으면 모의 모델로 내려간다."""
    if backend == "http" or serving_url:
        return HttpEngine(serving_url or "")
    if backend in HF_BACKENDS:
        pin = PINS.get(pin_name or backend)
        if model_dir is not None and Path(model_dir, WEIGHTS_FILE).is_file() and transformers_available():
            cls = HfChatEngine if (pin is not None and pin.name == "gemma3") else HfCausalEngine
            return cls(Path(model_dir), model_id or (pin.id if pin else backend), pin)
        log.warning("%s 서빙을 쓸 수 없어(의존성 또는 가중치 없음) 모의 모델로 내려간다", (pin.display if pin else backend) or backend)
        if fallback_weights is None:
            raise RuntimeError("모의 모델 파일이 필요하다")
        return MockEngine(fallback_weights)
    if weights is None:
        raise RuntimeError("모의 모델 파일이 필요하다")
    return MockEngine(weights, model_id)
