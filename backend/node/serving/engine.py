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
  - 탐욕 디코딩(do_sample=False), 같은 입력에는 같은 출력(EV04).
GPT-2(이어 쓰기): 출력 32~64 토큰(요청이 없으면 48), 입력은 마지막 256 토큰까지만. 지금 출력을 바꾸지 않는다(비교 기준선).
Gemma 3(지시 학습): 출력 64 토큰 이하(요청한 상한 안에서 <end_of_turn>·eos 까지), 템플릿을 적용한 프롬프트와 출력을
  합한 길이 256 토큰 이하(DeepProve 용량 256). float32 로 읽는다(결정성).
모델 입력 만들기(표지 벗기기·템플릿)는 노드 안 전처리다. 노드가 받은 본문으로 계산하는 요청 해시·처리 증거(request_digest)·
사전 확인(N-DIG)은 이것과 무관하게 받은 본문 그대로다.
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
from typing import Protocol

import httpx

from backend.common import http as safe_http
from backend.node.weights import weights_sha256

log = logging.getLogger("n2sf.node.serving")

MAX_PROMPT_TOKENS = 256
MIN_NEW_TOKENS, MAX_NEW_TOKENS, DEFAULT_NEW_TOKENS = 32, 64, 48
CHAT_CONTEXT_TOKENS = 256  # 지시 학습 모델: 템플릿 적용 프롬프트 + 출력(DeepProve 용량 256 안. 512 는 증명 메모리 부족)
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


def clamp_tokens(n: int | None) -> int:
    return DEFAULT_NEW_TOKENS if n is None else max(MIN_NEW_TOKENS, min(MAX_NEW_TOKENS, int(n)))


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
    def __init__(self, weights_path: Path, model_id: str | None = None) -> None:
        self.weights_path = Path(weights_path)
        self._w = json.loads(self.weights_path.read_text(encoding="utf-8"))
        self.model_id = model_id or self._w["model_id"]
        self.kind = "mock"

    @cached_property
    def model_hash(self) -> str:
        return weights_sha256(self.weights_path)

    def generate(self, messages: list[dict], max_new_tokens: int | None = None) -> str:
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
    """GPT-2 는 대화 형식을 모르므로 역할 표시를 붙인 평문으로 잇는다."""
    lines = [f"{m['role'].capitalize()}: {m['content'].strip()}" for m in messages]
    return "\n".join(lines) + "\nAssistant:"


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

    def generate(self, messages: list[dict], max_new_tokens: int | None = None) -> str:
        n = clamp_tokens(max_new_tokens)
        prompt = render_prompt(messages)
        enc = self.tokenizer(prompt, return_tensors="pt", truncation=True, max_length=MAX_PROMPT_TOKENS)
        if enc["input_ids"].shape[1] >= MAX_PROMPT_TOKENS:
            full = len(self.tokenizer(prompt)["input_ids"])
            if full > MAX_PROMPT_TOKENS:  # 원문은 남기지 않는다(토큰 수만)
                log.info("모델 입력을 앞에서 잘랐다(%s: %d → %d 토큰)", self.model_id, full, MAX_PROMPT_TOKENS)
        with self._torch.inference_mode():
            out = self.model.generate(
                **enc,
                do_sample=False,
                num_beams=1,
                max_new_tokens=n,
                min_new_tokens=min(MIN_NEW_TOKENS, n),
                pad_token_id=self.tokenizer.eos_token_id,
            )
        return self.tokenizer.decode(out[0][enc["input_ids"].shape[1]:], skip_special_tokens=True).strip()


# 게이트웨이 재조립기(backend/gateway/core/manifest/renderer.py)가 자유 입력을 감싸는 표지. 그 모양 그대로만 벗긴다
INPUT_BLOCK = re.compile(r"\[입력\]\n(.*?)\n\[/입력\]", re.S)
END_OF_TURN = "<end_of_turn>"


def strip_input_markers(text: str) -> str:
    """게이트웨이의 [입력]…[/입력] 표지를 벗긴다. 표지 밖에 글이 없으면(자유 질의) 질문만 남고, 자료 템플릿처럼 표지 밖에
    글이 있으면 그 글은 두고 표지만 뗀다. 표지가 없으면 받은 글 그대로다."""
    blocks = INPUT_BLOCK.findall(text)
    if not blocks:
        return text
    if not INPUT_BLOCK.sub("", text).strip():
        return "\n\n".join(b.strip() for b in blocks)
    return INPUT_BLOCK.sub(lambda m: m.group(1), text)


def chat_messages(messages: list[dict]) -> list[dict]:
    """노드가 받은 본문의 messages → 지시 학습 모델의 대화 입력. 게이트웨이 템플릿의 역할 문장(system)은 빼고 사용자 글의
    표지를 벗긴다. 이 결과는 모델 입력일 뿐이고 처리 증거의 request_digest 대상(받은 본문)이 아니다."""
    out: list[dict] = []
    for m in messages:
        if m["role"] == "system":
            continue
        content = strip_input_markers(m["content"]) if m["role"] == "user" else m["content"]
        if out and out[-1]["role"] == m["role"]:  # 대화 형식은 사용자·모델이 번갈아야 한다
            out[-1] = {"role": m["role"], "content": out[-1]["content"] + "\n\n" + content}
        else:
            out.append({"role": m["role"], "content": content})
    while out and out[0]["role"] != "user":
        out.pop(0)
    if not out or out[-1]["role"] != "user":
        raise ValueError("messages")
    return out


def chat_cap(n: int | None) -> int:
    """지시 학습 모델의 출력 상한: 요청이 있으면 32~64 로 맞추고, 없으면 64(FR-LAB-07 상한). 최소 길이는 두지 않는다(EOS 에서 멈춤)."""
    return MAX_NEW_TOKENS if n is None else clamp_tokens(n)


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
        ids = self.fit(chat_messages(messages), self.context - chat_cap(max_new_tokens))
        return self.tokenizer.decode(ids, skip_special_tokens=False)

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

    def generate(self, messages: list[dict], max_new_tokens: int | None = None) -> str:
        from transformers import GenerationConfig

        n = chat_cap(max_new_tokens)
        ids = self.fit(chat_messages(messages), self.context - n)
        input_ids = self._torch.tensor([ids], dtype=self._torch.long)
        gen = self._greedy(GenerationConfig, n)
        with self._torch.inference_mode():
            out = self.model.generate(input_ids=input_ids, attention_mask=self._torch.ones_like(input_ids), generation_config=gen)
        new = out[0][len(ids):].tolist()
        for i, t in enumerate(new):
            if t in self.stop_ids:
                new = new[:i]
                break
        return self.tokenizer.decode(new, skip_special_tokens=True).strip()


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

    def generate(self, messages: list[dict], max_new_tokens: int | None = None) -> str:
        body = {"model": self.model_id, "messages": messages}
        if max_new_tokens is not None:
            body["max_tokens"] = clamp_tokens(max_new_tokens)
        r = safe_http.request(self._client, "POST", f"{self.base_url}/v1/chat/completions", json=body)
        if r.status_code != 200:
            raise RuntimeError(f"serving {r.status_code}")
        return r.json()["choices"][0]["message"]["content"]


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
