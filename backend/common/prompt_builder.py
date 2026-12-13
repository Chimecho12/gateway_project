"""모델 입력 만들기(FR-DPA-02·03, plan D-7). 노드 서빙과 게이트웨이 감사 묶음이 같은 규칙을 쓴다.

노드가 받은 본문(messages) → 모델이 실제로 보는 입력 문자열. 이 문자열과 토큰 열은 사후 표본 감사(DeepProve)에서
팀 PC 가 다시 만들어 맞대는 대상이므로, 규칙을 바꾸면 EV04 기대값과 비교 기준선이 바뀐다(시험 test_prompt_builder 가
이동 전 규칙과 1바이트도 다르지 않음을 본다).

  GPT-2(이어 쓰기)   render_gpt2: "Role: 내용" 줄을 잇고 끝에 "\nAssistant:". 토큰이 256 을 넘으면 앞쪽을 자른다(왼쪽 자르기).
  Gemma 3(지시 학습) chat_messages(system 빼기·[입력] 표지 벗기기·같은 역할 합치기) → render_gemma(Gemma 3 대화 형식).
                     노드는 토크나이저의 chat template 결과와 render_gemma 가 같을 때만 생성 메타데이터(n2sf_gen)를 낸다.

디코딩 조건(결정 7, DeepProve one-shot 과 같게): 순수 탐욕(온도 0, argmax), EOS(Gemma 3 는 <end_of_turn> 106 과 eos 1)에서
바로 멈춘다. min_new_tokens 로 EOS 를 막지 않는다. max_new_tokens 는 요청값을 32~64 로 맞춘 고정값(없으면 GPT-2 48, Gemma 3 64)이고
감사 묶음의 검증 창 = 입력 토큰 수 + max_new_tokens(EOS 로 일찍 멈춰도 같다).
원문을 담으므로 이 모듈의 결과는 기록·로그·텔레메트리에 남기지 않는다(토큰 수·해시만).
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

MAX_PROMPT_TOKENS = 256  # GPT-2 입력 상한(왼쪽 자르기)
ROUNDTRIP_SLACK = 8  # 왼쪽 자른 자리가 글자·병합 가운데일 때 왕복되는 자리까지 앞에서 더 버리는 최대 토큰 수(한국어·영어 실측 최대 2)
MIN_NEW_TOKENS, MAX_NEW_TOKENS, DEFAULT_NEW_TOKENS = 32, 64, 48  # 요청 상한을 맞추는 범위(최소 길이를 강제하지 않는다)
CHAT_CONTEXT_TOKENS = 256  # 지시 학습 모델: 템플릿 적용 프롬프트 + 출력(DeepProve 용량 256)
GPT2_EOS = 50256
GEMMA_BOS, GEMMA_START, GEMMA_END = "<bos>", "<start_of_turn>", "<end_of_turn>"
GEMMA_END_ID, GEMMA_EOS_ID = 106, 1

# 게이트웨이 재조립기(backend/gateway/core/manifest/renderer.py)가 자유 입력을 감싸는 표지. 그 모양 그대로만 벗긴다
INPUT_BLOCK = re.compile(r"\[입력\]\n(.*?)\n\[/입력\]", re.S)


def clamp_tokens(n: int | None) -> int:
    """요청한 출력 상한을 32~64 로 맞춘다(없으면 48). 이 값이 생성의 고정 max_new_tokens 다."""
    return DEFAULT_NEW_TOKENS if n is None else max(MIN_NEW_TOKENS, min(MAX_NEW_TOKENS, int(n)))


def chat_cap(n: int | None) -> int:
    """지시 학습 모델의 출력 상한: 요청이 있으면 32~64 로 맞추고, 없으면 64(FR-LAB-07 상한)."""
    return MAX_NEW_TOKENS if n is None else clamp_tokens(n)


def render_gpt2(messages: list[dict]) -> str:
    """GPT-2 는 대화 형식을 모르므로 역할 표시를 붙인 평문으로 잇는다(이전 engine.render_prompt 와 같은 결과)."""
    lines = [f"{m['role'].capitalize()}: {m['content'].strip()}" for m in messages]
    return "\n".join(lines) + "\nAssistant:"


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


def render_gemma(msgs: list[dict]) -> str:
    """Gemma 3 대화 형식(chat_messages 결과를 받는다). 저장소 chat template 의 system 없는 경우와 같은 글이다."""
    turns = "".join(f"{GEMMA_START}{'model' if m['role'] == 'assistant' else m['role']}\n{m['content'].strip()}{GEMMA_END}\n" for m in msgs)
    return f"{GEMMA_BOS}{turns}{GEMMA_START}model\n"


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ModelInput:
    """모델이 실제로 본 입력. text 는 ids 를 만든 문자열(자르지 않았으면 규칙 그대로의 글, 잘랐으면 자른 ID 를 되돌린 글)."""
    text: str
    ids: list[int]
    truncated: bool = False
    roundtrip: bool = True  # text 를 다시 토큰화하면 ids 와 같은가(아니면 n2sf_gen 을 내지 않는다)

    @property
    def sha256(self) -> str:
        return sha256_text(self.text)


@dataclass(frozen=True)
class GenMeta:
    """노드 생성 메타데이터(IF-DP-09). 응답 최상위 n2sf_gen 으로 나가며 처리 증거 서명(response_digest)이 덮는다."""
    output_token_ids: list[int]
    finish_reason: str  # stop | length
    max_new_tokens: int
    model_input_sha256: str
    input_ids: list[int] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"output_token_ids": list(self.output_token_ids), "finish_reason": self.finish_reason, "max_new_tokens": int(self.max_new_tokens),
                "model_input_sha256": self.model_input_sha256, "input_ids": list(self.input_ids)}


def finish_of(output_ids: list[int], stop_ids: tuple[int, ...] | list[int]) -> str:
    return "stop" if output_ids and output_ids[-1] in stop_ids else "length"


def gpt2_input(messages: list[dict], tokenizer, limit: int = MAX_PROMPT_TOKENS) -> ModelInput:
    """GPT-2 모델 입력: render_gpt2 글을 토큰화(add_special_tokens=True, GPT-2 는 아무것도 붙이지 않음)하고 limit 을 넘으면
    앞쪽을 버린다(왼쪽 자르기, 이전 truncation_side=left 와 같은 결과). tokenizer 는 backend.common.tokenizer 어댑터.
    자른 자리가 글자(UTF-8 바이트 BPE)나 병합 가운데면 디코드한 글이 다시 같은 ID 로 토큰화되지 않는다(한국어는 거의 늘 그렇다).
    그런 입력은 DeepProve one-shot(글을 다시 토큰화)과 core 가 같은 입력을 만들 수 없으므로, 왕복되는 자리까지 앞에서
    ROUNDTRIP_SLACK 토큰 안에서 더 버린다. 이미 왕복되는 자리는 그대로다. 끝내 왕복되지 않으면 roundtrip=False(노드가 n2sf_gen 을 내지 않음)."""
    from .tokenizer import left_truncate

    text = render_gpt2(messages)
    ids = tokenizer.encode(text, add_special_tokens=True)
    if len(ids) <= limit:
        return ModelInput(text, ids)
    cut = left_truncate(ids, limit)
    for skip in range(min(ROUNDTRIP_SLACK, len(cut) - 1) + 1):
        part = cut[skip:]
        shown = tokenizer.decode(part, skip_special_tokens=False)
        if tokenizer.encode(shown, add_special_tokens=True) == part:
            return ModelInput(shown, part, truncated=True)
    return ModelInput(tokenizer.decode(cut, skip_special_tokens=False), cut, truncated=True, roundtrip=False)
