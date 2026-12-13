"""공용 모델 입력 규칙과 토큰화 어댑터(D7, FR-DPA-02·03, 결정 7).

노드 서빙과 감사 묶음·모의 증명기가 같은 규칙(backend/common/prompt_builder.py, tokenizer.py)을 쓴다. 옮기기 전의 노드 코드(아래 OLD_*는
8e93ed0 의 backend/node/serving/engine.py 에서 그대로 옮긴 사본)와 모델 입력 글이 바이트 단위로 같아야 한다.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest

from backend.common import prompt_builder as pb
from backend.common import tokenizer as toks
from backend.node.serving import engine

ROOT = Path(__file__).resolve().parents[2]

# 옮기기 전 사본(8e93ed0) ----------------------------------------------------------------------------------------------
OLD_INPUT_BLOCK = re.compile(r"\[입력\]\n(.*?)\n\[/입력\]", re.S)


def old_render_prompt(messages):
    lines = [f"{m['role'].capitalize()}: {m['content'].strip()}" for m in messages]
    return "\n".join(lines) + "\nAssistant:"


def old_strip_input_markers(text):
    blocks = OLD_INPUT_BLOCK.findall(text)
    if not blocks:
        return text
    if not OLD_INPUT_BLOCK.sub("", text).strip():
        return "\n\n".join(b.strip() for b in blocks)
    return OLD_INPUT_BLOCK.sub(lambda m: m.group(1), text)


def old_chat_messages(messages):
    out = []
    for m in messages:
        if m["role"] == "system":
            continue
        content = old_strip_input_markers(m["content"]) if m["role"] == "user" else m["content"]
        if out and out[-1]["role"] == m["role"]:
            out[-1] = {"role": m["role"], "content": out[-1]["content"] + "\n\n" + content}
        else:
            out.append({"role": m["role"], "content": content})
    while out and out[0]["role"] != "user":
        out.pop(0)
    if not out or out[-1]["role"] != "user":
        raise ValueError("messages")
    return out


SYSTEM = "당신은 공공기관 업무 보조 AI입니다."
CASES = [
    [{"role": "user", "content": "Summarize in one sentence: The city opened a new public library with free evening classes."}],
    [{"role": "system", "content": SYSTEM}, {"role": "user", "content": "[입력]\nWhat is the capital of France?\n[/입력]"}],
    [{"role": "system", "content": SYSTEM},
     {"role": "user", "content": "다음 자료를 근거로 답하세요.\n\n[자료 D-1]\n본문  \n[/자료]\n\n질문:\n[입력]\n요약해 주세요\n[/입력]  "}],
    [{"role": "user", "content": "q1"}, {"role": "assistant", "content": "a1"}, {"role": "user", "content": "  q2\n"}],
    [{"role": "user", "content": "a"}, {"role": "user", "content": "[입력]\nb\n[/입력]"}],
]
# 사본(OLD_*)과 render_gemma 로 셈한 모델 입력 글 SHA-256 의 앞 8자리(규칙이 바뀌면 이 값이 바뀐다: 바꾸려면 결정과 요구 변경 요청을 먼저 남긴다)
GOLDEN_GPT2 = "3c16fadd"
GOLDEN_GEMMA = "18dabb3d"


def _digest(texts: list[str]) -> str:
    return hashlib.sha256("\x00".join(texts).encode("utf-8")).hexdigest()[:8]


def test_pb01_gpt2_model_input_is_byte_identical_to_the_old_node_rule():
    for msgs in CASES:
        assert pb.render_gpt2(msgs).encode("utf-8") == old_render_prompt(msgs).encode("utf-8")
        assert engine.render_prompt(msgs) == old_render_prompt(msgs)  # 옛 이름도 같은 함수
    assert _digest([old_render_prompt(m) for m in CASES]) == _digest([pb.render_gpt2(m) for m in CASES])


def test_pb02_chat_messages_and_gemma_template_are_byte_identical():
    for msgs in CASES:
        assert pb.chat_messages(msgs) == old_chat_messages(msgs)
        assert engine.chat_messages is pb.chat_messages and engine.strip_input_markers is pb.strip_input_markers
    msgs = old_chat_messages(CASES[1])
    # Gemma 3 공식 chat template 의 결과(test_gemma3 GM10 과 같은 기대값)
    assert pb.render_gemma(msgs) == "<bos><start_of_turn>user\nWhat is the capital of France?<end_of_turn>\n<start_of_turn>model\n"
    turns = pb.render_gemma(old_chat_messages(CASES[3]))
    assert turns == ("<bos><start_of_turn>user\nq1<end_of_turn>\n<start_of_turn>model\na1<end_of_turn>\n"
                     "<start_of_turn>user\nq2<end_of_turn>\n<start_of_turn>model\n")


def test_pb03_golden_hashes_of_the_shared_rule():
    gpt2 = _digest([pb.render_gpt2(m) for m in CASES])
    gemma = _digest([pb.render_gemma(pb.chat_messages(m)) for m in CASES])
    assert (gpt2, gemma) == (GOLDEN_GPT2, GOLDEN_GEMMA)


def test_pb04_gpt2_left_truncation_matches_truncation_side_left_and_roundtrips():
    tok = toks.adapt(toks.toy_for("gpt2"))
    long = [{"role": "user", "content": "가" * 400}]
    mi = pb.gpt2_input(long, tok, 256)
    full = tok.encode(pb.render_gpt2(long))
    assert mi.truncated and mi.roundtrip and mi.ids == full[-256:]  # 옛 tokenizer(truncation_side=left, max_length=256)와 같은 ID
    assert tok.encode(mi.text) == mi.ids and mi.text.endswith("\nAssistant:")
    short = pb.gpt2_input(CASES[0], tok, 256)
    assert not short.truncated and short.text == old_render_prompt(CASES[0]) and short.sha256 == hashlib.sha256(short.text.encode()).hexdigest()


def test_pb05_decoding_settings_are_pure_greedy_without_min_new_tokens():
    src = (ROOT / "backend" / "node" / "serving" / "engine.py").read_text(encoding="utf-8")
    code = "\n".join(line.split("#")[0] for line in src.splitlines())
    assert "min_new_tokens=" not in code  # 결정 7: 최소 길이 강제 없음(EOS 에서 멈춤)
    assert "do_sample=False" in code and "num_beams=1" in code
    assert pb.finish_of([1, 2, 50256], (50256,)) == "stop" and pb.finish_of([1, 2, 3], (50256,)) == "length"
    gemma = engine.MockEngine(ROOT / "testkit" / "audit" / "models" / "mock-gemma3.weights.json")
    text, meta = gemma.generate_meta([{"role": "user", "content": "[입력]\n짧은 질문\n[/입력]"}])
    assert meta is not None and meta.output_token_ids[-1] == 106 and meta.finish_reason == "stop"  # Gemma 3 는 106 에서 멈춘다
    assert "<end_of_turn>" not in text and meta.max_new_tokens == pb.MAX_NEW_TOKENS


@pytest.mark.skipif(not (ROOT / "lab" / "models" / "hf" / "gpt2" / "tokenizer.json").is_file(), reason="GPT-2 tokenizer.json 없음")
def test_pb06_real_gpt2_tokenizer_roundtrip_with_the_tokenizers_library():
    pytest.importorskip("tokenizers")
    tok = toks.load(ROOT / "lab" / "models" / "hf" / "gpt2", None)
    for msgs in CASES:
        mi = pb.gpt2_input(msgs, tok, 256)
        assert not mi.truncated and tok.decode(mi.ids) == mi.text  # 자르지 않으면 디코드 = 규칙 글(왕복)
    mi = pb.gpt2_input([{"role": "user", "content": "public library evening classes " * 80}], tok, 256)
    assert mi.truncated and len(mi.ids) == 256 and mi.roundtrip
    # 한국어는 256 토큰 자리가 글자 바이트 가운데에 걸리기 쉽다. 왕복되는 자리까지 앞에서 몇 토큰 더 버린다(노드가 n2sf_gen 을 낸다)
    for n in range(40, 60):
        msgs = [{"role": "system", "content": "공공기관 업무 도우미"}, {"role": "user", "content": "내부 검토 문서 요약을 부탁합니다. " * n}]
        full = tok.encode(pb.render_gpt2(msgs))
        mi = pb.gpt2_input(msgs, tok, 256)
        assert mi.truncated and mi.roundtrip and 256 - pb.ROUNDTRIP_SLACK <= len(mi.ids) <= 256
        assert mi.ids == full[-len(mi.ids):] and tok.encode(mi.text) == mi.ids and "\ufffd" not in mi.text
        assert mi.text.endswith("\nAssistant:")
