"""노드 모델 Gemma 3 270M-it(google/gemma-3-270m-it) 더하기(FR-LAB-06·07, FR-NOD-04, EV04).

기본 시험(내려받기 없음)
  GM01~GM08: 표지 벗기기·대화 메시지, 고정값, 정책 승인 목록, 받은 본문·증거 불변, 출력 상한 전달, 토큰이 출력·묶음에 없음.
  GM10~GM15: transformers·torch 가 있을 때만(노드 이미지 n2sf-node:local 안). 아주 작은 무작위 Gemma3 텍스트 모델과
  작은 토크나이저(Gemma 형식 대화 틀)를 tmp 에 만들어 템플릿 적용, <end_of_turn> 멈춤, 길이 상한 256·64, 같은 입력 10회 같은 출력을 본다.
    docker run --rm -v <저장소>:/work:ro -w /work n2sf-node:local python -m pytest -q -p no:cacheprovider testkit/scenarios/test_gemma3.py
heavy 시험: 실제 가중치(N2SF_GEMMA3_DIR=lab/models/hf/gemma-3-270m-it)로 EV04(같은 입력 10회 같은 출력).
"""
from __future__ import annotations

import asyncio
import copy
import json
import logging
import os
import sys
import tarfile
import types
from pathlib import Path

import pytest

from backend.node.runtime import NodeRuntime, requested_tokens
from backend.node.serving.engine import (
    CHAT_CONTEXT_TOKENS,
    GEMMA3_FILES,
    MAX_NEW_TOKENS,
    PINS,
    MockEngine,
    chat_cap,
    chat_messages,
    load_engine,
    strip_input_markers,
    transformers_available,
)
from backend.node.serving import fetch as fetch_mod
from testkit.clients.manifest_client import ManifestClient
from testkit.fixtures import build_world

ROOT = Path(__file__).resolve().parents[2]
MOCK = ROOT / "lab" / "models" / "mock-llm-1.weights.json"
SYSTEM = "당신은 공공기관 업무 보조 AI입니다."
FAKE_TOKEN = "hf_" + "Q" * 34  # 시험용 가짜 값(실제 토큰 아님)


def free(text: str) -> list[dict]:
    """게이트웨이 TPL-FREE-01 이 노드에 보내는 모양 그대로(backend/gateway/core/manifest/renderer.py)."""
    return [{"role": "system", "content": SYSTEM}, {"role": "user", "content": f"[입력]\n{text}\n[/입력]"}]


# 표지·메시지 ----------------------------------------------------------------------------------------------------------


def test_gm01_markers_are_stripped_only_for_the_model_input():
    assert strip_input_markers("[입력]\nWhat is the capital of France?\n[/입력]") == "What is the capital of France?"
    # 요약 틀처럼 표지 밖에 글이 있으면 표지만 벗기고 나머지는 그대로 둔다
    summary = "다음 자료를 근거로 답하세요.\n\n[자료 D-1]\n본문\n[/자료]\n\n질문:\n[입력]\n요약해 주세요\n[/입력]"
    assert strip_input_markers(summary) == "다음 자료를 근거로 답하세요.\n\n[자료 D-1]\n본문\n[/자료]\n\n질문:\n요약해 주세요"
    assert strip_input_markers("표지 없는 글") == "표지 없는 글"  # 표지가 없으면 본문 전체
    assert strip_input_markers("[입력]\n줄\n바뀐 글\n[/입력]") == "줄\n바뀐 글"
    msgs = free("Classify the sentiment.")
    before = copy.deepcopy(msgs)
    assert chat_messages(msgs) == [{"role": "user", "content": "Classify the sentiment."}]  # system 은 Gemma 틀에 넣지 않는다
    assert msgs == before  # 받은 메시지는 바꾸지 않는다(사본에서만 벗긴다)
    merged = chat_messages([{"role": "user", "content": "a"}, {"role": "user", "content": "[입력]\nb\n[/입력]"}])
    assert merged == [{"role": "user", "content": "a\n\nb"}]
    turns = chat_messages([{"role": "user", "content": "q1"}, {"role": "assistant", "content": "a1"}, {"role": "user", "content": "q2"}])
    assert [m["role"] for m in turns] == ["user", "assistant", "user"]
    for bad in ([{"role": "system", "content": "s"}], [{"role": "assistant", "content": "a"}], []):
        with pytest.raises(ValueError):
            chat_messages(bad)


def test_gm02_pin_and_per_model_files():
    pin = PINS["gemma3"]
    assert (pin.repo_id, pin.license, pin.gated, pin.dir_name, pin.id, pin.display) == (
        "google/gemma-3-270m-it", "Gemma Terms of Use", True, "gemma-3-270m-it", "gemma-3-270m-it", "Gemma 3 270M-it")
    assert len(pin.revision) == 40 and len(pin.weights_sha256) == 64 and pin.weights_bytes == 536223056
    assert pin.files == GEMMA3_FILES and {"model.safetensors", "tokenizer.json", "tokenizer_config.json", "chat_template.jinja",
                                          "special_tokens_map.json", "generation_config.json", "config.json"} <= set(pin.files)
    assert not {"vocab.json", "merges.txt"} & set(pin.files)
    gpt2 = PINS["gpt2"]  # GPT-2 고정값은 그대로(비교 화면의 기준선, EV04 기대값)
    assert (gpt2.revision, gpt2.id, gpt2.gated, gpt2.display) == ("607a30d783dfa663caf39e06633721c8d4cfcd7e", "gpt2", False, "GPT-2 124M")
    assert {"vocab.json", "merges.txt"} <= set(gpt2.files)
    assert chat_cap(None) == MAX_NEW_TOKENS == 64 and chat_cap(999) == 64 and chat_cap(40) == 40 and CHAT_CONTEXT_TOKENS == 256


def test_gm03_policy_variant_approves_only_the_pinned_gemma_hash():
    from lab.tools import policy as policy_tool

    src = json.loads(policy_tool.SOURCE.read_text(encoding="utf-8"))
    out = policy_tool.build(src, ["gemma3"])
    ext = [d for d in out["destinations"] if d["dest_id"] == "ext-ai"][0]["approved_models"]
    assert [m["model_id"] for m in ext] == ["mock-llm-1", "gemma-3-270m-it"]
    assert ext[-1]["file_sha256"] == PINS["gemma3"].weights_sha256 and out["policy_version"].endswith("-gemma3")
    both = policy_tool.build(src, ["gpt2", "gemma3", "gemma3"])  # 같은 판을 두 번 줘도 한 번만
    ext = [d for d in both["destinations"] if d["dest_id"] == "ext-ai"][0]["approved_models"]
    assert [m["model_id"] for m in ext] == ["mock-llm-1", "gpt2", "gemma-3-270m-it"]
    assert not {"distilgpt2", "mock-llm-2"} & {m["model_id"] for m in ext}  # R01 바꿔치기 모델은 승인 목록 밖(D-DRF)


class RecordingChatEngine:
    """HfChatEngine 자리: 받은 메시지·출력 상한을 기록하고, 모델 입력은 HfChatEngine 과 같은 전처리(chat_messages)로 만든다.
    해시·식별자는 승인된 모의 모델 것을 쓴다(판정 경로는 실제 게이트웨이 파이프라인)."""

    def __init__(self) -> None:
        base = MockEngine(MOCK)
        self.model_id, self._hash, self.kind = base.model_id, base.model_hash, "hf-chat"
        self.calls: list[tuple[list[dict], int | None, list[dict]]] = []

    @property
    def model_hash(self) -> str:
        return self._hash

    def generate(self, messages: list[dict], max_new_tokens: int | None = None) -> str:
        received = copy.deepcopy(messages)
        self.calls.append((received, max_new_tokens, chat_messages(messages)))
        return "The capital of France is Paris."


def test_gm04_node_binds_the_received_body_not_the_model_input():
    # 표지 벗기기·템플릿은 모델 입력 만들기에서만 한다. 노드가 받은 본문으로 계산하는 request_digest·사전 확인(N-DIG)·처리 증거는 그대로
    from backend.gateway.core.pipeline import SendResult

    world = build_world()
    client = ManifestClient(world.catalog, world.documents, world.user_keys["user-001"])
    engine = RecordingChatEngine()
    rt = NodeRuntime(key=world.node_keys["NODE-EXT-01"], precheck=world.node_ext, engine=engine, swap_engine=lambda: MockEngine(MOCK),
                     clock=lambda: world.clock[0])
    seen: list[dict] = []

    async def sender(dest, envelope: dict, path_mode: str) -> SendResult:
        seen.append(copy.deepcopy(envelope["body"]))
        status, payload = rt.handle(envelope["certificate"], envelope["salt"], envelope["body"])
        return SendResult(status, payload, None, "relay-test-1", "ohttp")

    body = client.request("TPL-FREE-01", "sess-gm04-0001", model="ext-gpt2").free_text("What is the capital of France?").build()
    out = asyncio.run(world.pipeline.handle(body, sender, world.pipeline.meta(None)))
    assert out.action == "PASS" and out.record["evidence_hash"], out.codes  # 증거의 request_digest 가 받은 본문과 묶였다
    received, cap, model_input = engine.calls[0]
    assert received == seen[0]["messages"]  # 엔진은 받은 본문의 메시지를 그대로 받는다(표지 포함)
    assert any("[입력]" in m["content"] for m in received)
    assert model_input == [{"role": "user", "content": "What is the capital of France?"}]  # 표지는 모델 입력에서만 벗긴다
    assert cap is None  # 게이트웨이가 출력 상한을 보내지 않으면 모델 기본(Gemma 3 64, GPT-2 48)


def test_gm05_requested_tokens_are_passed_through_only_when_given():
    assert requested_tokens({"messages": []}) is None
    assert requested_tokens({"max_tokens": 40}) == 40
    assert requested_tokens({"max_tokens": True}) is None and requested_tokens({"max_tokens": "64"}) is None


# 토큰 -------------------------------------------------------------------------------------------------------------------


class _HttpErr(Exception):
    def __init__(self, status: int) -> None:
        super().__init__(f"HTTP {status} for url with token {FAKE_TOKEN}")  # 예외 글에 토큰이 섞여도 출력하지 않아야 한다
        self.response = types.SimpleNamespace(status_code=status)


def _fake_hub(monkeypatch, status: int | None) -> list[dict]:
    calls: list[dict] = []
    hub = types.ModuleType("huggingface_hub")
    errors = types.ModuleType("huggingface_hub.errors")
    errors.HfHubHTTPError = _HttpErr

    def meta(url, token=None):
        calls.append({"url": url, "token": token})
        if status:
            raise _HttpErr(status)

    def snap(**kw):
        calls.append(kw)
        if status:
            raise _HttpErr(status)

    hub.get_hf_file_metadata, hub.hf_hub_url, hub.snapshot_download = meta, lambda repo, f, revision: f"{repo}@{revision}/{f}", snap
    monkeypatch.setitem(sys.modules, "huggingface_hub", hub)
    monkeypatch.setitem(sys.modules, "huggingface_hub.errors", errors)
    return calls


def test_gm06_token_is_read_from_env_or_file_and_never_printed(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("HF_TOKEN", raising=False)
    monkeypatch.setenv("HF_TOKEN_PATH", str(tmp_path / "none"))
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    assert fetch_mod.read_token() == (None, "없음")
    calls = _fake_hub(monkeypatch, None)
    assert fetch_mod.check_token("gemma3") == fetch_mod.EXIT_NO_TOKEN and not calls  # 토큰이 없으면 요청하지 않는다
    err = capsys.readouterr().err
    assert "약관에 동의하고 Read 토큰을" in err and "huggingface.co/google/gemma-3-270m-it" in err

    secret = tmp_path / "token"
    secret.write_text(FAKE_TOKEN + "\n", encoding="utf-8")
    monkeypatch.setenv("HF_TOKEN_PATH", str(secret))
    assert fetch_mod.read_token() == (FAKE_TOKEN, "HF_TOKEN_PATH 파일")
    for status, code, word in ((401, fetch_mod.EXIT_DENIED, "HTTP 401"), (403, fetch_mod.EXIT_DENIED, "HTTP 403"), (None, 0, "HTTP 200")):
        calls = _fake_hub(monkeypatch, status)
        assert fetch_mod.check_token("gemma3") == code
        out = capsys.readouterr()
        assert word in out.out + out.err and "토큰: 있음(HF_TOKEN_PATH 파일)" in out.out
        assert FAKE_TOKEN not in out.out + out.err and calls[0]["token"] == FAKE_TOKEN  # 요청에만 쓴다
    calls = _fake_hub(monkeypatch, 403)
    with pytest.raises(SystemExit) as e:
        fetch_mod.fetch("gemma3", tmp_path / "out")
    out = capsys.readouterr()
    assert e.value.code == fetch_mod.EXIT_DENIED and "약관 미동의" in out.err and FAKE_TOKEN not in out.out + out.err
    assert calls[0]["allow_patterns"] == list(GEMMA3_FILES) and calls[0]["revision"] == PINS["gemma3"].revision
    calls = _fake_hub(monkeypatch, 500)
    with pytest.raises(SystemExit):
        fetch_mod.fetch("gpt2", tmp_path / "gpt2")
    assert calls[0]["token"] is False  # 공개 저장소 요청에는 토큰을 보내지 않는다
    monkeypatch.setenv("HF_TOKEN", FAKE_TOKEN)
    assert fetch_mod.read_token() == (FAKE_TOKEN, "환경 변수 HF_TOKEN")
    assert FAKE_TOKEN not in capsys.readouterr().out


def test_gm07_bundle_holds_only_pinned_model_files_and_no_token(tmp_path):
    from lab.tools import vm_bundle

    models = tmp_path / "hf"
    g = models / "gemma-3-270m-it"
    (g / ".cache" / "huggingface").mkdir(parents=True)
    for f in GEMMA3_FILES:
        (g / f).write_bytes(b"x")
    (g / ".cache" / "huggingface" / "token").write_text(FAKE_TOKEN, encoding="utf-8")  # 내려받기 도구가 남긴 것·토큰 파일은 넣지 않는다
    (g / "token").write_text(FAKE_TOKEN, encoding="utf-8")
    out = tmp_path / "models.tar"
    assert vm_bundle.pack_models(models, out, ["gemma3"]) == ["gemma3"]
    with tarfile.open(out) as tar:
        names = tar.getnames()
        data = b"".join(tar.extractfile(m).read() for m in tar.getmembers() if m.isfile())
        notice = tar.extractfile("lab/models/hf/NOTICE").read().decode("utf-8")
    assert set(names) == {"lab/models/hf/NOTICE", *(f"lab/models/hf/gemma-3-270m-it/{f}" for f in GEMMA3_FILES)}
    assert notice.splitlines() == [
        "Gemma is provided under and subject to the Gemma Terms of Use found at gemma.ai/resources/terms",
        "https://gemma.ai/resources/terms/",
        "https://gemma.ai/resources/prohibited-use/",
    ]
    assert FAKE_TOKEN.encode() not in data
    ws = vm_bundle.weights_status(models)
    assert ws["gemma3"] == {"present": True, "ok": False, "sha256": ws["gemma3"]["sha256"], "revision": PINS["gemma3"].revision,
                            "folder": "gemma-3-270m-it", "gated": True}
    assert vm_bundle.role_images("gemma3")["node"] == vm_bundle.role_images("gpt2")["node"] == ["n2sf-node:local"]
    assert vm_bundle.base_variants("gemma3") == ["gemma3"] and vm_bundle.base_variants("gemma3,gpt2") == ["gpt2", "gemma3"]
    assert vm_bundle.base_variants("mock") == []
    with pytest.raises(ValueError):
        vm_bundle.base_variants("llama")


def test_gm07b_terms_notice_and_links_are_one_value_across_the_docs():
    # 옛 주소 ai.google.dev/gemma/terms 는 gemma.ai/resources/terms/ 로 옮겨진다(301). 고지·주소를 한 값으로 둔다.
    notice = "Gemma is provided under and subject to the Gemma Terms of Use found at gemma.ai/resources/terms"
    files = ("deploy/vm/node/NOTICE", "deploy/README.md", "docs/live_demo/GUIDE.md", "docs/live_demo/COMMANDS.txt")
    for f in files:
        text = (ROOT / f).read_text(encoding="utf-8")
        assert notice in text, f
        assert "https://gemma.ai/resources/terms/" in text and "https://gemma.ai/resources/prohibited-use/" in text, f
        assert "ai.google.dev/gemma" not in text, f


def test_gm08_token_goes_only_by_env_name_or_readonly_mount():
    ps1 = (ROOT / "deploy" / "virtualbox" / "n2sf.ps1").read_text(encoding="utf-8-sig")
    build = ps1[ps1.index("function Cmd-Build"):ps1.index("function Cmd-Push")]
    assert '"-e", "HF_TOKEN")' in build and ':/run/secrets/hf_token:ro", "-e", "HF_TOKEN_PATH=/run/secrets/hf_token"' in build
    assert "--build-arg" not in build and "Hide-Token" in build
    finder = ps1[ps1.index("function Find-HfToken"):ps1.index("function Hide-Token")]
    assert "Get-Content" not in finder and "ReadAll" not in finder  # 있음/없음만 본다(값을 읽지 않는다)
    for f in ("Dockerfile.node", "Dockerfile", "docker-compose.yml", "deploy/compose.gpt2.yml", "deploy/compose.gemma3.yml",
              "deploy/vm/common/install-bundle.sh", "deploy/vm/common/n2sf-vm.sh", "requirements-node.txt"):
        assert "HF_TOKEN" not in (ROOT / f).read_text(encoding="utf-8"), f
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    assert "lab/models/hf/" in gitignore
    overlay = (ROOT / "deploy" / "compose.gemma3.yml").read_text(encoding="utf-8")
    assert "N2SF_MODEL_BACKEND: gemma3" in overlay and "/models/gemma-3-270m-it" in overlay and "N2SF_MODEL_SWAP_DIR: /models/distilgpt2" in overlay


def test_gm08b_hf_token_command_saves_from_clipboard_and_never_prints_the_value():
    import re

    ps1 = (ROOT / "deploy" / "virtualbox" / "n2sf.ps1").read_text(encoding="utf-8-sig")
    assert '"hf-token" { $code = Cmd-HfToken }' in ps1 and "  hf-token <status|save|check>" in ps1
    body = ps1[ps1.index("function Cmd-HfToken"):ps1.index("function Cmd-Model")]
    # 붙여 넣은 블록이 클립보드를 덮으므로 Read-Host 로 기다린 뒤에 클립보드를 읽고, 저장 뒤 비운다
    assert body.index("Read-Host") < body.index("Clipboard]::GetText()") < body.index("Clipboard]::Clear()")
    assert "WriteAllText($file, $t)" in body and "Authorization" in body and "resolve/main/config.json" in body
    assert body.index("Restrict-File $file") < body.index("WriteAllText($file, $t)")
    for code in ("HTTP 200", "HTTP 401", "HTTP 403"):
        assert code in body
    # 토큰 변수($t)를 화면 출력 줄에 넣지 않는다($tk 는 있음/없음뿐)
    for line in body.splitlines():
        if re.search(r"\b(Ok|Bad|Warn|Say|Write-Host|Die)\b", line):
            assert not re.search(r"\$t\b", line), line


def test_gm09_load_engine_falls_back_to_mock_without_gemma_weights(tmp_path):
    eng = load_engine("gemma3", model_dir=tmp_path / "none", fallback_weights=MOCK)
    assert isinstance(eng, MockEngine)


# 아주 작은 무작위 Gemma3(노드 이미지 안에서만) ----------------------------------------------------------------------------

TEMPLATE = (
    "{{ bos_token }}{% for m in messages %}{% if m['role'] == 'assistant' %}{% set role = 'model' %}{% else %}{% set role = m['role'] %}{% endif %}"
    "<start_of_turn>{{ role }}\n{{ m['content'] | trim }}<end_of_turn>\n{% endfor %}{% if add_generation_prompt %}<start_of_turn>model\n{% endif %}"
)
WORDS = ("what is the capital of france paris main purpose a firewall to control traffic classify sentiment this sentence as positive "
         "or negative safety training was very helpful summarize in one citizens learned how use fire extinguishers and practiced "
         "evacuation routes during drill user model").split()

needs_torch = pytest.mark.skipif(not transformers_available(), reason="transformers·torch 필요(노드 이미지 안에서 돈다)")


@pytest.fixture(scope="module")
def tiny_dir(tmp_path_factory):
    import torch
    from tokenizers import Tokenizer, models, pre_tokenizers
    from transformers import Gemma3ForCausalLM, Gemma3TextConfig, PreTrainedTokenizerFast

    d = tmp_path_factory.mktemp("gemma-tiny")
    vocab = {"<pad>": 0, "<eos>": 1, "<bos>": 2, "<unk>": 3}
    for w in dict.fromkeys(WORDS):
        vocab.setdefault(w, len(vocab))
    for p in "?:,.\"'!":
        vocab.setdefault(p, len(vocab))
    while len(vocab) < 105:
        vocab[f"w{len(vocab)}"] = len(vocab)
    vocab["<start_of_turn>"], vocab["<end_of_turn>"] = 105, 106  # 실제 Gemma 3 와 같은 번호
    while len(vocab) < 128:
        vocab[f"x{len(vocab)}"] = len(vocab)
    tk = Tokenizer(models.WordLevel(vocab, unk_token="<unk>"))
    tk.pre_tokenizer = pre_tokenizers.Whitespace()
    tok = PreTrainedTokenizerFast(tokenizer_object=tk, bos_token="<bos>", eos_token="<eos>", pad_token="<pad>", unk_token="<unk>")
    tok.add_special_tokens({"additional_special_tokens": ["<start_of_turn>", "<end_of_turn>"]})
    tok.chat_template = TEMPLATE
    tok.save_pretrained(d)
    torch.manual_seed(0)
    cfg = Gemma3TextConfig(vocab_size=128, hidden_size=32, intermediate_size=64, num_hidden_layers=2, num_attention_heads=2,
                           num_key_value_heads=1, head_dim=16, max_position_embeddings=512, sliding_window=64,
                           pad_token_id=0, eos_token_id=1, bos_token_id=2)
    Gemma3ForCausalLM(cfg).save_pretrained(d, safe_serialization=True)
    assert (d / "model.safetensors").is_file()
    return d


@pytest.fixture(scope="module")
def tiny(tiny_dir):
    from backend.node.serving.engine import HfChatEngine

    return HfChatEngine(tiny_dir, "gemma-tiny", None)


@needs_torch
def test_gm10_template_is_applied_after_the_markers_are_stripped(tiny):
    assert tiny.stop_ids[:2] == (106, 1)  # <end_of_turn> 과 eos 둘 다
    msgs = chat_messages(free("What is the capital of France?"))
    assert tiny.tokenizer.apply_chat_template(msgs, add_generation_prompt=True, tokenize=False) == (
        "<bos><start_of_turn>user\nWhat is the capital of France?<end_of_turn>\n<start_of_turn>model\n")
    ids = tiny.template_ids(msgs)
    user, model = tiny.tokenizer.convert_tokens_to_ids(["user", "model"])
    assert ids[:3] == [2, 105, user] and ids[-3:] == [106, 105, model]
    assert ids.count(2) == 1  # bos 는 틀이 한 번만 넣는다(토크나이저가 또 붙이지 않는다)
    assert tiny.prompt_text(free("What is the capital of France?")) == tiny.tokenizer.decode(ids, skip_special_tokens=False)
    assert tiny.model.dtype.is_floating_point and str(tiny.model.dtype) == "torch.float32"
    gc = tiny.model.generation_config
    assert gc.do_sample is False and gc.num_beams == 1 and list(gc.eos_token_id) == list(tiny.stop_ids)


@needs_torch
def test_gm11_stops_at_end_of_turn_and_leaves_no_special_tokens(tiny, monkeypatch):
    import torch

    seen = {}

    def fake_generate(input_ids, attention_mask, generation_config):
        seen["cfg"] = generation_config
        tail = [5, 6, 7, 106, 8, 9, 1]  # 모델이 <end_of_turn> 뒤에도 뭔가 냈다고 가정
        return torch.tensor([input_ids[0].tolist() + tail])

    monkeypatch.setattr(tiny.model, "generate", fake_generate)
    out = tiny.generate(free("What is the capital of France?"))
    assert out == tiny.tokenizer.decode([5, 6, 7], skip_special_tokens=True).strip()
    assert "<end_of_turn>" not in out and "<eos>" not in out and "<start_of_turn>" not in out
    cfg = seen["cfg"]
    assert cfg.do_sample is False and cfg.max_new_tokens == 64 and list(cfg.eos_token_id)[:2] == [106, 1]
    tiny.generate(free("What is the capital of France?"), 999)
    assert seen["cfg"].max_new_tokens == 64  # 출력 상한 64(FR-LAB-07)


@needs_torch
def test_gm12_prompt_plus_output_stays_within_256_tokens(tiny, caplog):
    long_text = " ".join(["citizens practiced evacuation routes during the drill"] * 80)  # 템플릿 적용 뒤 수백 토큰
    msgs = free(long_text)
    with caplog.at_level(logging.INFO, logger="n2sf.node.serving"):
        ids = tiny.fit(chat_messages(msgs), CHAT_CONTEXT_TOKENS - 64)
    assert len(ids) <= 192 and tiny.last_truncated
    user, model = tiny.tokenizer.convert_tokens_to_ids(["user", "model"])
    assert ids[:3] == [2, 105, user] and ids[-3:] == [106, 105, model]  # 대화 형식의 머리·꼬리 표지는 남기고 앞부분만 잘랐다
    logged = "\n".join(r.getMessage() for r in caplog.records)
    assert "잘랐다" in logged and "citizens" not in logged and "evacuation" not in logged  # 자른 사실만, 원문 없이
    out = tiny.generate(msgs, 64)
    assert len(ids) + len(tiny.tokenizer(out, add_special_tokens=False)["input_ids"]) <= CHAT_CONTEXT_TOKENS
    short = tiny.fit(chat_messages(free("What is the capital of France?")), 192)
    assert not tiny.last_truncated and len(short) < 20
    # 여러 차례 대화: 오래된 차례부터 뺀다
    turns = [{"role": "user", "content": long_text}, {"role": "assistant", "content": "ok"}, {"role": "user", "content": "classify this sentence"}]
    ids = tiny.fit(chat_messages(turns), 192)
    assert tiny.last_truncated and ids.count(105) == 2 and ids[-3:] == [106, 105, model]  # 사용자 한 차례 + 생성 자리만 남았다


@needs_torch
def test_gm13_same_input_ten_times_same_output(tiny):
    outs = {tiny.generate(free("Classify the sentiment of this sentence as positive or negative.")) for _ in range(10)}
    assert len(outs) == 1  # 탐욕 디코딩, float32(EV04 와 같은 기준)


@needs_torch
def test_gm14_pin_hash_is_checked_and_load_engine_picks_the_chat_engine(tiny_dir):
    from backend.node.serving.engine import HfChatEngine, Pin

    with pytest.raises(ValueError):
        HfChatEngine(tiny_dir, "gemma-tiny", PINS["gemma3"])  # 고정 해시와 다르면 읽지 않는다
    with pytest.raises(ValueError):  # 해시가 다른 가중치로는 돌지 않는다(조용히 다른 모델로 바꾸지 않는다)
        load_engine("gemma3", model_dir=tiny_dir, fallback_weights=MOCK)
    from backend.node.weights import weights_sha256

    pin = Pin("gemma3", "test/tiny", "0" * 40, weights_sha256(tiny_dir / "model.safetensors"), 0, "test", files=GEMMA3_FILES,
              folder="gemma-tiny", model_id="gemma-tiny", gated=True)
    ok = HfChatEngine(tiny_dir, pin.id, pin)
    assert ok.model_hash == pin.weights_sha256 and ok.kind == "hf-chat"


@needs_torch
def test_gm15_serving_api_keeps_messages_and_limits(tiny):
    from fastapi.testclient import TestClient

    from backend.node.serving.app import create_app

    client = TestClient(create_app(tiny))
    outs = [client.post("/v1/chat/completions", json={"messages": free("What is the capital of France?")}).json() for _ in range(3)]
    assert len({o["choices"][0]["message"]["content"] for o in outs}) == 1
    assert client.post("/v1/chat/completions", json={"messages": [{"role": "system", "content": "s"}]}).status_code == 400


# 실제 가중치(heavy) -------------------------------------------------------------------------------------------------------


@pytest.mark.heavy
@pytest.mark.skipif(not (transformers_available() and os.environ.get("N2SF_GEMMA3_DIR")), reason="transformers·torch 와 N2SF_GEMMA3_DIR 필요")
def test_ev04_gemma3_greedy_ten_identical_outputs():
    from backend.node.serving.engine import HfChatEngine

    eng = HfChatEngine(Path(os.environ["N2SF_GEMMA3_DIR"]), PINS["gemma3"].id, PINS["gemma3"])
    assert eng.model_hash == PINS["gemma3"].weights_sha256 and eng.stop_ids[:2] == (106, 1)
    msgs = free("Summarize in one sentence: The city opened a new public library with free evening classes.")
    outs = [eng.generate(msgs) for _ in range(10)]
    assert len(set(outs)) == 1 and outs[0]
    assert "<end_of_turn>" not in outs[0] and "[입력]" not in outs[0]
    n_prompt = len(eng.fit(chat_messages(msgs), CHAT_CONTEXT_TOKENS - 64))
    assert n_prompt + len(eng.tokenizer(outs[0], add_special_tokens=False)["input_ids"]) <= CHAT_CONTEXT_TOKENS
