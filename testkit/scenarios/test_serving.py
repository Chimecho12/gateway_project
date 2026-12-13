"""노드 서빙(FR-LAB-06·07, IF-API-10, EV04).

기본 시험은 모의 모델로 OpenAI 호환 최소 API 와 결정성을 본다. heavy 표시 시험은 transformers·torch 와
고정 리비전 가중치가 있을 때만 돈다:
  N2SF_GPT2_DIR=<gpt2 폴더> N2SF_DISTILGPT2_DIR=<distilgpt2 폴더> pytest -m heavy testkit/scenarios/test_serving.py
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.node.serving.app import create_app
from backend.node.serving.engine import PINS, HttpEngine, MockEngine, clamp_tokens, load_engine, transformers_available

ROOT = Path(__file__).resolve().parents[2]
MOCK = ROOT / "lab" / "models" / "mock-llm-1.weights.json"
PROMPT = [{"role": "user", "content": "Summarize in one sentence: The city opened a new public library with free evening classes."}]


def test_sv01_openai_compatible_minimal_api_is_deterministic():
    client = TestClient(create_app(MockEngine(MOCK)))
    models = client.get("/v1/models").json()["data"][0]
    assert models["id"] == "mock-llm-1" and len(models["model_hash"]) == 64
    outs = [client.post("/v1/chat/completions", json={"messages": PROMPT, "max_tokens": 40}).json() for _ in range(3)]
    assert outs[0]["object"] == "chat.completion" and outs[0]["choices"][0]["message"]["role"] == "assistant"
    assert len({o["choices"][0]["message"]["content"] for o in outs}) == 1 and len({o["id"] for o in outs}) == 1
    assert client.post("/v1/chat/completions", json={"messages": []}).status_code == 400
    assert client.post("/v1/chat/completions", json={"messages": [{"role": "tool", "content": "x"}]}).status_code == 400


def test_sv02_limits_loopback_and_fallback():
    assert clamp_tokens(None) == 48 and clamp_tokens(1) == 32 and clamp_tokens(999) == 64
    with pytest.raises(ValueError):
        HttpEngine("http://10.30.1.30:8089")
    eng = load_engine("gpt2", model_dir=ROOT / "no-such-dir", fallback_weights=MOCK)
    assert isinstance(eng, MockEngine)
    assert PINS["gpt2"].revision == "607a30d783dfa663caf39e06633721c8d4cfcd7e" and PINS["gpt2"].license == "MIT"


heavy = pytest.mark.skipif(not (transformers_available() and os.environ.get("N2SF_GPT2_DIR")), reason="transformers·torch 와 N2SF_GPT2_DIR 필요")


@pytest.mark.heavy
@heavy
def test_ev04_gpt2_greedy_ten_identical_outputs(record_property):
    """결정 7(순수 탐욕): EOS(50256)에서 멈추고 최소 길이를 강제하지 않는다. 같은 입력 10회의 출력 글과 출력 토큰 ID 가 같아야 한다.
    옛 기대(디코드 뒤 16~64 토큰, min_new_tokens=32)는 없앴다. 잰 값(출력 토큰 수·멈춤 이유)은 junit 속성으로 남긴다."""
    from backend.node.serving.engine import HfCausalEngine

    eng = HfCausalEngine(Path(os.environ["N2SF_GPT2_DIR"]), "gpt2", PINS["gpt2"])
    assert eng.model_hash == PINS["gpt2"].weights_sha256
    runs = [eng.generate_meta(PROMPT, 48) for _ in range(10)]
    assert len({(text, tuple(meta.output_token_ids)) for text, meta in runs}) == 1
    text, meta = runs[0]
    assert meta is not None and meta.max_new_tokens == 48 and 1 <= len(meta.output_token_ids) <= 48
    assert meta.finish_reason == ("stop" if meta.output_token_ids[-1] == 50256 else "length")
    assert eng.generate(PROMPT, 48) == text  # generate 는 generate_meta 의 글과 같다
    record_property("ev04_new_tokens", len(meta.output_token_ids))
    record_property("ev04_finish_reason", meta.finish_reason)
    record_property("ev04_text_chars", len(text))
    record_property("ev04_input_tokens", len(meta.input_ids))


@pytest.mark.heavy
@pytest.mark.skipif(not (transformers_available() and os.environ.get("N2SF_DISTILGPT2_DIR")), reason="N2SF_DISTILGPT2_DIR 필요")
def test_r01_heavy_distilgpt2_has_a_different_unapproved_hash():
    from backend.node.serving.engine import HfCausalEngine

    eng = HfCausalEngine(Path(os.environ["N2SF_DISTILGPT2_DIR"]), "gpt2", PINS["distilgpt2"])
    assert eng.model_hash == PINS["distilgpt2"].weights_sha256 != PINS["gpt2"].weights_sha256
    assert eng.generate(PROMPT, 32)


# 합성 자료 묶음(FR-LAB-10) ------------------------------------------------------


def test_dataset_corpus_labels_match_contents_and_templates_are_valid():
    import json

    from backend.catalog.store import CatalogStore
    from backend.common.signing import KeyRing, SigningKey, sign_object
    from backend.gateway.core.labels.registry import RegistryStore

    base = ROOT / "lab" / "datasets"
    index = json.loads((base / "corpus" / "index.json").read_text(encoding="utf-8"))
    assert index["counts"] == {"O": 30, "S": 20, "C": 10}
    for doc in index["documents"]:
        label = json.loads((base / "corpus" / "labels" / f"{doc['doc_id']}.label.json").read_text(encoding="utf-8"))
        assert set(label) >= {"doc_id", "content_sha256", "grade", "basis", "classifier", "signature"}
        body = (base / "corpus" / label["file"]).read_text(encoding="utf-8")
        assert label["grade"] == doc["grade"] and RegistryStore.content_hash(body) == label["content_sha256"]
    key = SigningKey.generate("CAT-ADMIN-01")
    templates = [sign_object(key, t) for t in json.loads((base / "templates" / "templates.json").read_text(encoding="utf-8"))]
    slots = [sign_object(key, s) for s in json.loads((base / "templates" / "slot_types.json").read_text(encoding="utf-8"))]
    store = CatalogStore.from_signed(templates, slots, KeyRing([key.verify_key()]))
    assert 5 <= len(templates) <= 8 and store.template("TPL-DEMO-EN-01", 1) is not None
    scenario, _ = CatalogStore.load_sources()
    assert not {t["template_id"] for t in scenario} & {t["template_id"] for t in templates}
