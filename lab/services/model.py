"""노드가 쓰는 서빙 모델 선택(FR-LAB-06).

실습의 판정은 응답 품질과 무관하므로 기본은 모의 모델이다. 응답 문형은 가중치 파일 역할의
lab/models/mock-llm-1.weights.json 에서 읽는다. 노드는 기동 때 이 파일의 SHA-256 을 처리 증거의
model_hash 로 쓰고, 게이트웨이는 그 값이 정책 묶음의 승인 모델 해시와 같은지 본다(D-DRF).

환경 변수
  N2SF_MODEL_BACKEND        mock(기본) | gpt2 | gemma3(공개 소형 언어 모델, requirements-node.txt 필요)
  N2SF_MODEL_WEIGHTS        모의 모델 파일
  N2SF_MODEL_DIR            공개 모델 가중치 폴더(backend.node.serving.fetch 로 받은 곳: lab/models/hf/gpt2, lab/models/hf/gemma-3-270m-it)
  N2SF_NODE_SERVING_URL     노드 안 127.0.0.1 서빙을 HTTP 로 부를 때
  N2SF_MODEL_SWAP_WEIGHTS   R01 훅이 쓰는 승인되지 않은 모의 모델(기본 mock-llm-2)
  N2SF_MODEL_SWAP_DIR       R01 훅이 쓰는 승인되지 않은 공개 모델 폴더(gpt2·gemma3 일 때 distilgpt2)
"""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from backend.common.model_choice import configured_models
from backend.node.serving.engine import HF_BACKENDS, PINS, Engine, load_engine

MODELS = Path(__file__).resolve().parents[1] / "models"
BACKEND = os.environ.get("N2SF_MODEL_BACKEND", "mock")
WEIGHTS_PATH = Path(os.environ.get("N2SF_MODEL_WEIGHTS", MODELS / "mock-llm-1.weights.json"))
SWAP_WEIGHTS_PATH = Path(os.environ.get("N2SF_MODEL_SWAP_WEIGHTS", MODELS / "mock-llm-2.weights.json"))
MODEL_DIR = os.environ.get("N2SF_MODEL_DIR", "")
SWAP_DIR = os.environ.get("N2SF_MODEL_SWAP_DIR", "")
SERVING_URL = os.environ.get("N2SF_NODE_SERVING_URL", "")


@lru_cache(maxsize=1)
def primary() -> Engine:
    return load_engine(BACKEND, weights=WEIGHTS_PATH, model_dir=Path(MODEL_DIR) if MODEL_DIR else None,
                       pin_name=BACKEND if BACKEND in HF_BACKENDS else "gpt2", serving_url=SERVING_URL or None, fallback_weights=WEIGHTS_PATH)


def additional_engines() -> tuple[Engine, ...]:
    """관리자가 구성한 외부 모델만 기동 시 한 번 검증한다. 선택한 모델을 모의 응답으로 대체하지 않는다."""
    ids = configured_models()
    root = Path(MODEL_DIR).parent if MODEL_DIR else MODELS / "hf"
    return tuple(load_engine(name, model_dir=root / PINS[name].dir_name, pin_name=name)
                 for name in HF_BACKENDS if PINS[name].id in ids and PINS[name].id != primary().model_id)


@lru_cache(maxsize=1)
def swapped() -> Engine:
    """R01 훅이 처음 쓸 때 읽는다. 서빙 모델과 다른 가중치(해시가 다름). 공개 모델로 돌 때는 distilgpt2(승인 목록 밖)."""
    if BACKEND in HF_BACKENDS and SWAP_DIR:
        return load_engine("gpt2", model_dir=Path(SWAP_DIR), pin_name="distilgpt2", fallback_weights=SWAP_WEIGHTS_PATH)
    return load_engine("mock", weights=SWAP_WEIGHTS_PATH)


def model_id() -> str:
    return primary().model_id


def generate(messages: list[dict]) -> str:
    return primary().generate(messages)
