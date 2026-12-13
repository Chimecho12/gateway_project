"""노드 서빙 기동. 루프백 주소만 받는다.

  python -m backend.node.serving --backend mock --weights lab/models/mock-llm-1.weights.json
  python -m backend.node.serving --backend gpt2 --model-dir lab/models/hf/gpt2 --port 8089
  python -m backend.node.serving --backend gemma3 --model-dir lab/models/hf/gemma-3-270m-it --port 8089
"""
from __future__ import annotations

import argparse
import ipaddress
from pathlib import Path

import uvicorn

from .app import create_app
from .engine import load_engine

ROOT = Path(__file__).resolve().parents[3]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--backend", choices=["mock", "gpt2", "gemma3"], default="mock")
    ap.add_argument("--weights", default=str(ROOT / "lab" / "models" / "mock-llm-1.weights.json"))
    ap.add_argument("--model-dir", default=None)
    ap.add_argument("--pin", default=None, help="gpt2 | distilgpt2 | gemma3 (해시 대조용 고정값, 비면 --backend 와 같다)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8089)
    a = ap.parse_args()
    if not ipaddress.ip_address(a.host).is_loopback:
        raise SystemExit("서빙은 루프백 주소에만 묶는다")
    engine = load_engine(a.backend, weights=Path(a.weights), model_dir=Path(a.model_dir) if a.model_dir else None,
                         pin_name=a.pin, fallback_weights=Path(a.weights))
    uvicorn.run(create_app(engine), host=a.host, port=a.port, log_level="warning")


if __name__ == "__main__":
    main()
