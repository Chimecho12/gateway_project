"""Public model IDs accepted by the external AI route. No engine names from user paths."""
from __future__ import annotations

import os

EXTERNAL_MODELS = {"gemma3": "gemma-3-270m-it", "gpt2": "gpt2"}


def configured_models() -> list[str]:
    """Operators opt in together on the terminal and the inference node."""
    names = {s.strip() for s in os.environ.get("N2SF_EXTERNAL_MODELS", "").split(",")}
    return [model_id for name, model_id in EXTERNAL_MODELS.items() if name in names or model_id in names]
