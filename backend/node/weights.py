"""서빙 모델 파일 해시(FR-NOD-04). 노드 기동 때 한 번 계산해 처리 증거의 model_hash 로 쓴다."""
from __future__ import annotations

import hashlib
from pathlib import Path


def weights_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
