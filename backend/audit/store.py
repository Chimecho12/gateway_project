"""표본 저장소(FR-DPS-04, FR-DPL-02, NFR-DPP-04, 결정 8: 현재 봉인 저장소 방식).

표본(재조립 본문·노드 응답·외부용 확인서 등 원문을 담는 S 구역 자료)을 표본마다 따로 봉인한다.
  samples/<sample_id>.key  표본 전용 무작위 AES-256 열쇠를 dp 저장소 열쇠(core/keys/dp_store_key.json, DP-STORE-01)로 봉인한 것
  samples/<sample_id>.box  표본 JSON 을 그 열쇠로 AES-256-GCM 암호화한 것(AAD 에 sample_id)
디스크에는 암호문만 있다. 지우기는 열쇠 파일을 먼저 지우고(암호 삭제) 암호문을 지운다. 추가 전용 판정 기록 사슬에는
표본을 넣지 않는다(사슬은 지울 수 없음). 상태(sampled·exported·resulted·purged·expired·excluded)는 VerdictStore 감사 대장에
해시·참조값만 남긴다. 암호 구현은 cryptography(AESGCM)와 backend.common.sealed 만 쓴다.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from backend.common.filelock import atomic_write
from backend.common.sealed import SealedError, StoreKey, open_row, seal

KEY_FILE = "dp_store_key.json"
KEY_KID = "DP-STORE-01"
SAMPLE_ID = re.compile(r"^smp-\d{8}-\d{4}$")


class SampleStoreError(Exception):
    pass


def _bind(sample_id: str) -> str:
    return hashlib.sha256(f"n2sf-dp-sample:{sample_id}".encode("utf-8")).hexdigest()


class DpSampleStore:
    def __init__(self, directory: Path | None, key: StoreKey) -> None:
        self.dir = Path(directory) / "samples" if directory is not None else None
        self._key = key
        self._memory: dict[str, tuple[dict, dict]] = {}
        if self.dir is not None:
            self.dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def check_id(sample_id: str) -> str:
        if not isinstance(sample_id, str) or not SAMPLE_ID.match(sample_id):
            raise SampleStoreError("표본 ID 형식")
        return sample_id

    def put(self, sample_id: str, sample: dict) -> None:
        self.check_id(sample_id)
        raw = AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(12)
        plain = json.dumps(sample, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        box = {"v": 1, "n": base64.b64encode(nonce).decode("ascii"),
               "c": base64.b64encode(AESGCM(raw).encrypt(nonce, plain, f"n2sf-dp-sample:{sample_id}".encode("utf-8"))).decode("ascii")}
        wrapped = seal(self._key, "dp-sample-key", {"sample_id": sample_id, "key": base64.b64encode(raw).decode("ascii")}, seq=1, prev=_bind(sample_id))
        if self.dir is None:
            self._memory[sample_id] = (wrapped, box)
            return
        if (self.dir / f"{sample_id}.box").exists():
            raise SampleStoreError("같은 표본 ID 가 이미 있다")
        atomic_write(self.dir / f"{sample_id}.box", json.dumps(box).encode("ascii"), durable=True)
        atomic_write(self.dir / f"{sample_id}.key", json.dumps(wrapped).encode("ascii"), durable=True)

    def get(self, sample_id: str) -> dict:
        self.check_id(sample_id)
        try:
            if self.dir is None:
                wrapped, box = self._memory[sample_id]
            else:
                wrapped = json.loads((self.dir / f"{sample_id}.key").read_text(encoding="ascii"))
                box = json.loads((self.dir / f"{sample_id}.box").read_text(encoding="ascii"))
            inner = open_row(self._key, "dp-sample-key", wrapped)
            if inner.get("sample_id") != sample_id or wrapped.get("prev") != _bind(sample_id):
                raise SampleStoreError("표본 열쇠가 다른 표본 것이다")
            raw = base64.b64decode(inner["key"], validate=True)
            plain = AESGCM(raw).decrypt(base64.b64decode(box["n"], validate=True), base64.b64decode(box["c"], validate=True),
                                        f"n2sf-dp-sample:{sample_id}".encode("utf-8"))
        except (KeyError, OSError, ValueError, SealedError, InvalidTag) as exc:
            raise SampleStoreError("표본을 열 수 없다(없음·삭제됨·변조)") from exc
        return json.loads(plain.decode("utf-8"))

    def exists(self, sample_id: str) -> bool:
        self.check_id(sample_id)
        if self.dir is None:
            return sample_id in self._memory
        return (self.dir / f"{sample_id}.key").exists() or (self.dir / f"{sample_id}.box").exists()

    def purge(self, sample_id: str) -> bool:
        """암호 삭제: 열쇠 파일을 먼저 지우고 암호문을 지운다. 지울 것이 있었으면 True."""
        self.check_id(sample_id)
        if self.dir is None:
            return self._memory.pop(sample_id, None) is not None
        found = False
        for suffix in (".key", ".box"):
            path = self.dir / f"{sample_id}{suffix}"
            if path.exists():
                path.unlink()
                found = True
        return found

    def ids(self) -> list[str]:
        if self.dir is None:
            return sorted(self._memory)
        return sorted({p.stem for p in self.dir.glob("smp-*.box")} | {p.stem for p in self.dir.glob("smp-*.key")})
