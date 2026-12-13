"""OHTTP 게이트웨이(외부 노드) 키 보관(FR-ENC-05·06, RFC 9458 3절).

노드는 provision 이 준 키(key_id 1)로 시작한다. 지금 키 설정(current)을 GET /ohttp-keys 로 게시하고,
egress 는 릴레이를 거쳐 그 게시값을 받아 쓴다. 키 교체(rotate)는 새 key_id 로 새 키를 만들어 게시값을 바꾸고,
이미 보낸 요청이 열리도록 앞선 키도 열기에는 계속 쓴다. 되돌리기(reset)는 provision 키 하나만 남긴다.
교체한 키는 메모리에만 있다(노드를 다시 띄우면 provision 키로 돌아간다). 비밀키는 출력하지 않는다.
"""
from __future__ import annotations

import threading

from backend.common.canonical import sha256_hex

from .capsule import encode_key_configs, generate_keypair, key_config, public_from_private


class GatewayKeys:
    def __init__(self, key_id: int, private_key: bytes) -> None:
        self._base = (key_id, private_key)
        self._keys: dict[int, bytes] = {key_id: private_key}
        self._current = key_id
        self._lock = threading.Lock()

    def private_for(self, key_id: int) -> bytes | None:
        with self._lock:
            return self._keys.get(key_id)

    def current_config(self) -> bytes:
        with self._lock:
            return key_config(self._current, public_from_private(self._keys[self._current]))

    def posting(self) -> bytes:
        """게시값(application/ohttp-keys). 지금 키 설정 하나만 싣는다."""
        return encode_key_configs([self.current_config()])

    def rotate(self) -> dict:
        """새 key_id(지금 + 1, 1~255 순환)로 새 키를 만들어 게시값을 바꾼다."""
        with self._lock:
            new_id = self._current % 255 + 1
            sk, _ = generate_keypair()
            self._keys[new_id] = sk
            self._current = new_id
        return self.describe()

    def reset(self) -> dict:
        with self._lock:
            key_id, sk = self._base
            self._keys = {key_id: sk}
            self._current = key_id
        return self.describe()

    def describe(self) -> dict:
        """공개 값만: 지금 key_id·키 설정 SHA-256, 열기에 쓰는 key_id 목록, provision 키인지."""
        config = self.current_config()
        with self._lock:
            return {"key_id": self._current, "config_sha256": sha256_hex(config), "open_key_ids": sorted(self._keys),
                    "provisioned": self._current == self._base[0]}
