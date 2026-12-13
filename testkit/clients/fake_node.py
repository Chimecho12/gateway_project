"""시험용 노드 송신기(core 6단계 Sender 자리).

실제 노드와 같은 사전 확인(backend.node.precheck)과 처리 증거 v1(backend.node.evidence)을 쓰고,
반입 판정 시험을 위해 증거를 빼거나 바꾸는 모드를 둔다.
"""
from __future__ import annotations

import copy

from backend.common import xcert
from backend.common.policy import Destination
from backend.common.signing import SigningKey
from backend.gateway.core.pipeline import SendResult
from backend.node.evidence import attach, build_evidence

RESPONSE_TEXT = "[모의 응답] 요청을 받았습니다."


class FakeNode:
    """mode: normal | no_evidence | swap_response | rogue_kid | bad_sig | wrong_model | replay"""

    def __init__(self, world, mode: str = "normal", model_hash: str | None = None) -> None:
        from testkit.fixtures import MOCK_MODEL_HASH, MOCK_MODEL_ID

        self.world = world
        self.mode = mode
        self.model_id = MOCK_MODEL_ID
        self.model_hash = model_hash or MOCK_MODEL_HASH
        self.calls: list[dict] = []
        self._last: dict | None = None

    def respond(self, dest: Destination, cert: dict, salt: str | None, body: dict) -> tuple[int, dict]:
        w = self.world
        salt = xcert.carried_salt(cert, salt)  # 외부용 확인서는 salt 를 안에 담는다
        precheck = w.node_ext if dest.dest_id == "ext-ai" else w.node_int
        result = precheck.check(cert, salt, body)
        if not result.ok and self.mode != "replay":
            return 403, {"error": {"code": result.code}}
        kid = "NODE-EXT-01" if dest.dest_id == "ext-ai" else "NODE-INT-01"
        key = w.node_keys[kid]
        if self.mode == "rogue_kid":
            key = SigningKey.generate("NODE-ROGUE-01")
        response = {"choices": [{"index": 0, "message": {"role": "assistant", "content": RESPONSE_TEXT}}], "model": self.model_id}
        model_hash = "0" * 64 if self.mode == "wrong_model" else self.model_hash
        evidence = build_evidence(key, cert=cert, salt_hex=salt, body=body, response=response, model_id=self.model_id, model_hash=model_hash, clock=lambda: w.clock[0])
        if self.mode == "bad_sig":
            sig = evidence["sig"]  # 분리 서명(base64url 문자열)
            evidence["sig"] = ("A" if sig[0] != "A" else "B") + sig[1:]
        payload = attach(response, evidence)
        if self.mode == "no_evidence":
            payload = response
        elif self.mode == "swap_response":
            payload["choices"][0]["message"]["content"] = RESPONSE_TEXT + " (서명 뒤에 바꾼 내용)"
        elif self.mode == "replay":
            if self._last is not None:
                payload = copy.deepcopy(self._last)
            self._last = copy.deepcopy(payload)
        return 200, payload

    async def __call__(self, dest: Destination, envelope: dict, path_mode: str) -> SendResult:
        self.calls.append({"dest_id": dest.dest_id, "path_mode": path_mode, "certified": envelope["certificate"] is not None})
        if envelope["certificate"] is None:
            response = {"choices": [{"index": 0, "message": {"role": "assistant", "content": RESPONSE_TEXT}}], "model": self.model_id}
            return SendResult(200, response, None, "relay-test-1", "ohttp")
        status, payload = self.respond(dest, envelope["certificate"], envelope["salt"], envelope["body"])
        return SendResult(status, payload, None, "relay-test-1" if dest.via_ohttp else None, "ohttp" if dest.via_ohttp else "json")
