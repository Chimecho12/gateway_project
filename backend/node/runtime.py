"""노드 처리 흐름과 공격 훅(FR-TST-02·03, FR-NOD-03·04).

정상 흐름: (경로 ③) 사전 확인 → 추론 → 처리 증거 서명 → 응답에 첨부.
          (경로 ②) 확인서 없는 요청은 N2SF_NODE_ACCEPT_UNCERTIFIED=1 일 때만 처리하고 증거를 붙이지 않는다.

훅(모드)은 실험자가 노드 VM 안의 lab/tools/ctl 로만 바꾼다(FR-OPS-06). 경계 서비스·대시보드는 바꾸지 못한다.
  normal           정상
  no_evidence      증거를 떼고 응답(D-EVI)
  swap_response    서명한 뒤 응답 내용을 바꿈(C07, D-EVI)
  model_swap       R01 승인되지 않은 가중치로 처리. 증거의 model_hash 가 바뀐다(D-DRF, 정지 대상)
  stale_replay     R02 TEE 밖 구성요소가 앞선 교환의 nonce·처리 시각·응답을 다시 씀(D-RPL)
                   묶음 필드(xcert_hash, request_digest)는 이번 요청 것이므로 4단계는 지나고 5단계에서 걸린다
  replay_verbatim  R02 변형: 앞선 응답과 증거를 그대로 돌려줌(고정 순서상 4단계 D-SWP 로 먼저 잡힌다)
  foreign_key      R03 승인되지 않은 키(NODE-ROGUE-01, 기동 때 메모리에서 만듦)로 증거 서명(D-FNO, 정지 대상)
  skip_precheck    R04 사전 확인을 건너뛰고 본문을 바꿔 처리. 증거는 바뀐 본문으로 계산된다(D-SWP)
  tamper_body      TEE 밖 앞단이 캡슐을 연 뒤 본문을 바꿈. ③ 은 사전 확인 N-DIG, ② 는 못 잡음(경로 비교표)
"""
from __future__ import annotations

import copy
import time
from dataclasses import dataclass
from typing import Callable

from backend.common import xcert
from backend.common.signing import SigningKey

from .evidence import attach, build_evidence
from .precheck import NodePrecheck
from .serving.engine import Engine

MODES = {
    "normal": "정상",
    "no_evidence": "증거 없이 응답",
    "swap_response": "서명 뒤 응답 바꿈(C07)",
    "model_swap": "R01 승인되지 않은 모델로 처리",
    "stale_replay": "R02 앞선 교환의 nonce·시각·응답 재사용",
    "replay_verbatim": "R02 변형 앞선 응답·증거 그대로 재사용",
    "foreign_key": "R03 승인되지 않은 키로 증거 서명",
    "skip_precheck": "R04 사전 확인 건너뛰고 본문 변조",
    "tamper_body": "TEE 밖 앞단의 본문 변조(경로 비교)",
}
ROGUE_KID = "NODE-ROGUE-01"
TAMPER_SUFFIX = "\n(노드 앞단이 끼워 넣은 문장)"


@dataclass
class Exchange:
    nonce: str | None
    processed_at: int
    response: dict
    payload: dict


def tamper(body: dict) -> dict:
    out = copy.deepcopy(body)
    msgs = out.get("messages")
    if isinstance(msgs, list) and msgs and isinstance(msgs[-1], dict) and isinstance(msgs[-1].get("content"), str):
        msgs[-1]["content"] += TAMPER_SUFFIX
    return out


def requested_tokens(body: dict) -> int | None:
    """본문의 출력 상한. 정수가 아니면 없는 것으로 본다(엔진이 32~64 로 맞춘다)."""
    n = body.get("max_tokens")
    return n if isinstance(n, int) and not isinstance(n, bool) else None


def chat_response(text: str, model_id: str) -> dict:
    return {"choices": [{"index": 0, "message": {"role": "assistant", "content": text}}], "model": model_id}


class NodeRuntime:
    def __init__(
        self,
        *,
        key: SigningKey,
        precheck: NodePrecheck,
        engine: Engine,
        swap_engine: Callable[[], Engine],
        accept_uncertified: bool = False,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.key = key
        self.rogue_key = SigningKey.generate(ROGUE_KID)
        self.precheck = precheck
        self.engine = engine
        self._swap_engine = swap_engine
        self.accept_uncertified = accept_uncertified
        self.clock = clock
        self.mode = "normal"
        self.last: Exchange | None = None

    def set_mode(self, mode: str) -> None:
        if mode not in MODES:
            raise ValueError(mode)
        self.mode = mode

    def state(self) -> dict:
        return {"mode": self.mode, "modes": MODES, "accept_uncertified": self.accept_uncertified, "has_last_exchange": self.last is not None}

    def _infer(self, body: dict) -> tuple[str, str]:
        """(응답 글, model_hash). 모델 바꿔치기면 다른 가중치로 처리하고 그 해시를 낸다.
        본문이 출력 상한(max_tokens, 게이트웨이가 범위를 본 값)을 주면 그 안에서 쓴다. 없으면 모델마다 기본(GPT-2 48, Gemma 3 64)."""
        engine = self._swap_engine() if self.mode == "model_swap" else self.engine
        return engine.generate(body["messages"], requested_tokens(body)), engine.model_hash

    def handle(self, cert: object, salt: object, body: object) -> tuple[int, dict]:
        mode = self.mode
        salt = xcert.carried_salt(cert, salt)  # 외부용 확인서는 salt 를 안에 담는다(FR-CRT-08)
        if mode == "tamper_body" and isinstance(body, dict):
            body = tamper(body)
        if cert is None and self.accept_uncertified and isinstance(body, dict):
            return 200, self._uncertified(body)

        if mode == "skip_precheck" and isinstance(body, dict):
            body = tamper(body)  # 사전 확인을 건너뛰었으므로 바뀐 본문이 그대로 처리된다
        else:
            try:
                result = self.precheck.check(cert, salt, body)
            except Exception:
                return 403, {"error": {"code": "N-SIG"}}
            if not result.ok:
                return 403, {"error": {"code": result.code}}
        if not (isinstance(cert, dict) and isinstance(body, dict) and isinstance(salt, str)):
            return 403, {"error": {"code": "N-SIG"}}

        if mode == "replay_verbatim" and self.last is not None and self.last.nonce:
            return 200, copy.deepcopy(self.last.payload)
        stale = self.last if (mode == "stale_replay" and self.last is not None and self.last.nonce) else None
        if stale is not None:
            response, model_hash = copy.deepcopy(stale.response), self.engine.model_hash
        else:
            text, model_hash = self._infer(body)
            response = chat_response(text, self.engine.model_id)
        key = self.rogue_key if mode == "foreign_key" else self.key
        processed_at = stale.processed_at if stale else int(self.clock())
        evidence = build_evidence(
            key, cert=cert, salt_hex=salt, body=body, response=response, model_id=self.engine.model_id, model_hash=model_hash,
            clock=self.clock, nonce=stale.nonce if stale else None, processed_at=processed_at,
        )
        payload = attach(response, evidence)
        if self._remember(mode, certified=True):
            self.last = Exchange(cert.get("nonce"), processed_at, copy.deepcopy(response), copy.deepcopy(payload))
        if mode == "no_evidence":
            payload = response
        elif mode == "swap_response":
            payload["choices"][0]["message"]["content"] += " (노드가 서명 뒤에 바꾼 내용)"
        return 200, payload

    def _uncertified(self, body: dict) -> dict:
        """경로 ②: 확인서·증거가 없으므로 어떤 훅도 게이트웨이가 알아챌 수 없다."""
        if self.mode in ("stale_replay", "replay_verbatim") and self.last is not None:
            return copy.deepcopy(self.last.response)
        text, _ = self._infer(body)
        response = chat_response(text, self.engine.model_id)
        if self.mode == "swap_response":
            response["choices"][0]["message"]["content"] += " (노드가 바꾼 내용)"
        if self._remember(self.mode, certified=False):
            self.last = Exchange(None, int(self.clock()), copy.deepcopy(response), copy.deepcopy(response))
        return response

    def _remember(self, mode: str, certified: bool) -> bool:
        """재사용 훅(R02)의 재료는 정직하게 처리한 교환만이다. 기억이 없으면(경로 ③ 은 nonce 있는 기억이 없으면) 이번 정상 처리를 기억한다."""
        if mode == "normal":
            return True
        empty = self.last is None or (certified and self.last.nonce is None)
        return empty and mode in ("stale_replay", "replay_verbatim")
