"""응답 반입 판정(ImportJudge, FR-VER-02·05·06·07).

노드 처리 증거 v1(DR-SCH-05)을 보낸 확인서·본문과 맞대어 본다. 순서를 지키고 처음 실패한 단계의 코드만 남긴다.
실패하면 응답을 업무망으로 넘기지 않는다.
  1 증거 존재·형식                         D-EVI
  2 서명 키가 목적지 승인 목록에 있고 그 키로 검증됨  D-FNO
  3 모델 해시가 승인 모델 목록에 있음          D-DRF
  4 xcert_hash·request_digest 가 보낸 것과 같고,  D-SWP
    보낸 외부용 확인서의 cert_commitment 를 보관한 c_salt·내부 확인서로 다시 계산해 같음(FR-CRT-05)
  5 nonce 일치·미사용, 처리 시각이 확인서 시한 안  D-RPL
  6 response_digest 가 받은 응답과 같음        D-EVI(부록 6: 폐기된 D-RSP 는 D-EVI 로 대체)

SentContext 는 목적지에 넘긴 확인서에서 결속 필드를 읽는다. 외부용 확인서라면 4단계에서 커밋먼트도 대조한다.
디렉터리 저장소는 봉인한 내부 확인서와 열기 재료를 다시 읽고, 메모리 저장소는 복사본을 쓴다.
열기 재료가 없거나 내부 확인서의 nonce·본문 결속·목적지와 다르면 D-SWP 다.
열기는 송신과 반입 사이 보관소 훼손·누락을 확인하고, 노드 응답 변조는 확인서 해시·결속·응답 해시로 확인한다.
c_salt 는 판정 기록에 남기지 않는다.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable

from backend.common import xcert
from backend.common.binding import EVIDENCE_FIELD, certificate_hash, response_digest
from backend.common.canonical import hash_obj
from backend.common.policy import Destination
from backend.common.replay import ReplayLedger
from backend.common.schema import errors as schema_errors
from backend.common.signing import KeyRing, verify_detached

STEPS = {
    1: ("D-EVI", "처리 증거 없음 또는 형식 오류"),
    2: ("D-FNO", "승인 목록 밖 키 또는 서명 불일치"),
    3: ("D-DRF", "승인 목록 밖 모델 해시"),
    4: ("D-SWP", "보낸 확인서·본문과 묶이지 않음"),
    5: ("D-RPL", "nonce 불일치·재사용 또는 시한 밖 처리"),
    6: ("D-EVI", "서명된 응답과 받은 응답이 다름"),
}


@dataclass(frozen=True)
class SentContext:
    """반입 판정이 대조할 노드 전달용 확인서의 결속 정보."""

    xcert_hash: str
    body_digest: str
    nonce: str
    issued_at: int
    expires_at: int
    dest_id: str
    cert_commitment: str | None = None  # 보낸 확인서가 외부용 확인서일 때만
    internal_dest_id: str | None = None  # 내부 확인서의 목적지(기관 안 이름). 외부용 확인서 dest_id(공용 식별자)와 다를 수 있다
    c_salt_hex: str | None = field(default=None, repr=False)
    internal_cert: dict | None = field(default=None, repr=False)
    read_opening: Callable[[], tuple[dict | None, str | None]] | None = field(default=None, repr=False)
    expected_model: str | None = None

    @classmethod
    def from_certificate(cls, cert: dict, *, internal_cert: dict | None = None, c_salt_hex: str | None = None,
                         read_opening: Callable[[], tuple[dict | None, str | None]] | None = None,
                         internal_dest_id: str | None = None, expected_model: str | None = None) -> "SentContext":
        """cert 는 노드 전달용 확인서다. 열기 재료는 기관 보관소에서 읽는다. internal_dest_id 는 정책 목적지 이름(dest_id)이고
        외부용 확인서의 dest_id(공용 식별자)가 그와 다를 때 열린 내부 확인서의 dest_id 와 맞춰 볼 값이다."""
        return cls(certificate_hash(cert), cert["body_digest"], cert["nonce"], int(cert["issued_at"]), int(cert["expires_at"]), cert["dest_id"],
                   cert.get("cert_commitment") if xcert.is_xcert(cert) else None,
                   internal_dest_id, c_salt_hex, internal_cert, read_opening, expected_model)

    def commitment_opens(self) -> bool:
        """커밋먼트 열기(FR-CRT-05). 외부용 확인서가 아니면(내부 노드·현행 확인서) 열 것이 없다."""
        if self.cert_commitment is None:
            return True
        cert, c_salt = self.read_opening() if self.read_opening is not None else (self.internal_cert, self.c_salt_hex)
        if c_salt is None or not isinstance(cert, dict):
            return False
        try:
            opened = xcert.commitment(c_salt, cert)
        except (ValueError, TypeError):
            return False
        return (opened == self.cert_commitment and xcert.nonce_matches(cert.get("nonce"), self.nonce)
                and cert.get("body_digest") == self.body_digest and cert.get("dest_id") == (self.internal_dest_id or self.dest_id))


class NonceLedger:
    """반입 쪽 nonce 사용 기록. 시한이 지난 번호는 어차피 5단계 시한 검사로 거부되므로 지운다.

    공용 재전송 장부(backend.common.replay)를 쓴다. 서비스는 쓰기 폴더(N2SF_RUNTIME_DIR)의 파일 장부를 주어
    재시작에도 같은 nonce 를 다시 받지 않는다(R2-L1). 파일이 없으면 재시작 울타리로 기동 전에 발급한 확인서의
    nonce 를 받지 않는다. 장부를 주지 않으면 메모리 장부다(시험)."""

    def __init__(self, clock: Callable[[], float] = time.time, ledger: ReplayLedger | None = None) -> None:
        self._clock = clock
        self._ledger = ledger if ledger is not None else ReplayLedger(clock=clock)

    def consume(self, nonce: str, deadline: int, issued_at: float | None = None) -> bool:
        return self._ledger.consume(nonce, at=self._clock() if issued_at is None else issued_at, expires_at=deadline)

    def stats(self) -> dict:
        return self._ledger.stats()


@dataclass
class ImportResult:
    ok: bool
    code: str | None
    step: int
    detail: str
    latency_ms: float
    evidence_hash: str | None = None
    model_id: str | None = None
    node_kid: str | None = None
    model_hash: str | None = None  # 사후 표본 감사가 등록 항목을 찾는 값(record 에는 넣지 않는다: 판정 기록 형식 그대로)

    def record(self) -> dict:
        return {"ok": self.ok, "code": self.code, "step": self.step, "detail": self.detail, "latency_ms": round(self.latency_ms, 3), "node_kid": self.node_kid, "model_id": self.model_id}


@dataclass
class ImportJudge:
    node_keys: KeyRing
    nonces: NonceLedger = field(default_factory=NonceLedger)
    clock: Callable[[], float] = time.time
    skew_seconds: int = 5

    def judge(self, sent: SentContext, destination: Destination, payload: object) -> ImportResult:
        started = time.perf_counter()
        step, evidence = self._check(sent, destination, payload)
        elapsed = (time.perf_counter() - started) * 1000
        ev_hash = hash_obj(evidence) if isinstance(evidence, dict) else None
        meta = ({"model_id": evidence.get("model_id"), "node_kid": evidence.get("node_kid"), "model_hash": evidence.get("model_hash")}
                if isinstance(evidence, dict) and step != 1 else {})
        if step == 0:
            return ImportResult(True, None, 0, "일치", elapsed, ev_hash, **meta)
        code, detail = STEPS[step]
        return ImportResult(False, code, step, detail, elapsed, ev_hash, **meta)

    def _check(self, sent: SentContext, destination: Destination, payload: object) -> tuple[int, object]:
        evidence = payload.get(EVIDENCE_FIELD) if isinstance(payload, dict) else None
        # 1 존재·형식
        if not isinstance(evidence, dict) or schema_errors("node_evidence", evidence):
            return 1, evidence
        # 2 승인 키와 서명
        kid = evidence["node_kid"]
        key = self.node_keys.get(kid)
        if not destination.node_ok(kid) or key is None or not verify_detached(key, evidence):
            return 2, evidence
        # 3 승인 모델
        if (not destination.model_ok(evidence["model_id"], evidence["model_hash"])
                or (sent.expected_model is not None and sent.expected_model != evidence["model_id"])):
            return 3, evidence
        # 4 보낸 확인서·본문과 묶임, 커밋먼트를 열어 내부 확인서와 대조
        if evidence["xcert_hash"] != sent.xcert_hash or evidence["request_digest"] != sent.body_digest or not sent.commitment_opens():
            return 4, evidence
        # 5 nonce·시한
        processed = int(evidence["processed_at"])
        in_window = sent.issued_at - self.skew_seconds <= processed <= sent.expires_at + self.skew_seconds
        if evidence["nonce"] != sent.nonce or not in_window or not self.nonces.consume(evidence["nonce"], sent.expires_at + self.skew_seconds, sent.issued_at):
            return 5, evidence
        # 6 응답 해시
        if response_digest(payload) != evidence["response_digest"]:  # type: ignore[arg-type]
            return 6, evidence
        return 0, evidence
