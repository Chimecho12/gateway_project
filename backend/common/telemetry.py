"""텔레메트리 이벤트 v3(DR-SCH-07) 발행과 수신 인증.

core·egress 가 같은 발행기를 쓴다. 받는 쪽은 경계 VM 내부의 pathmon(N2SF_PATHMON_URL)뿐이다.
관제는 판정 경로가 아니므로 받는 쪽이 없거나 느려도 요청 처리를 막지 않는다.
  - 보통 이벤트: emit 는 큐에 넣기만 하고 즉시 돌아온다(전송은 데몬 스레드). 큐가 차거나 전송이 실패하면 버린다.
  - 정지를 일으키는 이벤트(반입 판정의 D-FNO·D-DRF 차단, R2-M2): 큐를 거치지 않고 요청 처리 안에서 짧은 시간 제한과
    재시도로 바로 보낸다. 응답은 이미 차단이므로 닫는 방향이다. 끝내 못 보내면 urgent_failed 로 센다.
  - 버린 이벤트는 사유별로 센다(queue_full, network, rejected, urgent_failed). core·egress healthz 와 관제 화면이 보여 준다.
  - 판정의 정본은 판정 기록(경계 VM 저장소)이고, 이벤트는 관제용 사본이다.
서명: HMAC(출처별 키, "n2sf-event:" + 판(3) + ":" + 전송 시각 + "\\n" + 이벤트 원본 바이트). 전송 시각은 보내기 직전에 정하고
x-n2sf-event-sent-at 헤더로 함께 보낸다. 받는 쪽은 신선도 창을 이벤트 ts 가 아니라 서명에 든 전송 시각으로 판단하므로
큐에서 오래 기다린 이벤트도 버려지지 않는다. 같은 서명은 재전송 장부(backend.common.replay)로 한 번만 받는다.
이벤트에는 원문·식별자 원값을 넣지 않는다. actor_ref 는 B-PTH 경보 묶음용 기관 HMAC 참조값이다. 형식이 틀린 이벤트는 보내지 않는다.
"""
from __future__ import annotations

import hmac
import json
import queue
import threading
import time
from collections import Counter, deque
from typing import Callable

import httpx

from . import http as safe_http
from .canonical import canonical_json, hmac_hex
from .replay import ReplayLedger
from .schema import errors as schema_errors

EVENT_VERSION = "3"
SOURCE_HEADER = "x-n2sf-event-source"
SIGNATURE_HEADER = "x-n2sf-event-signature"
SENT_AT_HEADER = "x-n2sf-event-sent-at"
EVENT_WINDOW = 60  # 전송 시각 신선도 창(초)
MAX_EVENT_AGE = 3600  # 큐에서 기다린 이벤트 ts 의 상한(초)
SUSPEND_CODES = ("D-FNO", "D-DRF")  # 1건이면 목적지 정지(PC02). pathmon 규칙과 같은 집합
URGENT_ATTEMPTS = 3
DROP_REASONS = ("queue_full", "network", "rejected", "urgent_failed")
REJECT_REASONS = ("signature", "format", "source", "stale", "replay")
DEFAULTS = {
    "request_ref": None,
    "terminal_ref": None,
    "actor_ref": None,
    "transport": None,
    "relay_id": None,
    "dest_id": None,
    "key_id": None,
    "key_config_sha256": None,
    "attestation": None,
    "req_bytes_bucket": None,
    "resp_kind": None,
    "latency_ms": 0.0,
    "codes": [],
    "policy_version": None,
}


def suspends(source: str, stage: str, verdict: str, codes: list[str]) -> bool:
    """정지를 일으키는 이벤트인가(core 반입 판정의 D-FNO·D-DRF 차단)."""
    return (source, stage, verdict) == ("core", "import", "block") and any(c in SUSPEND_CODES for c in codes)


def signed_payload(sent_at: str, raw: bytes) -> bytes:
    return b"n2sf-event:" + EVENT_VERSION.encode("ascii") + b":" + sent_at.encode("ascii") + b"\n" + raw


def sign(key: bytes, raw: bytes, sent_at: str) -> str:
    return hmac_hex(key, signed_payload(sent_at, raw))


class EventAuthenticator:
    def __init__(self, keys: dict[str, bytes], ledger: ReplayLedger | None = None, clock: Callable[[], float] = time.time) -> None:
        self._keys = keys
        self._clock = clock
        self._ledger = ledger if ledger is not None else ReplayLedger(clock=clock)
        self.rejected: Counter = Counter()

    def _no(self, reason: str) -> None:
        self.rejected[reason] += 1
        return None

    def verify(self, source: str, signature: str, raw: bytes, sent_at: str = "") -> dict | None:
        key = self._keys.get(source)
        try:
            sent = float(sent_at)
        except ValueError:
            return self._no("format")
        if key is None or len(sent_at) > 20 or not hmac.compare_digest(sign(key, raw, sent_at).encode("ascii"), signature.encode("utf-8")):
            return self._no("signature")
        try:
            event = json.loads(raw)
        except (UnicodeError, ValueError):
            return self._no("format")
        if schema_errors("telemetry_event", event):
            return self._no("format")
        if event["source"] != source:
            return self._no("source")
        now = self._clock()
        if not abs(now - sent) <= EVENT_WINDOW or event["ts"] > now + EVENT_WINDOW or event["ts"] < now - MAX_EVENT_AGE:
            return self._no("stale")
        if not self._ledger.consume(signature, at=sent, expires_at=sent + 2 * EVENT_WINDOW):
            return self._no("replay")
        return event

    def stats(self) -> dict:
        return {"rejected_by_reason": {r: self.rejected.get(r, 0) for r in REJECT_REASONS}, "ledger": self._ledger.stats()}


class TelemetryEmitter:
    def __init__(self, url: str | None, source: str, *, key: bytes | None = None, timeout: float = 0.5, max_queue: int = 1000, keep: int = 500,
                 clock: Callable[[], float] = time.time) -> None:
        self.url = (url or "").rstrip("/") or None
        if self.url and (key is None or len(key) < 32):
            raise ValueError("텔레메트리 발행 키가 필요하다")
        self._key = key
        self.source = source
        self.timeout = timeout
        self._clock = clock
        self.recent: deque[dict] = deque(maxlen=keep)
        self.dropped_by: Counter = Counter()
        self.urgent_sent = 0
        self.invalid = 0
        self._queue: queue.Queue[dict] = queue.Queue(maxsize=max_queue)
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    @property
    def dropped(self) -> int:
        return sum(self.dropped_by.values())

    def _drop(self, reason: str) -> None:
        with self._lock:
            self.dropped_by[reason] += 1

    def emit(self, stage: str, verdict: str, **fields) -> dict | None:
        event = {"event_version": EVENT_VERSION, "ts": round(self._clock(), 3), "source": self.source, "stage": stage, "verdict": verdict, **DEFAULTS}
        event.update({k: v for k, v in fields.items() if k in DEFAULTS})
        event["latency_ms"] = round(float(event["latency_ms"]), 3)
        if schema_errors("telemetry_event", event):
            self.invalid += 1
            return None
        self.recent.append(event)
        if self.url is None:
            return event
        if suspends(self.source, stage, verdict, event["codes"]):
            self._send_urgent(event)
            return event
        self._ensure_worker()
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            self._drop("queue_full")
        return event

    def _post(self, client: httpx.Client, event: dict) -> str | None:
        """한 번 보낸다. 성공이면 None, 실패면 사유(network | rejected)."""
        assert self._key is not None
        raw = canonical_json(event)
        sent_at = f"{self._clock():.3f}"
        headers = {"content-type": "application/json", SOURCE_HEADER: self.source, SENT_AT_HEADER: sent_at, SIGNATURE_HEADER: sign(self._key, raw, sent_at)}
        try:
            r = safe_http.request(client, "POST", f"{self.url}/v1/events", content=raw, headers=headers, max_bytes=4096)
        except (httpx.HTTPError, safe_http.UnsafeResponse):
            return "network"
        return None if 200 <= r.status_code < 300 else "rejected"

    def _send_urgent(self, event: dict) -> None:
        with httpx.Client(timeout=self.timeout) as client:
            for attempt in range(URGENT_ATTEMPTS):
                if self._post(client, event) is None:
                    with self._lock:
                        self.urgent_sent += 1
                    return
                time.sleep(0.05 * (attempt + 1))
        self._drop("urgent_failed")

    def _ensure_worker(self) -> None:
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._run, name=f"telemetry-{self.source}", daemon=True)
                self._thread.start()

    def _run(self) -> None:
        with httpx.Client(timeout=self.timeout) as client:
            while True:
                event = self._queue.get()
                reason = self._post(client, event)
                if reason is not None:
                    self._drop(reason)

    def stats(self) -> dict:
        return {"url_set": self.url is not None, "queued": self._queue.qsize(), "dropped": self.dropped,
                "dropped_by_reason": {r: self.dropped_by.get(r, 0) for r in DROP_REASONS}, "urgent_sent": self.urgent_sent,
                "invalid": self.invalid, "recent": len(self.recent)}
