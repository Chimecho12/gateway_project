"""시험 관측 기록(FR-PTH-10 수집 쪽, IF-NET-07).

relay·node 가 '자기가 본 것'을 같은 형식으로 각자의 기록 파일(JSONL)에 남긴다. 운영 데이터가 아니라
실험자 전용 자료이며, 호스트 수집기(lab/tools/collect_observations.py)가 읽어 관리망의 control 에 올린다.
경계 VM 과 외부 VM 사이에 새 경로를 만들지 않는다.

기록 v2(한 줄에 하나)
  obs_version "2", ts, observer(relay|node), observer_id, endpoint, path(ohttp|plain),
  src_addr(출발 주소), content_type, bytes, body_sha256, plaintext_visible,
  inst_fields_present, inst_fields(기관 식별 필드의 '이름', 관측 기준 2판),
  inst_fields_prev(같은 요청을 관측 기준 1판으로 센 이름, 비교용)
본문·필드 값은 남기지 않는다(해시와 이름만).

기관 식별 필드(관측 기준 2판, docs/observation/criteria.md)
  부록 9 조건 C3 목록(API 키, 쿠키, 기관 서명·기관 키 ID, 세션 연쇄, 기관별 버전 값)과 FR-CRT-04 목록
  (기관 키 ID, session_key, prev_cert_hash, policy_version, registry_snapshot, catalog_hash, 단말 ID)에
  단말·사용자·요청 참조값을 더한 것이다. 모든 기관이 같은 값을 쓰는 공용 경계 키 ID(boundary_kid)와
  확인서 운반 헤더 자체(n2sf-certificate, FR-CRT-08 이 정한 운반 수단)는 세지 않는다. 확인서 안의 값은 필드마다 센다.
관측 기준 1판(2026-12-04, inst_fields_prev): 확인서의 서명 키 ID(1판 측정의 BOUNDARY-01 자리, v2 에서는 boundary_kid),
  세션 연쇄·참조값·판 번호, 캡슐 안 헤더 authorization·cookie·x-api-key·n2sf-certificate·n2sf-salt 를 셌다.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from collections import deque
from pathlib import Path

OBS_VERSION = "2"
BANNER = "실제 운영에서는 볼 수 없음"

# 관측 기준 2판: 캡슐 안 확인서의 기관 식별 필드(C3: 기관 서명·기관 키 ID, 세션 연쇄, 기관별 버전 값,
# FR-CRT-04: 단말 ID 등, 단말·사용자·요청 참조값)
CERT_FIELDS = (
    ("sig", "key_id"),
    ("key_id",),
    ("user_ref",),
    ("user_id",),
    ("terminal_ref",),
    ("terminal_id",),
    ("request_ref",),
    ("request_id",),
    ("session", "session_key"),
    ("session", "prev_cert_hash"),
    ("session_key",),
    ("prev_cert_hash",),
    ("policy_version",),
    ("scope_version",),
    ("registry_snapshot",),
    ("catalog_hash",),
    ("device_posture_hash",),
)
# 관측 기준 2판: 캡슐 안 요청 헤더 중 기관 식별 정보(C3 의 API 키·쿠키, RFC 9458 6.1절)
HEADER_FIELDS = ("authorization", "cookie", "x-api-key")

# 관측 기준 1판(비교용, 바꾸지 않는다). 서명 키 ID 는 sig.key_id 와 v2 의 boundary_kid 를 모두 센다.
CERT_FIELDS_PREV = (
    ("sig", "key_id"),
    ("boundary_kid",),
    ("user_ref",),
    ("terminal_ref",),
    ("request_ref",),
    ("session", "session_key"),
    ("session", "prev_cert_hash"),
    ("policy_version",),
    ("scope_version",),
    ("registry_snapshot",),
    ("catalog_hash",),
    ("device_posture_hash",),
)
HEADER_FIELDS_PREV = ("authorization", "cookie", "x-api-key", "n2sf-certificate", "n2sf-salt")


def _fields(cert: object, headers, cert_fields, header_fields) -> list[str]:
    found: list[str] = []
    if isinstance(cert, dict):
        for path in cert_fields:
            node: object = cert
            for part in path:
                node = node.get(part) if isinstance(node, dict) else None
            if node not in (None, "", []):
                found.append("certificate." + ".".join(path))
    lowered = {h.lower() for h in headers}
    found += [f"header.{h}" for h in header_fields if h in lowered]
    return found


def inst_fields(cert: object, headers: list[str] | tuple[str, ...] = ()) -> list[str]:
    """관측 기준 2판의 기관 식별 필드 이름."""
    return _fields(cert, headers, CERT_FIELDS, HEADER_FIELDS)


def inst_fields_prev(cert: object, headers: list[str] | tuple[str, ...] = ()) -> list[str]:
    """같은 요청을 관측 기준 1판으로 센 이름(이전 기준 열)."""
    return _fields(cert, headers, CERT_FIELDS_PREV, HEADER_FIELDS_PREV)


def record(
    *,
    observer: str,
    observer_id: str,
    endpoint: str,
    path: str,
    src_addr: str | None,
    content_type: str | None,
    data: bytes,
    plaintext_visible: bool,
    fields: list[str],
    fields_prev: list[str] | None = None,
    clock=time.time,
) -> dict:
    return {
        "obs_version": OBS_VERSION,
        "ts": round(clock(), 3),
        "observer": observer,
        "observer_id": observer_id,
        "endpoint": endpoint,
        "path": path,
        "src_addr": src_addr,
        "content_type": content_type,
        "bytes": len(data),
        "body_sha256": hashlib.sha256(data).hexdigest(),
        "plaintext_visible": plaintext_visible,
        "inst_fields_present": bool(fields),
        "inst_fields": list(fields),
        "inst_fields_prev": list(fields if fields_prev is None else fields_prev),
    }


class ObservationLog:
    """추가만 하는 JSONL 기록. path 가 없으면 메모리에만 둔다."""

    def __init__(self, path: Path | None, keep: int = 200) -> None:
        self.path = path
        self.recent: deque[dict] = deque(maxlen=keep)
        self._lock = threading.Lock()
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)

    def append(self, rec: dict) -> None:
        line = json.dumps(rec, ensure_ascii=False, separators=(",", ":"))
        with self._lock:
            self.recent.append(rec)
            if self.path is not None:
                with self.path.open("a", encoding="utf-8", newline="\n") as f:
                    f.write(line + "\n")


def read_records(path: Path, offset: int = 0) -> tuple[list[dict], int]:
    """offset(바이트) 뒤의 완결된 줄만 읽는다. (기록들, 다음 offset)."""
    if not path.exists():
        return [], offset
    with path.open("rb") as f:
        f.seek(offset)
        data = f.read()
    end = data.rfind(b"\n") + 1
    out = []
    for line in data[:end].splitlines():
        if line.strip():
            out.append(json.loads(line.decode("utf-8")))
    return out, offset + end
