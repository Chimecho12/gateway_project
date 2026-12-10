"""단말 상태 단계(FR-GW-05 2단계, PostureGate, FR-ICN-01·03, NFR-AVL-04).

core 는 요청마다 제어 쪽 단말 상태 등록부(에이전트 수신이 쓰고 control 이 보이는 폴더)를 다시 읽어 요청 시점 상태를 정한다.
판단은 backend.common.terminal_state.evaluate 하나로 한다(허용·미확인·시한 초과·격리). 허용이 아니면 서명 정책
terminals.enforce(기본 켬, 결정 6)일 때 파이프라인이 B-DEV 로 막는다. 단계를 건너뛰는 설정은 없다.
요청 시점 상태 값의 해시(device_posture_hash)를 내부 확인서에 넣는다(FR-ICN-03, 외부용 확인서에는 넣지 않음).
서명 단말 정책(FR-OPS-05, backend.common.terminal_policy)을 함께 읽는다: 격리·인증서 폐기 항목은 보고와 상관없이 isolated 이고
강제 설정과 상관없이 B-DEV 다. 인증서 폐기·세션 종료(control 의 entry)는 파이프라인 1단계(인증)가 B-AUT 로 막는다.
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Callable, Protocol

from backend.common.canonical import hash_obj
from backend.common.terminal_policy import TerminalPolicyWatcher
from backend.common.terminal_state import POSTURE_VERSION, RegistryFolder, TerminalSettings, evaluate

UNKNOWN = "unknown"
ALLOWED = "allowed"


class PostureSource(Protocol):
    def state(self, terminal_ref: str, settings: TerminalSettings, cert_sha256: str | None) -> dict: ...

    def control(self, terminal_ref: str | None) -> dict | None: ...


class UnknownPosture:
    """등록부가 없는 구성: 모든 단말이 '미확인(보고 없음)'이다. 강제 판이면 B-DEV 로 막힌다(실패 시 닫힘)."""

    def state(self, terminal_ref: str, settings: TerminalSettings, cert_sha256: str | None) -> dict:
        return evaluate(None, settings, time.time(), cert_sha256)

    def control(self, terminal_ref: str | None) -> dict | None:
        return None


class RegistryPosture:
    """단말 상태 등록부 폴더를 요청마다 읽는다. 읽기·형식 오류는 미확인(registry_error)."""

    def __init__(self, folder: Path | None, clock: Callable[[], float] = time.time,
                 terminal_policy: TerminalPolicyWatcher | None = None) -> None:
        self.registry = RegistryFolder(folder)
        self.clock = clock
        self.terminal_policy = terminal_policy

    def control(self, terminal_ref: str | None) -> dict | None:
        """서명 단말 정책의 그 단말 항목(없으면 None). 정책 파일이 틀리면 감시자가 이전 정책을 유지한다."""
        if self.terminal_policy is None or not terminal_ref:
            return None
        return self.terminal_policy.current().entry(terminal_ref)

    def state(self, terminal_ref: str, settings: TerminalSettings, cert_sha256: str | None) -> dict:
        entry = self.control(terminal_ref)
        try:
            record = self.registry.read(terminal_ref)
        except (OSError, ValueError):
            posture = evaluate(None, settings, self.clock(), cert_sha256, entry)
            return posture if posture["state"] == "isolated" else {**posture, "reason": "registry_error"}
        return evaluate(record, settings, self.clock(), cert_sha256, entry)


class StaticPosture:
    """시험용: 늘 같은 상태(기본 허용). 실제 서비스 조립(lab.services.runtime)은 쓰지 않는다."""

    def __init__(self, state: str = ALLOWED, reason: str = "static") -> None:
        self._state, self._reason = state, reason

    def state(self, terminal_ref: str, settings: TerminalSettings, cert_sha256: str | None) -> dict:
        return {"posture_version": POSTURE_VERSION, "state": self._state, "reason": self._reason, "reported_at": None,
                "report_sha256": None, "rules_sha256": None, "profile_id": None, "self_check": None}

    def control(self, terminal_ref: str | None) -> dict | None:
        return None


def posture_hash(state: dict) -> str:
    return hash_obj(state)
