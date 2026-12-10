"""모의 단말 에이전트(UEM 모사, FR-LAB-02·FR-ICN-02) 실행과 조작.

  python -m lab.agent run                                  보고 루프(주기는 profile.json 의 report_interval_seconds)
  python -m lab.agent ctl mode normal|stopped|tamper [--wait] [--timeout 30]
  python -m lab.agent status                               마지막 상태(모드, 마지막 보고 번호·시각·오류) 한 줄
  python -m lab.agent check [--max-age 30]                 기동 확인(compose healthcheck): 최근 보고 성공이 있으면 0(stopped 모드도 0)
  python -m lab.agent surface                              업무망 에이전트 수신에 관리 경로가 없는지(단말 인증서로 시도, 모두 404·405 면 0)

상태 폴더(N2SF_STATE, 읽기 전용): tls/(ca.pem, device.pem, device.key = 그 단말의 인증서), profile.json(기준 방화벽 프로필).
쓰기 폴더(N2SF_AGENT_RUNTIME): mode.json(조작), status.json(에이전트가 씀). 보고 주소는 N2SF_AGENT_URL(업무망 /agent/* 수신).
모드
  normal   기준 프로필 규칙을 적용된 규칙으로 보고(core 판단 허용)
  stopped  보고를 멈춘다(heartbeat 끊김 → 시한이 지나면 core 가 stale 로 보고 B-DEV, NFR-AVL-04)
  tamper   적용된 규칙에 허용 규칙 한 줄이 더해진 상태를 보고(규칙 해시 불일치·자체 점검 NONCOMPLIANT → B-DEV, FR-ICN-02 E02)
모드를 바꾸면 바로 보고한다. --wait 는 에이전트가 새 모드를 반영(normal·tamper 는 보고 성공까지)할 때까지 기다린다.
출력·상태 파일에는 단말 ID·규칙 원문·인증서가 없다.
"""
from __future__ import annotations

import argparse
import json
import secrets
import sys
import time
from pathlib import Path

from backend.common import http as safe_http
from backend.common.filelock import atomic_write
from backend.common.tls import CA_FILE, DEVICE_CERT, DEVICE_KEY, client_context
from lab import config
from lab.agent.collector import build_report

MODES = ("normal", "stopped", "tamper")
TAMPER_RULE = "add rule inet n2sf_term output accept"
MODE_FILE, STATUS_FILE, PROFILE_FILE = "mode.json", "status.json", "profile.json"
TICK = 0.5


def _read(path: Path) -> dict | None:
    for attempt in range(5):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            return doc if isinstance(doc, dict) else None
        except FileNotFoundError:
            return None
        except PermissionError:  # Windows: 다른 프로세스가 바꿔 넣는 순간
            time.sleep(0.02 * (attempt + 1))
        except ValueError:
            return None
    return None


def _write(path: Path, doc: dict) -> bool:
    for attempt in range(5):
        try:
            atomic_write(path, json.dumps(doc, ensure_ascii=False, sort_keys=True).encode("utf-8"))
            return True
        except PermissionError:
            time.sleep(0.02 * (attempt + 1))
    return False


class Agent:
    def __init__(self, state: Path, runtime: Path, url: str) -> None:
        self.profile = json.loads((state / PROFILE_FILE).read_text(encoding="utf-8"))
        self.interval = max(1, int(self.profile.get("report_interval_seconds", 10)))
        tls = state / "tls"
        self.context = client_context(tls / CA_FILE, tls / DEVICE_CERT, tls / DEVICE_KEY)
        self.runtime = runtime
        self.url = url.rstrip("/") + "/agent/report"
        self.seq = 0

    def applied_rules(self, mode: str) -> list[str]:
        rules = list(self.profile["rules"])
        return rules + [TAMPER_RULE] if mode == "tamper" else rules

    def report(self, mode: str) -> tuple[bool, str | None]:
        self.seq += 1
        body = build_report(self.seq, self.profile, self.applied_rules(mode), mode)
        try:
            r = safe_http.call("POST", self.url, json=body, tls=self.context, timeout=5.0)
            if r.status_code == 200 and r.json().get("ok") is True:
                return True, None
            return False, f"http {r.status_code}"
        except safe_http.ERRORS as exc:
            return False, type(exc).__name__

    def loop(self) -> None:
        self.runtime.mkdir(parents=True, exist_ok=True)
        status: dict = {"mode": None, "nonce": None, "acked_nonce": None, "last_seq": 0, "last_ok_at": None, "last_error": None}
        seen: dict | None = None
        next_at = 0.0
        print(f"모의 에이전트 시작: 보고 주기 {self.interval}초, 수신 {self.url.split('/agent/')[0]}", flush=True)
        while True:
            doc = _read(self.runtime / MODE_FILE) or {"mode": "normal", "nonce": None}
            mode = doc.get("mode") if doc.get("mode") in MODES else "normal"
            changed = doc != seen
            seen = doc
            now = time.monotonic()
            if changed:
                status.update(mode=mode, nonce=doc.get("nonce"))
                print(f"모드 {mode}", flush=True)
            if mode == "stopped":
                status["acked_nonce"] = doc.get("nonce")
            elif changed or now >= next_at:
                ok, error = self.report(mode)
                next_at = now + (self.interval if ok else 1.0)
                status.update(last_seq=self.seq, last_error=error)
                if ok:
                    status.update(last_ok_at=round(time.time(), 3), acked_nonce=doc.get("nonce"))
                elif error != status.get("printed_error"):
                    print(f"보고 실패: {error}", flush=True)
                status["printed_error"] = error
            _write(self.runtime / STATUS_FILE, status)
            time.sleep(TICK)


def set_mode(runtime: Path, mode: str, wait: bool, timeout: float) -> int:
    nonce = secrets.token_hex(8)
    runtime.mkdir(parents=True, exist_ok=True)
    if not _write(runtime / MODE_FILE, {"mode": mode, "nonce": nonce, "at": round(time.time(), 3)}):
        print("모드 파일을 쓰지 못했다")
        return 1
    if not wait:
        print(f"에이전트 모드 {mode} 요청")
        return 0
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        status = _read(runtime / STATUS_FILE) or {}
        if status.get("acked_nonce") == nonce:
            print(f"에이전트 모드 {mode} 반영(마지막 보고 번호 {status.get('last_seq')})")
            return 0
        time.sleep(0.25)
    status = _read(runtime / STATUS_FILE) or {}
    print(f"에이전트 모드 {mode} 반영 확인 실패({timeout:.0f}초): 마지막 오류 {status.get('last_error')}")
    return 1


# 관리망 control 에만 있어야 하는 경로(조회·쓰기). 업무망 에이전트 수신(/agent/* 만)에서는 모두 없어야 한다
ADMIN_PATHS = (("GET", "/v1/terminals"), ("GET", "/admin/terminals"), ("GET", "/v1/verdicts"), ("GET", "/admin/audit"),
               ("POST", "/admin/policy/drafts"), ("POST", "/v1/resume"), ("GET", "/ui/admin/"))


def surface(state: Path, url: str) -> int:
    folder = state / "tls"
    tls = client_context(folder / CA_FILE, folder / DEVICE_CERT, folder / DEVICE_KEY)
    codes = []
    for method, path in ADMIN_PATHS:
        try:
            r = safe_http.call(method, url.rstrip("/") + path, json={} if method == "POST" else None, tls=tls, timeout=config.HTTP_TIMEOUT)
            codes.append(r.status_code)
        except Exception as exc:  # noqa: BLE001 - 연결 실패는 '확인 못 함'으로 실패 처리
            print(f"에이전트 수신 연결 실패: {type(exc).__name__}")
            return 1
    hidden = all(c in (404, 405) for c in codes)
    print(f"업무망 에이전트 수신 관리 경로 {len(codes)}개: {'모두 없음' if hidden else '열려 있음'} ({','.join(map(str, codes))})")
    return 0 if hidden else 1


def main() -> None:
    ap = argparse.ArgumentParser(prog="python -m lab.agent")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run")
    ctl = sub.add_parser("ctl")
    ctl.add_argument("what", choices=["mode"])
    ctl.add_argument("mode", choices=MODES)
    ctl.add_argument("--wait", action="store_true")
    ctl.add_argument("--timeout", type=float, default=30.0)
    sub.add_parser("status")
    chk = sub.add_parser("check")
    chk.add_argument("--max-age", type=float, default=30.0)
    sub.add_parser("surface")
    a = ap.parse_args()
    runtime = Path(config.AGENT_RUNTIME)
    if a.cmd == "run":
        Agent(config.STATE_DIR, runtime, config.AGENT_URL).loop()
    elif a.cmd == "ctl":
        sys.exit(set_mode(runtime, a.mode, a.wait, a.timeout))
    elif a.cmd == "surface":
        sys.exit(surface(config.STATE_DIR, config.AGENT_URL))
    elif a.cmd == "check":
        status = _read(runtime / STATUS_FILE) or {}
        fresh = status.get("last_ok_at") is not None and time.time() - float(status["last_ok_at"]) <= a.max_age
        sys.exit(0 if status.get("mode") == "stopped" or fresh else 1)
    else:
        status = _read(runtime / STATUS_FILE)
        print(json.dumps({k: v for k, v in (status or {}).items() if k != "printed_error"}, ensure_ascii=False))
        sys.exit(0 if status else 1)


if __name__ == "__main__":
    main()
