"""모의 단말 에이전트(UEM 모사, FR-LAB-02·FR-ICN-02, FR-OPS-05 단말 제어 pull) 실행과 조작.

  python -m lab.agent run                                  보고·정책 pull 루프(주기는 profile.json 의 report_interval_seconds)
  python -m lab.agent ctl mode normal|stopped|tamper [--wait] [--timeout 30]
  python -m lab.agent ctl resync [--wait]                  적용기에 규칙 다시 걸기 요청(변조 뒤 복구, E02)
  python -m lab.agent status                               마지막 상태(모드, 보고 번호·시각·오류, 정책 발행 번호, 프로필, 공지) 한 줄
  python -m lab.agent wait --profile base|isolate [--issue N] [--timeout 60]
                                                           정책 발행 번호 N 이상을 받아 그 프로필을 적용(적용기 확인)하고 보고까지 했는지
  python -m lab.agent check [--max-age 30]                 기동 확인(compose healthcheck): 최근 보고 성공(적용기를 쓰면 규칙 적용 확인까지)이 있으면 0(stopped 모드도 0)
  python -m lab.agent surface                              업무망 에이전트 수신에 관리 경로가 없는지(단말 인증서로 시도, 모두 404·405 면 0)

상태 폴더(N2SF_STATE, 읽기 전용): tls/(ca.pem, device.pem, device.key = 그 단말의 인증서), profile.json(기준 방화벽 프로필 템플릿),
isolate.json(격리 프로필 템플릿), rings/policy.json(단말 정책 서명 확인 공개키, 관리 PC 정책 서명 열쇠의 공개 부분).
쓰기 폴더(N2SF_AGENT_RUNTIME): mode.json·resync.json(조작), status.json, fw_request.json(적용기에 줄 프로필 이름),
terminal_policy.json(받아 들인 서명 단말 정책, 재기동 뒤 낮은 번호 거부의 기준).
적용기 상태(N2SF_AGENT_FW_DIR, 읽기 전용): fw_status.json(lab.agent.applier 가 씀). 비우면 적용기 없이 모의(enforcer sim).

단말 정책 pull(UC-07 6단계, IF-API-02 GET /agent/policy): 보고 주기마다 가져와 서명(rings/policy.json)·용도·형식·승인서 결속·발행 번호
(받은 번호보다 낮으면 거부)·유효기간(지난 정책 거부)을 확인한 뒤 받는다. 자기 항목(수신이 알려 준 terminal_ref)이 격리이거나 인증서
폐기면 격리 프로필, 아니면 기준 프로필을 적용기에 요청한다. 목록 갱신(refresh)·ctl resync 는 적용기에 다시 걸기를 요청한다.
에이전트는 권한이 없다(규칙은 NET_ADMIN 을 가진 적용기만 건다). 보고하는 규칙 해시는 적용기가 "그 프로필을 걸었고 그 뒤 바뀌지
않았다"고 확인한 경우에만 템플릿 해시이고, 변조(drift)·적용 대기·적용기 없음이면 다른 값(core 가 rules_mismatch 로 B-DEV)이다.
모드
  normal   적용된 규칙을 그대로 보고
  stopped  보고·pull 을 멈춘다(heartbeat 끊김 → 시한이 지나면 core 가 stale 로 보고 B-DEV, NFR-AVL-04, E03)
  tamper   적용된 규칙에 허용 규칙 한 줄이 더해진 상태를 보고(규칙 해시 불일치·자체 점검 NONCOMPLIANT → B-DEV, FR-ICN-02)
모드를 바꾸면 바로 보고한다. --wait 는 에이전트가 새 모드를 반영(normal·tamper 는 보고 성공까지)할 때까지 기다린다.
출력·상태 파일에는 단말 ID·규칙 원문·인증서가 없다(terminal_ref 앞 12자만).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import sys
import time
from pathlib import Path

from backend.common import http as safe_http
from backend.common import terminal_policy as tp
from backend.common.filelock import atomic_write
from backend.common.signing import KeyRing, VerifyKey
from backend.common.terminal_state import rules_digest
from backend.common.tls import CA_FILE, DEVICE_CERT, DEVICE_KEY, client_context
from lab import config
from lab.agent.applier import REQUEST_FILE as FW_REQUEST, STATUS_FILE as FW_STATUS
from lab.agent.collector import build_report

MODES = ("normal", "stopped", "tamper")
TAMPER_RULE = "add rule inet n2sf_term output accept"
DRIFT_RULE = "# n2sf drift"  # 적용기가 변조를 본 상태(규칙 해시가 템플릿과 달라진다)
PENDING_RULE = "# n2sf pending"  # 적용기가 아직 그 프로필을 걸지 않았거나 상태를 알 수 없음
MODE_FILE, STATUS_FILE, PROFILE_FILE, ISOLATE_FILE = "mode.json", "status.json", "profile.json", "isolate.json"
RESYNC_FILE, POLICY_FILE, RING_FILE = "resync.json", tp.POLICY_FILE, "policy.json"
TICK = 0.5
FW_FRESH_SECONDS = 20.0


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


def _ring(path: Path) -> KeyRing | None:
    """검증 공개키 묶음(lab.store 형식: 레코드 목록). 없거나 형식이 틀리면 None(정책을 받지 않는다)."""
    try:
        records = json.loads(path.read_text(encoding="utf-8"))
        return KeyRing([VerifyKey.from_record(r) for r in records])
    except (OSError, ValueError, TypeError, KeyError):
        return None


class Agent:
    def __init__(self, state: Path, runtime: Path, url: str, fw_dir: str = "") -> None:
        self.profile = json.loads((state / PROFILE_FILE).read_text(encoding="utf-8"))
        iso_path = state / ISOLATE_FILE if (state / ISOLATE_FILE).exists() else tp.ISOLATE_FILE
        self.templates = {"base": self.profile, "isolate": json.loads(iso_path.read_text(encoding="utf-8"))}
        self.digests = {k: rules_digest(v["table"], v["rules"]) for k, v in self.templates.items()}
        self.interval = max(1, int(self.profile.get("report_interval_seconds", 10)))
        tls = state / "tls"
        self.context = client_context(tls / CA_FILE, tls / DEVICE_CERT, tls / DEVICE_KEY)
        self.runtime = runtime
        self.base_url = url.rstrip("/")
        self.url = self.base_url + "/agent/report"
        self.ring = _ring(state / "rings" / RING_FILE)
        self.fw_dir = Path(fw_dir) if fw_dir else None
        self.seq = 0
        self.policy: tp.TerminalPolicy | None = None
        self.terminal_ref: str | None = None
        self.policy_error: str | None = None
        self._load_adopted()

    # 단말 정책 pull ---------------------------------------------------------------------------------------------------
    def _load_adopted(self) -> None:
        doc = _read(self.runtime / POLICY_FILE)
        if doc is None or self.ring is None:
            return
        try:
            self.policy = tp.load_policy(doc.get("policy"), self.ring)
            ref = doc.get("terminal_ref")
            self.terminal_ref = ref if isinstance(ref, str) and tp.REF_RE.match(ref) else None
        except (tp.TerminalPolicyError, AttributeError):
            self.policy = None

    def pull(self) -> None:
        if self.ring is None:
            self.policy_error = "no_ring"
            return
        try:
            r = safe_http.call("GET", self.base_url + "/agent/policy", tls=self.context, timeout=5.0)
            if r.status_code != 200:
                self.policy_error = f"http {r.status_code}"
                return
            body = r.json()
            candidate = tp.load_policy(body.get("policy"), self.ring)
        except safe_http.ERRORS as exc:
            self.policy_error = type(exc).__name__
            return
        except tp.TerminalPolicyError as exc:
            self.policy_error = f"verify:{exc.code}"
            return
        ref = body.get("terminal_ref")
        if not isinstance(ref, str) or not tp.REF_RE.match(ref):
            self.policy_error = "terminal_ref"
            return
        reason = tp.adopt_reason(self.policy, candidate, time.time())
        if reason is not None:
            self.policy_error = reason  # 낮은 발행 번호·같은 번호 다른 내용·유효기간 지남: 지금 정책 유지
            return
        if self.policy is None or candidate.issue != self.policy.issue or ref != self.terminal_ref:
            _write(self.runtime / POLICY_FILE, {"policy": candidate.signed_doc, "terminal_ref": ref})
        self.policy, self.terminal_ref, self.policy_error = candidate, ref, None

    def entry(self) -> dict | None:
        return self.policy.entry(self.terminal_ref) if self.policy is not None else None

    def wanted(self) -> str:
        e = self.entry()
        return "isolate" if e and (e["state"] == "isolated" or e["cert_revoked"]) else "base"

    def resync_token(self) -> str:
        local = (_read(self.runtime / RESYNC_FILE) or {}).get("nonce")
        e = self.entry() or {}
        return hashlib.sha256(f"{e.get('refresh')}|{local}".encode("utf-8")).hexdigest()[:16]

    # 적용기 -------------------------------------------------------------------------------------------------------------
    def request_fw(self, profile: str) -> None:
        doc = {"profile": profile, "issue": self.policy.issue if self.policy else None, "resync": self.resync_token()}
        cur = _read(self.runtime / FW_REQUEST) or {}
        if {k: cur.get(k) for k in doc} != doc:
            _write(self.runtime / FW_REQUEST, {**doc, "nonce": secrets.token_hex(8), "at": round(time.time(), 3)})

    def fw_state(self, profile: str) -> dict:
        """적용기 확인 결과: enforcer(nft·sim·none), synced(그 프로필이 걸렸고 바뀌지 않음), drift, error."""
        if self.fw_dir is None:
            return {"enforcer": "sim", "synced": True, "drift": False, "error": None}
        st = _read(self.fw_dir / FW_STATUS)
        if st is None:
            return {"enforcer": "none", "synced": False, "drift": False, "error": "no_status"}
        fresh = isinstance(st.get("updated_at"), (int, float)) and time.time() - float(st["updated_at"]) <= FW_FRESH_SECONDS
        if not fresh:
            return {"enforcer": "none", "synced": False, "drift": False, "error": "stale_status"}
        synced = st.get("error") is None and st.get("profile") == profile and st.get("profile_sha256") == self.digests[profile]
        return {"enforcer": "nft", "synced": synced, "drift": bool(st.get("drift")), "error": st.get("error")}

    def applied_rules(self, mode: str, profile: str, fw: dict) -> list[str]:
        rules = list(self.templates[profile]["rules"])
        if fw["drift"]:
            rules.append(DRIFT_RULE)
        elif not fw["synced"]:
            rules.append(PENDING_RULE)
        return rules + [TAMPER_RULE] if mode == "tamper" else rules

    def report(self, mode: str, profile: str, fw: dict) -> tuple[bool, str | None]:
        self.seq += 1
        extra = {"policy_issue": self.policy.issue if self.policy else 0, "profile": profile, "enforcer": fw["enforcer"]}
        body = build_report(self.seq, self.templates[profile], self.applied_rules(mode, profile, fw), mode, extra=extra)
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
        seen_fw: tuple | None = None
        next_at = 0.0
        print(f"모의 에이전트 시작: 보고 주기 {self.interval}초, 수신 {self.base_url}, 적용기 {'있음' if self.fw_dir else '없음(모의)'}", flush=True)
        while True:
            doc = _read(self.runtime / MODE_FILE) or {"mode": "normal", "nonce": None}
            mode = doc.get("mode") if doc.get("mode") in MODES else "normal"
            changed = doc != seen
            seen = doc
            now = time.monotonic()
            if changed:
                status.update(mode=mode, nonce=doc.get("nonce"))
                print(f"모드 {mode}", flush=True)
            if mode != "stopped" and (changed or now >= next_at):
                before = self.policy.issue if self.policy else None
                self.pull()
                if (self.policy.issue if self.policy else None) != before:
                    print(f"단말 정책 발행 번호 {self.policy.issue} 적용(프로필 {self.wanted()})", flush=True)
            profile = self.wanted()
            self.request_fw(profile)
            fw = self.fw_state(profile)
            fw_key = (profile, fw["synced"], fw["drift"], fw["error"], self.policy.issue if self.policy else None)
            fw_changed = fw_key != seen_fw
            seen_fw = fw_key
            e = self.entry() or {}
            status.update(policy_issue=self.policy.issue if self.policy else None, profile=profile, enforcer=fw["enforcer"],
                          fw_synced=fw["synced"], fw_drift=fw["drift"], fw_error=fw["error"], policy_error=self.policy_error,
                          notice=e.get("notice"), terminal_ref=(self.terminal_ref or "")[:12] or None)
            if mode == "stopped":
                status["acked_nonce"] = doc.get("nonce")
            elif changed or fw_changed or now >= next_at:
                ok, error = self.report(mode, profile, fw)
                next_at = now + (self.interval if ok else 1.0)
                status.update(last_seq=self.seq, last_error=error)
                if ok:
                    status.update(last_ok_at=round(time.time(), 3), acked_nonce=doc.get("nonce"), reported_profile=profile,
                                  reported_synced=fw["synced"] and not fw["drift"], reported_issue=status["policy_issue"])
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


def wait_profile(runtime: Path, profile: str, issue: int | None, timeout: float, synced: bool = True) -> int:
    """정책을 받아 그 프로필을 (적용기가 확인한 상태로) 보고까지 했는지 기다린다."""
    end = time.monotonic() + timeout
    status: dict = {}
    while time.monotonic() < end:
        status = _read(runtime / STATUS_FILE) or {}
        ok = (status.get("reported_profile") == profile and (issue is None or (status.get("reported_issue") or 0) >= issue)
              and bool(status.get("reported_synced")) == synced)
        if ok:
            print(f"에이전트: 단말 정책 {status.get('reported_issue')} 의 {profile} 프로필 적용·보고 확인(집행 {status.get('enforcer')})")
            return 0
        time.sleep(0.5)
    print(f"에이전트: {profile} 프로필 적용 확인 실패({timeout:.0f}초): 정책 {status.get('policy_issue')} 프로필 {status.get('profile')} "
          f"적용기 확인 {status.get('fw_synced')} 변조 {status.get('fw_drift')} 오류 {status.get('fw_error') or status.get('policy_error')}")
    return 1


def resync(runtime: Path, wait: bool, timeout: float) -> int:
    runtime.mkdir(parents=True, exist_ok=True)
    if not _write(runtime / RESYNC_FILE, {"nonce": secrets.token_hex(8), "at": round(time.time(), 3)}):
        print("다시 걸기 요청 파일을 쓰지 못했다")
        return 1
    print("적용기에 규칙 다시 걸기 요청")
    if not wait:
        return 0
    status = _read(runtime / STATUS_FILE) or {}
    return wait_profile(runtime, status.get("profile") or "base", None, timeout)


# 관리망 control 에만 있어야 하는 경로(조회·쓰기). 업무망 에이전트 수신(/agent/* 만)에서는 모두 없어야 한다
ADMIN_PATHS = (("GET", "/v1/terminals"), ("GET", "/admin/terminals"), ("GET", "/v1/verdicts"), ("GET", "/admin/audit"),
               ("POST", "/admin/policy/drafts"), ("POST", "/v1/resume"), ("GET", "/ui/admin/"),
               ("POST", "/admin/terminals/0/actions"), ("GET", "/admin/terminal-drafts"))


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
    ctl.add_argument("what", choices=["mode", "resync"])
    ctl.add_argument("mode", nargs="?", choices=MODES)
    ctl.add_argument("--wait", action="store_true")
    ctl.add_argument("--timeout", type=float, default=30.0)
    sub.add_parser("status")
    w = sub.add_parser("wait")
    w.add_argument("--profile", required=True, choices=["base", "isolate"])
    w.add_argument("--issue", type=int, default=None)
    w.add_argument("--timeout", type=float, default=60.0)
    w.add_argument("--unsynced", action="store_true", help="변조·적용 대기 상태(적용기 확인 안 됨)를 보고했는지 기다린다(E02)")
    chk = sub.add_parser("check")
    chk.add_argument("--max-age", type=float, default=30.0)
    sub.add_parser("surface")
    a = ap.parse_args()
    runtime = Path(config.AGENT_RUNTIME)
    if a.cmd == "run":
        Agent(config.STATE_DIR, runtime, config.AGENT_URL, config.AGENT_FW_DIR).loop()
    elif a.cmd == "ctl":
        if a.what == "resync":
            sys.exit(resync(runtime, a.wait, a.timeout))
        if a.mode is None:
            ap.error("ctl mode 에는 normal|stopped|tamper 가 필요하다")
        sys.exit(set_mode(runtime, a.mode, a.wait, a.timeout))
    elif a.cmd == "wait":
        sys.exit(wait_profile(runtime, a.profile, a.issue, a.timeout, synced=not a.unsynced))
    elif a.cmd == "surface":
        sys.exit(surface(config.STATE_DIR, config.AGENT_URL))
    elif a.cmd == "check":
        status = _read(runtime / STATUS_FILE) or {}
        fresh = status.get("last_ok_at") is not None and time.time() - float(status["last_ok_at"]) <= a.max_age
        # 적용기(nft)를 쓰는 단말은 규칙이 실제로 걸린 것을 보고한 뒤에만 건강(기동 직후 적용 전 상태로 시험이 시작되지 않게)
        applied = status.get("enforcer") in (None, "sim") or bool(status.get("reported_synced"))
        sys.exit(0 if status.get("mode") == "stopped" or (fresh and applied) else 1)
    else:
        status = _read(runtime / STATUS_FILE)
        print(json.dumps({k: v for k, v in (status or {}).items() if k != "printed_error"}, ensure_ascii=False))
        sys.exit(0 if status else 1)


if __name__ == "__main__":
    main()
