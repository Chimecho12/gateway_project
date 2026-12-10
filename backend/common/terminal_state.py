"""단말 상태 등록부(TerminalRegistry) 공용 부분: 서명 정책 칸, 기준 방화벽 프로필 해시, 등록부 파일, 상태 판단.

에이전트 수신(lab.services.agent_app, 업무망)이 보고를 받을 때마다 단말마다 한 파일(<terminal_ref>.json, terminal_record 스키마)을
원자적으로 바꿔 쓴다. core(2단계 posture)와 control(/admin/terminals)은 같은 폴더를 읽기만 한다. 상태 판단은 늘 읽는 쪽이
요청 시점의 시계와 서명 정책(terminals 칸)으로 다시 한다(FR-ICN-01: core 가 첫 단계에서 다시 확인).

  allowed   보고가 시한 안이고, 보고 인증서가 요청 인증서와 같고, 규칙 해시가 정책 기대값과 같고, 자체 점검이 COMPLIANT
  unknown   보고 없음(에이전트 없음), 다른 인증서의 보고, 규칙 해시 불일치·자체 점검 NONCOMPLIANT(FR-ICN-02 E02), 읽기 오류
  stale     마지막 보고가 heartbeat 시한을 넘김(NFR-AVL-04, E03)
  isolated  격리(묶음 4b 에서 control 이 정한다. 이 판에서는 쓰지 않는다)
허용이 아니면 서명 정책 terminals.enforce(기본 켬, 결정 6)일 때 core 가 B-DEV 로 막는다.
등록부에는 단말 ID 원값이 없다(기관 HMAC 참조값 terminal_ref 만). 규칙 원문도 없다(해시와 개수만).
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from pathlib import Path

from .canonical import hash_obj
from .filelock import atomic_write
from .schema import check as schema_check

RECORD_VERSION = "2"  # 판 2(D5): policy_issue·applied_profile·enforcer. 판 1 항목도 읽는다
POSTURE_VERSION = "1"
STATES = ("allowed", "unknown", "stale", "isolated")
PROFILE_FILE = Path(__file__).resolve().parents[2] / "config" / "terminal" / "profile.json"
REF_RE = re.compile(r"^[0-9a-f]{64}$")
DEFAULT_TTL, DEFAULT_INTERVAL = 60, 10
READ_RETRIES = 4


@dataclass(frozen=True)
class TerminalSettings:
    """서명 정책 terminals 칸(묶음 판 7). 판 4~6 묶음에는 칸이 없어 기본값(강제 켬, 시한 60초, 규칙 해시 비교 없음)으로 읽는다."""
    enforce: bool = True
    heartbeat_ttl_seconds: int = DEFAULT_TTL
    report_interval_seconds: int = DEFAULT_INTERVAL
    profile_id: str | None = None
    rules_sha256: str | None = None

    @classmethod
    def parse(cls, doc: dict | None) -> "TerminalSettings":
        if not isinstance(doc, dict):
            return cls()
        profile = doc.get("profile") if isinstance(doc.get("profile"), dict) else {}
        rules = profile.get("rules_sha256")
        return cls(enforce=doc.get("enforce", True) is not False,
                   heartbeat_ttl_seconds=int(doc.get("heartbeat_ttl_seconds", DEFAULT_TTL)),
                   report_interval_seconds=int(doc.get("report_interval_seconds", DEFAULT_INTERVAL)),
                   profile_id=profile.get("profile_id"),
                   rules_sha256=rules if isinstance(rules, str) and REF_RE.match(rules) else None)

    def view(self) -> dict:
        return {"enforce": self.enforce, "heartbeat_ttl_seconds": self.heartbeat_ttl_seconds,
                "report_interval_seconds": self.report_interval_seconds, "profile_id": self.profile_id, "rules_sha256": self.rules_sha256}


def normalize_rules(rules) -> list[str]:
    return [" ".join(str(r).split()) for r in rules if str(r).strip()]


def rules_digest(table: str, rules) -> str:
    """방화벽 규칙 해시: {table, 공백을 하나로 줄인 규칙 줄 목록} 의 JCS SHA-256(에이전트와 정책이 같은 식으로 만든다)."""
    return hash_obj({"table": " ".join(str(table).split()), "rules": normalize_rules(rules)})


def load_profile(path: Path = PROFILE_FILE) -> dict:
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list) or not isinstance(doc.get("table"), str):
        raise ValueError("단말 기준 프로필 형식 오류")
    return doc


def profile_digest(path: Path = PROFILE_FILE) -> str:
    doc = load_profile(path)
    return rules_digest(doc["table"], doc["rules"])


class RegistryFolder:
    """등록부 폴더. 쓰기는 에이전트 수신만, 읽기는 core·control. 파일은 임시 파일 + fsync + os.replace 로 바꾼다."""

    def __init__(self, folder: Path | None) -> None:
        self.folder = folder

    def path(self, terminal_ref: str) -> Path:
        if self.folder is None or not REF_RE.match(terminal_ref):
            raise ValueError("단말 참조값 형식 오류")
        return self.folder / f"{terminal_ref}.json"

    def read(self, terminal_ref: str) -> dict | None:
        """없으면 None. 형식이 틀리거나 다른 참조값의 파일이면 ValueError(읽는 쪽은 미확인으로 본다)."""
        if self.folder is None:
            return None
        path = self.path(terminal_ref)
        for attempt in range(READ_RETRIES):
            try:
                raw = path.read_bytes()
                break
            except FileNotFoundError:
                return None
            except PermissionError:  # Windows: 다른 프로세스가 os.replace 하는 순간
                if attempt == READ_RETRIES - 1:
                    raise
                time.sleep(0.01 * (attempt + 1))
        record = json.loads(raw.decode("utf-8"))
        schema_check("terminal_record", record)
        if record["terminal_ref"] != terminal_ref:
            raise ValueError("등록부 파일의 단말 참조값이 다르다")
        return record

    def write(self, record: dict) -> None:
        schema_check("terminal_record", record)
        path = self.path(record["terminal_ref"])
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(path, json.dumps(record, ensure_ascii=False, sort_keys=True).encode("utf-8"))

    def all(self) -> list[dict]:
        if self.folder is None or not self.folder.is_dir():
            return []
        out = []
        for p in sorted(self.folder.glob("*.json")):
            ref = p.stem
            if not REF_RE.match(ref):
                continue
            try:
                record = self.read(ref)
            except (OSError, ValueError):
                continue
            if record is not None:
                out.append(record)
        return out


def evaluate(record: dict | None, settings: TerminalSettings, now: float, cert_sha256: str | None = None,
             policy_entry: dict | None = None) -> dict:
    """요청 시점 단말 상태(posture). 이 값의 해시가 내부 확인서 device_posture_hash 다(FR-ICN-03).
    policy_entry: 서명 단말 정책(FR-OPS-05)의 그 단말 항목. 격리·인증서 폐기면 보고와 상관없이 isolated(강제 설정과 상관없이 B-DEV)."""
    base = {"posture_version": POSTURE_VERSION, "reported_at": None, "report_sha256": None, "rules_sha256": None,
            "profile_id": None, "self_check": None}
    if record is not None:
        base.update(reported_at=round(float(record["received_at"]), 3), report_sha256=record["report_sha256"],
                    rules_sha256=record["rules_sha256"], profile_id=record["profile_id"], self_check=record["self_check"])
    if policy_entry is not None and (policy_entry.get("cert_revoked") or policy_entry.get("state") == "isolated"):
        return {**base, "state": "isolated", "reason": "policy_revoked" if policy_entry.get("cert_revoked") else "policy_isolated"}
    if record is None:
        return {**base, "state": "unknown", "reason": "no_report"}
    if cert_sha256 is not None and record["cert_sha256"] != cert_sha256:
        return {**base, "state": "unknown", "reason": "cert_mismatch"}
    if now - float(record["received_at"]) > settings.heartbeat_ttl_seconds:
        return {**base, "state": "stale", "reason": "heartbeat_timeout"}
    if settings.rules_sha256 is not None and record["rules_sha256"] != settings.rules_sha256:
        return {**base, "state": "unknown", "reason": "rules_mismatch"}
    if record["self_check"] != "COMPLIANT":
        return {**base, "state": "unknown", "reason": "self_check"}
    return {**base, "state": "allowed", "reason": "ok"}


def compliance(posture: dict) -> str:
    """화면·보고용 판단 이름(FR-LAB-02 EV02): 허용이면 COMPLIANT, 규칙·자체 점검 불일치면 NONCOMPLIANT, 그 밖은 UNKNOWN."""
    if posture["state"] == "allowed":
        return "COMPLIANT"
    return "NONCOMPLIANT" if posture["reason"] in ("rules_mismatch", "self_check") else "UNKNOWN"
