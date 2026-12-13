"""SDPN 격리(S-QRN) ↔ 단말 방화벽(n2sf_guard / lab.agent.applier) 실시간 연동 브리지.

기존 한계("격리는 core 판정으로만 집행, n2sf_guard 는 별도 수동 정책 흐름")를 해결한다.
- core 의 SDPN 엔진이 단말 격리(S-QRN)를 집행하면, 이 브리지가 격리 지시 파일(sdpn_override.json)을
  원자적으로 기록한다.
- 단말 방화벽 적용기(terminal_fw, lab.agent.applier)가 2초 주기로 이 지시를 읽어 실제 단말 망
  이름공간에 nftables 격리 프로필(config/terminal/isolate.json, table inet n2sf_term, policy drop)을
  적용하고 fw_status.json 에 적용 해시와 결과를 기록한다.
- 두 관리자(OIDC) 승인으로 격리가 해제되면 기준 프로필(base, TP-LAB-1)로 자동 복구한다.
"""
from __future__ import annotations

import json
import os
import secrets
import tempfile
import time
from pathlib import Path

OVERRIDE_FILE = "sdpn_override.json"
FW_STATUS_FILE = "fw_status.json"


def _atomic_write_json(path: Path, doc: dict) -> bool:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".sdpn-fw-")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(doc, f, ensure_ascii=False, sort_keys=True)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
        return True
    except OSError:
        return False


def _read_json(path: Path) -> dict | None:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else None
    except (OSError, ValueError):
        return None


class N2sfGuardBridge:
    """SDPN 격리 상태를 단말 방화벽(n2sf_guard) 적용기에 전달하고 실제 적용 상태를 읽어온다."""

    def __init__(self, override_dir: Path | None = None, fw_status_dir: Path | None = None) -> None:
        self.override_dir = override_dir
        self.fw_status_dir = fw_status_dir
        self.last_directive: dict | None = None
        if self.override_dir is not None:
            existing = _read_json(self.override_dir / OVERRIDE_FILE)
            if existing:
                self.last_directive = existing

    def sync_quarantine(self, quarantined: dict[str, dict], *, actor: str = "sdpn", reason: str = "") -> dict:
        """격리 단말 목록을 반영해 n2sf_guard 적용기에 isolate 또는 base 프로필을 지시한다."""
        active = bool(quarantined)
        profile = "isolate" if active else "base"
        terminals = sorted(ref[:12] for ref in quarantined)
        directive = {
            "version": "1",
            "profile": profile,
            "profile_id": "TP-ISO-1" if active else "TP-LAB-1",
            "active": active,
            "quarantined_terminals": terminals,
            "actor": actor[:32],
            "reason": reason[:120],
            "nonce": secrets.token_hex(8),
            "updated_at": round(time.time(), 3),
        }
        written = False
        if self.override_dir is not None:
            written = _atomic_write_json(self.override_dir / OVERRIDE_FILE, directive)
        self.last_directive = {**directive, "written": written}
        return self.status()

    def status(self) -> dict:
        """단말 방화벽(n2sf_guard)의 실제 nftables 적용 상태를 읽어 요약한다."""
        fw = _read_json(self.fw_status_dir / FW_STATUS_FILE) if self.fw_status_dir is not None else None
        directive = self.last_directive
        if directive is None and self.override_dir is not None:
            directive = _read_json(self.override_dir / OVERRIDE_FILE)
        now = time.time()
        fresh = bool(fw and isinstance(fw.get("updated_at"), (int, float)) and now - float(fw["updated_at"]) <= 25.0)
        wanted_profile = (directive or {}).get("profile") or "base"
        applied_profile = (fw or {}).get("profile")
        synced = bool(fresh and fw and fw.get("error") is None and applied_profile == wanted_profile and not fw.get("drift"))
        return {
            "linked": self.override_dir is not None,
            "enforcer": (fw or {}).get("enforcer") or ("nft-bridge" if self.override_dir is not None else "core-only"),
            "table": "inet n2sf_term",
            "wanted_profile": wanted_profile,
            "applied_profile": applied_profile,
            "applied_profile_id": (fw or {}).get("profile_id"),
            "profile_sha256": ((fw or {}).get("profile_sha256") or "")[:16] or None,
            "listing_sha256": ((fw or {}).get("listing_sha256") or "")[:16] or None,
            "sdpn_override_active": bool((directive or {}).get("active")),
            "synced": synced,
            "fresh": fresh,
            "drift": bool((fw or {}).get("drift")),
            "error": (fw or {}).get("error"),
            "applied_at": (fw or {}).get("applied_at"),
            "updated_at": (fw or {}).get("updated_at"),
            "quarantined_terminals": list((directive or {}).get("quarantined_terminals") or []),
            "hosts": (fw or {}).get("hosts") or {},
        }
