"""단말 사슬(D4) 시험 도구: provision 상태의 단말 인증서를 ASGI TLS 확장으로 싣고, 등록부에 허용 상태를 쓴다.

TestClient 는 TLS 를 쓰지 않으므로 lab.services.serve 의 TlsH11Protocol 이 하는 일(확인한 클라이언트 인증서를
scope["extensions"]["tls"]["client_cert_chain"] 에 싣기)을 감싸기 앱으로 대신한다.
"""
from __future__ import annotations

import time
from pathlib import Path

from backend.common.refs import load_refs
from backend.common.terminal_state import RECORD_VERSION, RegistryFolder, profile_digest
from backend.common.tls import DeviceVerifier
from lab.services.serve import CERT_CHAIN_KEY


def device_pem(state: Path, name: str = "device") -> str:
    return (state / "terminal" / "tls" / f"{name}.pem").read_text(encoding="ascii")


def with_client_cert(app, pem: str | None):
    """요청마다 TLS 확장에 클라이언트 인증서(PEM)를 싣는 감싸기 앱. pem 이 None 이면 평문 수신과 같다."""
    async def wrapped(scope, receive, send):
        if scope.get("type") == "http" and pem is not None:
            extensions = {**(scope.get("extensions") or {}), "tls": {CERT_CHAIN_KEY: [pem], "server_cert": None}}
            scope = {**scope, "extensions": extensions}
        await app(scope, receive, send)
    return wrapped


def record_for(state: Path, name: str = "device", *, received_at: float | None = None, rules_sha256: str | None = None,
               self_check: str = "COMPLIANT") -> dict:
    """provision 상태의 단말 인증서로 등록부 항목(허용 상태 기본)을 만든다."""
    identity = DeviceVerifier(state / "core" / "tls").verify_pem(device_pem(state, name))
    refs = load_refs(state / "core" / "keys" / "hmac_key.json")
    return {"record_version": RECORD_VERSION, "terminal_ref": refs.terminal_ref(identity.terminal_id), "ref_kid": refs.kid,
            "received_at": round(time.time() if received_at is None else received_at, 3), "seq": 1, "report_sha256": "0" * 64,
            "rules_sha256": rules_sha256 or profile_digest(), "rule_count": 9, "profile_id": "TP-LAB-1", "self_check": self_check,
            "agent_version": "sim-1.0", "collector": "osquery-sim", "os": "Linux 6", "cert_sha256": identity.cert_sha256}


def allow(state: Path, folder: Path, name: str = "device") -> dict:
    record = record_for(state, name)
    RegistryFolder(folder).write(record)
    return record
