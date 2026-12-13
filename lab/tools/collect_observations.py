"""시험 관측 수집기(FR-PTH-10 수집 쪽, IF-NET-07, O01). 호스트(실험자 PC)에서만 돈다.

relay·node 가 남긴 관측 기록(JSONL, backend.common.observation v1)을 읽어 관리망의 control(8087)에 올린다.
경계 VM 과 외부 VM 사이에는 새 경로를 만들지 않는다: 외부 VM 은 호스트가 SSH 로 읽고, 올리는 곳은 관리망뿐이다.
  로컬 모드  python -m lab.tools.collect_observations --mode local --obs-dir .run/obs --control http://127.0.0.1:8087
  VM 모드    python -m lab.tools.collect_observations --mode vm --ssh relay=2234 --ssh node=2235 \
               --ssh-user n2sflab --remote-path n2sf-lab/state/obs --control http://192.168.60.10:8087
올린 자료는 실험자 전용 자원이며 control 이 "실제 운영에서는 볼 수 없음" 배너와 함께 따로 보여 준다.
control 은 관리자 역할 토큰을 요구한다: --token 또는 N2SF_TOKEN_ADMIN(Keycloak 관리자 토큰), 없으면 호스트의 시험 발급자(state/issuer, lab.tools.token)로 만든다.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

import httpx

from backend.common import http as safe_http
from backend.common.observation import read_records

OFFSETS = ".offsets.json"


def local_records(obs_dir: Path) -> list[dict]:
    offsets_path = obs_dir / OFFSETS
    offsets = json.loads(offsets_path.read_text(encoding="utf-8")) if offsets_path.exists() else {}
    out: list[dict] = []
    for path in sorted(obs_dir.glob("*.jsonl")):
        recs, nxt = read_records(path, int(offsets.get(path.name, 0)))
        out += recs
        offsets[path.name] = nxt
    offsets_path.write_text(json.dumps(offsets), encoding="utf-8", newline="\n")
    return out


def ssh_records(host_port: str, user: str, host: str, remote: str, key: str | None) -> list[dict]:
    name, port = host_port.split("=", 1)
    cmd = ["ssh", "-p", port, "-o", "BatchMode=yes", "-o", "ConnectTimeout=5"]
    if key:
        cmd += ["-i", key]
    cmd += [f"{user}@{host}", f"cat {remote}/*.jsonl 2>/dev/null || true"]
    r = subprocess.run(cmd, capture_output=True, timeout=30, check=False)
    if r.returncode != 0:
        print(f"{name}: ssh 실패({r.returncode})", file=sys.stderr)
        return []
    return [json.loads(line) for line in r.stdout.decode("utf-8").splitlines() if line.strip()]


def admin_token(explicit: str | None, issuer_state: Path) -> str:
    """관리자 토큰. 이 수집기는 호스트(관리 쪽) 도구라 시험 발급자 열쇠로 만들 수 있다(단말에는 열쇠가 없다)."""
    if explicit:
        return explicit
    from lab.tools import token

    return token.mint_kind(token.issuer.load_private(issuer_state), "admin")


def upload(control: str, records: list[dict], token: str, batch: int = 200) -> tuple[int, int]:
    accepted = rejected = 0
    with httpx.Client(timeout=10.0, headers={"authorization": f"Bearer {token}"}) as client:
        for i in range(0, len(records), batch):
            r = safe_http.request(client, "POST", f"{control.rstrip('/')}/v1/observations", json={"records": records[i:i + batch]})
            if r.status_code != 200:
                raise SystemExit(f"control 거부: {r.status_code}")
            data = r.json()
            accepted += data.get("accepted", 0)
            rejected += data.get("rejected", 0)
    return accepted, rejected


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["local", "vm"], default="local")
    ap.add_argument("--obs-dir", default=".run/obs")
    ap.add_argument("--ssh", action="append", default=[], help="이름=포트(호스트 NAT 전달, 예: relay=2234)")
    ap.add_argument("--ssh-user", default="n2sflab")  # 다중 VM 가이드의 공통 계정
    ap.add_argument("--ssh-host", default="127.0.0.1")
    ap.add_argument("--ssh-key", default=None)
    ap.add_argument("--remote-path", default="n2sf-lab/state/obs")  # 홈 기준. deploy/vm/{relay,node} 의 ./state/obs
    ap.add_argument("--control", default="http://127.0.0.1:8087")
    ap.add_argument("--token", default=os.environ.get("N2SF_TOKEN_ADMIN"), help="관리자 역할 토큰(없으면 --issuer-state 로 시험 토큰)")
    ap.add_argument("--issuer-state", default="state/issuer")
    a = ap.parse_args()
    if a.mode == "local":
        records = local_records(Path(a.obs_dir))
    else:
        records = [r for hp in a.ssh for r in ssh_records(hp, a.ssh_user, a.ssh_host, a.remote_path, a.ssh_key)]
    accepted, rejected = upload(a.control, records, admin_token(a.token, Path(a.issuer_state))) if records else (0, 0)
    print(f"수집 {len(records)}건, 올림 {accepted}건, 거부 {rejected}건(실제 운영에서는 볼 수 없음)")


if __name__ == "__main__":
    main()
