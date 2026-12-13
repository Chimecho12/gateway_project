"""단말 방화벽 적용기(PolicyApplier 의 nftables 부분, FR-ICN-04·07, FR-OPS-05, plan D-4, CRT-22).

에이전트(권한 없음)는 서명 단말 정책을 확인한 뒤 "어느 프로필을 걸지"(base 또는 isolate)만 요청 파일에 쓴다. 이 적용기만
CAP_NET_ADMIN 을 갖고, 자기 템플릿(profile.json·isolate.json)으로 규칙을 만들어 그 단말의 망 이름공간에 nftables 로 건다.
요청에 규칙 문자열은 없다(이름만). 자리표시자(%이름%)에는 이름 풀이 결과 중 IPv4 주소(ipaddress 로 확인)만 들어간다.
명령은 셸 없이 인자 목록으로 부른다(subprocess, shell=False).

  모의(Docker·다중 VM 모의)   NET_ADMIN 만 가진 별도 컨테이너(terminal_fw)가 단말 컨테이너의 망을 같이 쓴다(network_mode)
                              python -m lab.agent.applier run --profiles /app/config/terminal --requests /data/agent --status /data/fw
  실제 VM·리허설              호스트 서비스(deploy/vm/term/n2sf-term-fw.service)가 단말 컨테이너의 망 이름공간에 nsenter 로 건다
                              python3 -I /usr/local/lib/n2sf/term-fw.py run --profiles /etc/n2sf/terminal ... --container n2sf-lab-terminal-1
  python -m lab.agent.applier render --profiles DIR --profile base --host gateway_core=10.10.1.10 ...   만들 규칙만 출력(시험)
  python -m lab.agent.applier check --status DIR        기동 확인(최근 상태, 오류 없음)

표준 라이브러리만 쓴다(VM 호스트의 python3 로도 돈다). 상태 파일(fw_status.json)에는 프로필 이름, 템플릿 해시, 적용 뒤 목록 해시,
변조(drift) 여부, 풀린 주소만 쓴다(단말 ID·열쇠 없음).
변조 감지(E02): 적용 직후 `nft list table` 결과의 해시를 기억하고, 그 뒤 해시가 달라지거나 표가 없어지면 drift 로 남긴다. drift 는
요청이 resync(lab.agent ctl resync, 또는 서명 단말 정책 refresh_list)를 새로 주거나 프로필이 바뀔 때까지 고치지 않는다(관리자가
보게 한다). 단말 컨테이너가 새로 떠 망 이름공간이 바뀐 경우는 변조가 아니므로 바로 다시 건다.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

PROFILES = {"base": "profile.json", "isolate": "isolate.json"}
REQUEST_FILE = "fw_request.json"
SDPN_OVERRIDE_FILE = "sdpn_override.json"
STATUS_FILE = "fw_status.json"
STATUS_VERSION = "1"
TABLE_RE = re.compile(r"^inet [a-z][a-z0-9_]{0,31}$")
HOLE_RE = re.compile(r"%([a-z][a-z0-9_]{0,31})%")
NONCE_RE = re.compile(r"^[0-9a-f]{8,64}$")
TICK = 2.0
HEARTBEAT = 5.0
NFT = "nft"


class ApplyError(Exception):
    pass


def _norm(text: str) -> str:
    return " ".join(str(text).split())


def digest(table: str, rules: list[str]) -> str:
    """규칙 해시: backend.common.terminal_state.rules_digest 와 같은 값(JCS: 키 정렬, 공백 없음, ASCII 문자열)."""
    body = {"rules": [_norm(r) for r in rules if str(r).strip()], "table": _norm(table)}
    raw = json.dumps(body, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def load_template(folder: Path, name: str) -> dict:
    if name not in PROFILES:
        raise ApplyError(f"알 수 없는 프로필: {name}")
    doc = json.loads((folder / PROFILES[name]).read_text(encoding="utf-8"))
    table = doc.get("table")
    rules = doc.get("rules")
    if not isinstance(table, str) or not TABLE_RE.match(table) or not isinstance(rules, list) or not rules:
        raise ApplyError(f"프로필 형식 오류: {name}")
    for line in rules:
        if not isinstance(line, str) or not (line.startswith("chain ") or line.startswith(f"add rule {table} ")) or "\n" in line:
            raise ApplyError(f"프로필 규칙 줄 형식 오류: {name}")
    return {"name": name, "profile_id": str(doc.get("profile_id", ""))[:40], "table": table, "rules": [_norm(r) for r in rules],
            "sha256": digest(table, rules)}


def holes(template: dict) -> list[str]:
    return sorted({m for line in template["rules"] for m in HOLE_RE.findall(line)})


def render(template: dict, addresses: dict[str, list[str]]) -> str:
    """nft -f 로 넣을 스크립트(한 트랜잭션): 표를 만들고 지운 뒤 사슬 선언 → 규칙. 주소가 없는 자리표시자 줄은 뺀다."""
    table = template["table"]
    chains, rules = [], []
    for line in template["rules"]:
        names = HOLE_RE.findall(line)
        ips = []
        for n in names:
            found = [str(ipaddress.IPv4Address(a)) for a in addresses.get(n, [])]
            if not found:
                break
            ips.append(found)
        else:
            text = line
            for n, found in zip(names, ips):
                text = text.replace(f"%{n}%", found[0] if len(found) == 1 else "{ " + ", ".join(found) + " }")
            (chains if text.startswith("chain ") else rules).append(text)
    if not chains:
        raise ApplyError("사슬 선언이 없다")
    body = "\n".join(f"  {c}" for c in chains)
    return f"table {table}\ndelete table {table}\ntable {table} {{\n{body}\n}}\n" + "".join(f"{r}\n" for r in rules)


def resolve_local(name: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return []
    return sorted({i[4][0] for i in infos})


def hosts_file_lookup(path: Path):
    def lookup(name: str) -> list[str]:
        out = set()
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []
        for line in text.splitlines():
            parts = line.split("#", 1)[0].split()
            if len(parts) >= 2 and name in parts[1:]:
                try:
                    out.add(str(ipaddress.IPv4Address(parts[0])))
                except ValueError:
                    continue
        return sorted(out)
    return lookup


class Netns:
    """규칙을 걸 망 이름공간. container 가 없으면 이 프로세스의 것(모의 컨테이너), 있으면 그 컨테이너의 것(nsenter, 호스트 서비스)."""

    def __init__(self, container: str | None, docker: str = "docker") -> None:
        self.container = container
        self.docker = docker
        self.pid: int | None = None

    def refresh(self) -> str | None:
        """이름공간 식별값(inode). 컨테이너가 없거나 멈췄으면 None."""
        if self.container is None:
            return str(os.stat("/proc/self/ns/net").st_ino) if os.path.exists("/proc/self/ns/net") else "self"
        r = subprocess.run([self.docker, "inspect", "-f", "{{.State.Pid}}", self.container], capture_output=True, text=True, timeout=10)
        pid = r.stdout.strip()
        if r.returncode != 0 or not pid.isdigit() or pid == "0":
            self.pid = None
            return None
        self.pid = int(pid)
        try:
            return str(os.stat(f"/proc/{self.pid}/ns/net").st_ino)
        except OSError:
            return None

    def prefix(self) -> list[str]:
        if self.container is None:
            return []
        if self.pid is None:
            raise ApplyError("단말 컨테이너가 돌고 있지 않다")
        return ["nsenter", f"--net=/proc/{self.pid}/ns/net", "--"]

    def lookup(self):
        if self.container is None or self.pid is None:
            return resolve_local
        return hosts_file_lookup(Path(f"/proc/{self.pid}/root/etc/hosts"))


def nft(netns: Netns, args: list[str], stdin: str | None = None) -> str:
    r = subprocess.run(netns.prefix() + [NFT, *args], input=stdin, capture_output=True, text=True, timeout=15)
    if r.returncode != 0:
        raise ApplyError(f"nft {' '.join(args[:2])} 실패: {(r.stderr or '').strip()[:160]}")
    return r.stdout


def listing_sha(netns: Netns, table: str) -> str | None:
    try:
        out = nft(netns, ["list", "table", *table.split()])
    except ApplyError:
        return None
    return hashlib.sha256("\n".join(_norm(x) for x in out.splitlines() if x.strip()).encode("utf-8")).hexdigest()


def _read_json(path: Path) -> dict | None:
    for attempt in range(5):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            return doc if isinstance(doc, dict) else None
        except FileNotFoundError:
            return None
        except PermissionError:
            time.sleep(0.02 * (attempt + 1))
        except ValueError:
            return None
    return None


def _write_json(path: Path, doc: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(doc, ensure_ascii=False, sort_keys=True), encoding="utf-8")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def read_request(folder: Path) -> dict:
    """요청: {"profile": base|isolate, "nonce", "issue", "resync"}. 없거나 틀리면 기준 프로필(단말 간 차단은 늘 켠다)."""
    doc = _read_json(folder / REQUEST_FILE) or {}
    profile = doc.get("profile") if doc.get("profile") in PROFILES else "base"
    nonce = doc.get("nonce") if isinstance(doc.get("nonce"), str) and NONCE_RE.match(doc["nonce"]) else None
    resync = doc.get("resync") if isinstance(doc.get("resync"), str) and NONCE_RE.match(doc["resync"]) else None
    issue = doc.get("issue") if isinstance(doc.get("issue"), int) and not isinstance(doc.get("issue"), bool) else None
    return {"profile": profile, "nonce": nonce, "issue": issue, "resync": resync}


class Applier:
    def __init__(self, profiles: Path, requests: Path, status: Path, netns: Netns, *, sdpn_override: Path | None = None) -> None:
        self.profiles, self.requests, self.status_dir, self.netns = profiles, requests, status, netns
        self.sdpn_override = sdpn_override
        self.applied: dict | None = None  # {"key", "profile", "sha256", "listing", "ns", "resync"}
        self.drift = False
        self.error: str | None = None
        self.last_write = 0.0
        self.last_doc: dict | None = None

    def _effective_request(self) -> tuple[dict, bool]:
        req = read_request(self.requests)
        sdpn_active = False
        if self.sdpn_override is not None:
            ov = _read_json(self.sdpn_override / SDPN_OVERRIDE_FILE) or {}
            if ov.get("active") is True and ov.get("profile") == "isolate":
                req = {**req, "profile": "isolate"}
                sdpn_active = True
        return req, sdpn_active

    def tick(self) -> dict:
        req, sdpn_active = self._effective_request()
        try:
            template = load_template(self.profiles, req["profile"])
            ns = self.netns.refresh()
            if ns is None:
                raise ApplyError("단말 망 이름공간을 찾지 못했다(단말 컨테이너가 멈춤)")
            lookup = self.netns.lookup()
            addresses = {n: lookup(n) for n in holes(template)}
            script = render(template, addresses)
            key = hashlib.sha256(f"{req['profile']}\n{script}".encode("utf-8")).hexdigest()
            a = self.applied
            fresh_ns = a is None or a["ns"] != ns
            changed = a is None or a["profile"] != req["profile"]
            resync = a is not None and req["resync"] is not None and req["resync"] != a.get("resync")
            moved = a is not None and a["key"] != key and not self.drift
            if fresh_ns or changed or resync or moved:
                nft(self.netns, ["-f", "-"], script)
                listing = listing_sha(self.netns, template["table"])
                if listing is None:
                    raise ApplyError("적용 뒤 표를 읽지 못했다")
                self.applied = {"key": key, "profile": req["profile"], "sha256": template["sha256"], "profile_id": template["profile_id"],
                                "listing": listing, "ns": ns, "resync": req["resync"], "at": round(time.time(), 3),
                                "hosts": {n: v for n, v in addresses.items() if v}}
                self.drift = False
            else:
                live = listing_sha(self.netns, template["table"])
                if live != a["listing"]:
                    self.drift = True
            self.error = None
        except (ApplyError, OSError, ValueError, subprocess.SubprocessError) as exc:
            self.error = str(exc)[:200] if isinstance(exc, ApplyError) else type(exc).__name__
        a = self.applied or {}
        doc = {"status_version": STATUS_VERSION, "enforcer": "nft", "requested": req["profile"], "nonce": req["nonce"], "issue": req["issue"],
               "profile": a.get("profile"), "profile_id": a.get("profile_id"), "profile_sha256": a.get("sha256"),
               "listing_sha256": a.get("listing"), "applied_at": a.get("at"), "resync": a.get("resync"), "hosts": a.get("hosts", {}),
               "sdpn_override": sdpn_active, "drift": self.drift, "error": self.error}
        now = time.time()
        if doc != self.last_doc or now - self.last_write >= HEARTBEAT:
            _write_json(self.status_dir / STATUS_FILE, {**doc, "updated_at": round(now, 3)})
            self.last_doc, self.last_write = doc, now
        return doc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="applier")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("run", "once"):
        p = sub.add_parser(name)
        p.add_argument("--profiles", required=True, type=Path)
        p.add_argument("--requests", required=True, type=Path)
        p.add_argument("--status", required=True, type=Path)
        p.add_argument("--sdpn-override", default=None, type=Path, help="SDPN 실시간 격리 지시 폴더(sdpn_override.json)")
        p.add_argument("--container", default=None, help="호스트 서비스: 이 이름의 단말 컨테이너 망 이름공간에 건다(nsenter)")
        p.add_argument("--interval", type=float, default=TICK)
    r = sub.add_parser("render")
    r.add_argument("--profiles", required=True, type=Path)
    r.add_argument("--profile", default="base", choices=sorted(PROFILES))
    r.add_argument("--host", action="append", default=[], help="이름=IPv4 (여러 번)")
    c = sub.add_parser("check", help="기동 확인(compose healthcheck): 최근 상태가 있고 오류가 없으면 0")
    c.add_argument("--status", required=True, type=Path)
    c.add_argument("--max-age", type=float, default=3 * HEARTBEAT)
    a = ap.parse_args(argv)
    if a.cmd == "check":
        doc = _read_json(a.status / STATUS_FILE) or {}
        fresh = isinstance(doc.get("updated_at"), (int, float)) and time.time() - float(doc["updated_at"]) <= a.max_age
        return 0 if fresh and doc.get("error") is None and doc.get("profile") in PROFILES else 1
    if a.cmd == "render":
        addresses: dict[str, list[str]] = {}
        for item in a.host:
            n, _, ip = item.partition("=")
            addresses.setdefault(n, []).append(ip)
        print(render(load_template(a.profiles, a.profile), addresses), end="")
        return 0
    applier = Applier(a.profiles, a.requests, a.status, Netns(a.container), sdpn_override=a.sdpn_override)
    if a.cmd == "once":
        doc = applier.tick()
        print(json.dumps(doc, ensure_ascii=False, sort_keys=True))
        return 0 if doc["error"] is None else 1
    print(f"단말 방화벽 적용기 시작({'호스트 서비스, 컨테이너 ' + a.container if a.container else '단말 망 공유 컨테이너'}), {a.interval}초마다", flush=True)
    last_error = None
    while True:
        doc = applier.tick()
        if doc["error"] != last_error:
            print(f"오류: {doc['error']}" if doc["error"] else f"적용: {doc['profile']}({doc['profile_id']})", flush=True)
            last_error = doc["error"]
        time.sleep(max(0.5, a.interval))


if __name__ == "__main__":
    sys.exit(main())
