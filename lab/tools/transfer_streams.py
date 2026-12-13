"""관리 PC에서 실습 VM의 송수신 관측 JSON을 읽는다. 원격 프로세스 수명은 stdin에 묶인다."""
from __future__ import annotations

import base64
import ipaddress
import json
import ntpath
import os
import queue
import re
import shlex
import subprocess
import threading
import time
from collections.abc import Iterator
from pathlib import Path

_SOURCES = {
    "term": ("term1", "terminal_ui"),
    "ext": ("node", "node"),
    "int": ("gw", "node_int"),
    "gw": ("gw", "gateway_core"),
}
_BOOTSTRAP = (
    "import base64,sys;__file__='transfer_verdicts.py';"
    "exec(compile(base64.b64decode(sys.stdin.buffer.readline().strip(),validate=True),__file__,'exec'))"
)


def _valid_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return "%" not in host
    except ValueError:
        return (len(host) <= 253 and not re.fullmatch(r"[0-9.]+", host)
                and all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
                        for label in host.split(".")))


def _commands(path: Path) -> dict[str, list[str]]:
    try:
        cfg = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(cfg, dict) or not isinstance(cfg.get("vms"), dict):
            raise ValueError
    except (OSError, ValueError):
        raise RuntimeError("VM 연결 설정 JSON을 읽을 수 없습니다.") from None
    root = Path(__file__).resolve().parents[2]
    if path.parent.name == ".run":
        root = path.parent.parent
    elif path.parent.parts[-2:] == ("deploy", "virtualbox"):
        root = path.parent.parent.parent

    def field(name: str, default: str) -> str:
        value = cfg.get(name, default)
        if not isinstance(value, str) or not value.strip() or any(ord(c) < 32 for c in value):
            raise RuntimeError(f"VM 연결 설정의 {name} 형식이 잘못되었습니다.")
        return ntpath.expandvars(value)

    def local(name: str, default: str) -> str:
        value = field(name, default)
        file = root / value
        if any(c in value for c in '%"\r\n\x00') or not file.is_file():
            raise RuntimeError(f"VM 연결 설정의 {name} 파일을 확인하세요.")
        return file.as_posix()

    host = field("ssh_host", "127.0.0.1")
    user = field("ssh_user", "n2sflab")
    if not _valid_host(host) or not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_.-]{0,63}", user):
        raise RuntimeError("VM 연결 설정의 ssh_host 또는 ssh_user 형식이 잘못되었습니다.")
    key = local("ssh_key", "%USERPROFILE%/.ssh/id_ed25519_n2sf")
    known = local("known_hosts", "%USERPROFILE%/.ssh/known_hosts")
    # n2sf.ps1과 같은 Windows OpenSSH를 우선한다. Git의 MSYS ssh는 인용부호를 다시 해석한다.
    native = Path(os.environ.get("SystemRoot", "")) / "System32/OpenSSH/ssh.exe"
    ssh = str(native) if os.name == "nt" and native.is_file() else "ssh"
    options = [
        ssh, "-F", "none", "-T", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
        "-o", "PreferredAuthentications=publickey", "-o", "StrictHostKeyChecking=yes",
        "-o", "GlobalKnownHostsFile=none", "-o", f'UserKnownHostsFile="{known}"',
        "-o", "UpdateHostKeys=no", "-o", "ConnectTimeout=8",
        "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2", "-i", key,
    ]
    commands = {}
    for source, (vm, service) in _SOURCES.items():
        entry = cfg["vms"].get(vm)
        port = entry.get("port") if isinstance(entry, dict) else None
        if type(port) is not int or not 1 <= port <= 65535:
            raise RuntimeError(f"{source}: {vm} SSH 포트 설정을 확인하세요.")
        run = "-c " + shlex.quote(_BOOTSTRAP) if source == "gw" else "-m backend.common.transfer_probe"
        remote = f"cd ~/n2sf-lab && exec docker compose exec -T {service} python -B -u {run}"
        commands[source] = [*options, "-p", str(port), "-l", user, host, remote]
    return commands


class Streams:
    """네 관측 채널을 동시에 유지한다. 수신 오류에 SSH 출력이나 인증 경로를 싣지 않는다."""

    def __init__(self, config_path: Path):
        self.config_path = Path(config_path)
        self._processes: list[subprocess.Popen] = []
        self._threads: list[threading.Thread] = []
        self._closed = threading.Event()
        self._events: queue.Queue[tuple[str, dict | None]] = queue.Queue(1024)

    def __enter__(self) -> Streams:
        commands = _commands(self.config_path)
        try:
            src = Path(__file__).with_name("transfer_verdicts.py").read_bytes()
        except OSError:
            raise RuntimeError("gw: 판정 관측 모듈을 읽을 수 없습니다.") from None
        try:
            for source, command in commands.items():
                try:
                    proc = subprocess.Popen(
                        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    )
                except (OSError, ValueError):
                    raise RuntimeError(f"{source}: SSH 실행에 실패했습니다.") from None
                self._processes.append(proc)
                payload = base64.b64encode(src) + b"\n" if source == "gw" else None
                reader = threading.Thread(target=self._read, args=(source, proc, payload), daemon=True)
                reader.start()
                self._threads.append(reader)
        except BaseException:
            self.close()
            raise
        return self

    def _put(self, source: str, event: dict | None) -> None:
        while not self._closed.is_set():
            try:
                self._events.put((source, event), timeout=0.2)
                return
            except queue.Full:
                continue

    def _read(self, source: str, proc: subprocess.Popen, payload: bytes | None) -> None:
        try:
            if payload:
                proc.stdin.write(payload)
                proc.stdin.flush()
            while not self._closed.is_set():
                line = proc.stdout.readline(65537)
                if not line or len(line) > 65536:
                    break
                event = json.loads(line)
                if not isinstance(event, dict) or not isinstance(event.get("kind"), str):
                    break
                self._put(source, event)
        except (OSError, ValueError, RecursionError):
            pass
        finally:
            self._put(source, None)

    def __iter__(self) -> Iterator[tuple[str, dict]]:
        while not self._closed.is_set():
            try:
                source, event = self._events.get(timeout=0.75)
            except queue.Empty:
                yield "tick", {}
                continue
            if event is None:
                raise RuntimeError(f"{source}: 관측 연결 또는 JSON 수신 실패. VM과 관측 서비스 상태를 확인하세요.")
            yield source, event

    def close(self) -> None:
        self._closed.set()
        # 네 채널의 EOF를 먼저 보내고 관찰자가 종료할 시간을 함께 준다.
        for proc in self._processes:
            try:
                proc.stdin.close()
            except OSError:
                pass
        deadline = time.monotonic() + 3
        for proc in self._processes:
            try:
                proc.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            proc.stdout.close()
        for reader in self._threads:
            reader.join(timeout=1)
        self._processes.clear()
        self._threads.clear()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
