"""gw core 컨테이너 안에서 사후 표본 감사 묶음·결과를 옮기는 도구(n2sf-vm.sh audit-out·audit-in·audit-status 가 docker exec 로 부른다).

봉인 저장소 볼륨(/data/audit, 소유자 uid 10001, 700)은 SSH 사용자가 읽을 수 없으므로 컨테이너 사용자(10001)로 tar 흐름만 주고받는다.
  out            dp/outbox 의 <sid>.bundle.age 와 .sha256(age 암호문)을 tar 로 표준 출력에. 다른 파일은 넣지 않는다
  in             표준 입력의 tar 에서 xfer-manifest.sha256 과 smp-YYYYMMDD-NNNN.result.json 만 dp/inbox 에 넣는다(해시 목록을 먼저,
                 같은 폴더 임시 파일 → 이름 바꾸기). 경로·링크·다른 이름·큰 파일(1 MiB 넘음)은 버리고 이름만 알린다
  status         outbox 묶음 수, inbox 대기·처리·거부 수(수치만)
폴더는 core 와 같은 환경 변수(N2SF_DP_DIR·N2SF_DP_OUTBOX·N2SF_DP_INBOX, 없으면 <N2SF_AUDIT_DIR>/dp/outbox·inbox)로 정한다.
원문·열쇠는 다루지 않는다(묶음은 암호문, 결과는 코드·해시·시간만).
"""
from __future__ import annotations

import io
import json
import os
import re
import sys
import tarfile
import tempfile
from pathlib import Path

SAMPLE = r"smp-\d{8}-\d{4}"
BUNDLE_NAME = re.compile(rf"^{SAMPLE}\.bundle\.age(\.sha256)?$")
RESULT_NAME = re.compile(rf"^{SAMPLE}\.result\.json$")
MANIFEST = "xfer-manifest.sha256"
MAX_BYTES = 1 << 20


def folders(env: dict | None = None) -> tuple[Path, Path]:
    env = os.environ if env is None else env
    base = Path(env.get("N2SF_DP_DIR") or Path(env.get("N2SF_AUDIT_DIR", "/data/audit")) / "dp")
    return Path(env.get("N2SF_DP_OUTBOX") or base / "outbox"), Path(env.get("N2SF_DP_INBOX") or base / "inbox")


def pack_outbox(outbox: Path, out) -> list[str]:
    names = sorted(p.name for p in outbox.glob("smp-*") if p.is_file() and BUNDLE_NAME.match(p.name)) if outbox.is_dir() else []
    with tarfile.open(fileobj=out, mode="w|") as tar:
        for name in names:
            data = (outbox / name).read_bytes()
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o600, int((outbox / name).stat().st_mtime)
            tar.addfile(info, io.BytesIO(data))
    return names


def _put(folder: Path, name: str, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".in-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, folder / name)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def unpack_inbox(src, inbox: Path) -> tuple[list[str], list[str]]:
    """tar 흐름에서 받을 파일만 inbox 에. (넣은 이름, 버린 이름)."""
    took: dict[str, bytes] = {}
    dropped: list[str] = []
    with tarfile.open(fileobj=src, mode="r|") as tar:
        for m in tar:
            name = m.name[2:] if m.name.startswith("./") else m.name
            if m.isdir() and name in ("", "."):
                continue
            ok = m.isfile() and "/" not in name and (name == MANIFEST or RESULT_NAME.match(name)) and m.size <= MAX_BYTES
            if not ok:
                dropped.append(name[:80])
                continue
            f = tar.extractfile(m)
            took[name] = f.read() if f is not None else b""
    inbox.mkdir(parents=True, exist_ok=True)
    order = sorted(took, key=lambda n: (n != MANIFEST, n))  # 해시 목록을 먼저 바꿔 넣는다(core 반입이 목록과 대조)
    for name in order:
        _put(inbox, name, took[name])
    return order, dropped


def status(outbox: Path, inbox: Path) -> dict:
    def count(folder: Path, pattern: str) -> int:
        return sum(1 for _ in folder.glob(pattern)) if folder.is_dir() else 0

    return {"outbox_bundles": count(outbox, "smp-*.bundle.age"), "inbox_waiting": count(inbox, "smp-*.result.json"),
            "inbox_processed": count(inbox / "processed", "smp-*.result.json"), "inbox_rejected": count(inbox / "rejected", "smp-*.result.json"),
            "manifest": (inbox / MANIFEST).is_file()}


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    outbox, inbox = folders()
    cmd = argv[0] if argv else ""
    if cmd == "out":
        names = pack_outbox(outbox, sys.stdout.buffer)
        print(f"묶음 파일 {len(names)}개", file=sys.stderr)
        return 0
    if cmd == "in":
        took, dropped = unpack_inbox(sys.stdin.buffer, inbox)
        print(f"inbox 에 넣음 {len(took)}개" + (f", 버림 {len(dropped)}개: {' '.join(dropped)}" if dropped else ""))
        return 0 if took and not dropped else 1
    if cmd == "status":
        print(json.dumps(status(outbox, inbox), ensure_ascii=False))
        return 0
    print("사용: python -m lab.tools.dp_xfer out|in|status", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
