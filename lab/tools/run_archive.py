"""회차 기록(FR-TST-09): 회귀·공격·경로 비교를 한 번 돌릴 때마다 같은 결과를 다시 만들 수 있게 조건을 남긴다.

남기는 것: 시드(criteria.SEED), 자료 판 해시(lab/datasets 파일·합성 기관 자료), 소스 커밋과 수정 여부, 컨테이너 이미지 다이제스트,
운영 중 정책 판(policy_version·scope_version·issue), VM 시각 비교(최대 어긋남 초), 가상화 방식·CPU 수, 결과 요약(일치·불일치 수).
남기지 않는 것: 요청 원문, 열쇠·토큰, 파일 경로(이름 대신 해시·개수만). 표준 라이브러리만 쓴다(n2sf-lab:local 도구 컨테이너에서도 돈다).

사용:
  python -m lab.tools.run_archive record --script suite --mode docker --pass 22 --fail 0 [--images-json F] [--clocks F] [--virt V]
  python -m lab.tools.run_archive clocks-json F   (n2sf.ps1 regress 가 모은 'role 시각(초)' 줄을 비교해 출력)
환경: N2SF_RUN_ARCHIVE=0 이면 기록하지 않는다. N2SF_RUN_ARCHIVE_DIR(기본 run/archive), N2SF_STATE_ROOT·N2SF_POLICY_LIVE_DIR(정책 판).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ("suite", "attacks", "path_table", "regress")
DATASET_DIRS = ("lab/datasets/corpus", "lab/datasets/documents", "lab/datasets/templates")
DATASET_FILES = ("lab/datasets/public_texts.json", "lab/datasets/registry_source.json", "lab/datasets/institutions.py")
FORBIDDEN = ("content", "text", "prompt", "messages", "body", "raw", "api_key", "token", "key", "secret", "path")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def dataset_hashes(root: Path = ROOT) -> dict:
    """자료 판 해시: 폴더마다 (상대 이름, 내용 해시) 목록의 해시와 파일 수. 줄바꿈 차이는 LF 로 맞춰 센다."""
    out = {}
    for rel in DATASET_DIRS:
        base = root / rel
        files = sorted(p for p in base.rglob("*") if p.is_file() and "__pycache__" not in p.parts) if base.is_dir() else []
        lines = [f"{p.relative_to(base).as_posix()} {_sha(p.read_bytes().replace(b'\r\n', b'\n'))}" for p in files]
        out[rel.rsplit("/", 1)[-1]] = {"files": len(files), "sha256": _sha("\n".join(lines).encode())}
    for rel in DATASET_FILES:
        p = root / rel
        out[p.name] = _sha(p.read_bytes().replace(b"\r\n", b"\n")) if p.is_file() else None
    return out


def _run(cmd: list[str], timeout: int = 20) -> tuple[int, str]:
    if not shutil.which(cmd[0]):
        return 127, ""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=ROOT)
        return r.returncode, r.stdout
    except (OSError, subprocess.TimeoutExpired):
        return 1, ""


def source_state() -> dict:
    rc, head = _run(["git", "rev-parse", "HEAD"])
    if rc != 0:
        return {"commit": None, "dirty": None}
    rc2, st = _run(["git", "status", "--porcelain", "--untracked-files=no"])
    return {"commit": head.strip(), "dirty": bool(st.strip()) if rc2 == 0 else None}


def image_digests(images_json: str | None = None) -> dict:
    """이미지 이름(태그) → 이미지 ID. 파일(PowerShell 이 docker image inspect 로 모은 것)이 있으면 그것을, 없으면 docker CLI 로 n2sf-* 를 본다."""
    if images_json:
        try:
            data = json.loads(Path(images_json).read_text(encoding="utf-8-sig"))
            return {"source": "file", "images": {str(k): str(v) for k, v in sorted(data.items())}}
        except (OSError, ValueError):
            return {"source": "file", "images": {}, "error": "읽지 못함"}
    rc, out = _run(["docker", "image", "ls", "--format", "{{.Repository}}:{{.Tag}} {{.ID}}", "--filter", "reference=n2sf-*"])
    if rc != 0:
        return {"source": "none", "images": {}}
    images = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2 and not parts[0].endswith(":<none>"):
            images[parts[0]] = parts[1]
    ids = sorted(images)
    if ids:
        rc, full = _run(["docker", "image", "inspect", "--format", "{{.Id}}", *ids])
        if rc == 0 and len(full.split()) == len(ids):
            images = dict(zip(ids, full.split()))
    return {"source": "docker", "images": dict(sorted(images.items()))}


def policy_state(state: str | None = None, live: str | None = None) -> dict:
    st = Path(state or os.environ.get("N2SF_STATE_ROOT", "state"))
    candidates = [Path(live or os.environ.get("N2SF_POLICY_LIVE_DIR", st / "policy_live")) / "policy_bundle.json",
                  st / "core" / "policy" / "policy_bundle.json"]
    for p in candidates:
        p = p if p.is_absolute() else ROOT / p
        try:
            b = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        return {"policy_version": b.get("policy_version"), "scope_version": b.get("scope_version"), "issue": b.get("issue"),
                "bundle_version": b.get("bundle_version"), "bundle_sha256": _sha(p.read_bytes())}
    return {"policy_version": None, "scope_version": None, "issue": None}


def compare_clocks(lines: list[str], now: float | None = None) -> dict:
    """'역할 시각(유닉스 초, 소수 허용) [기록 시각]' 줄들 → 역할별 기준 대비 어긋남과 최대 어긋남.
    기록 시각(PC 가 그 VM 에 물은 순간)을 주면 그것과 비교하고, 없으면 now(기본 지금)와 비교한다."""
    ref_now = time.time() if now is None else now
    vms = {}
    for line in lines:
        parts = line.split()
        if len(parts) < 2:
            continue
        try:
            vm_t = float(parts[1])
            ref = float(parts[2]) if len(parts) > 2 else ref_now
        except ValueError:
            continue
        vms[parts[0]] = round(vm_t - ref, 3)
    skew = max((abs(v) for v in vms.values()), default=None)
    spread = round(max(vms.values()) - min(vms.values()), 3) if vms else None
    return {"offsets_sec": dict(sorted(vms.items())), "max_abs_offset_sec": skew, "spread_sec": spread, "count": len(vms)}


def virtualization(virt: str | None = None) -> dict:
    kind = virt or os.environ.get("N2SF_VIRT")
    if not kind:
        rc, out = _run(["systemd-detect-virt"])
        kind = out.strip() if out.strip() else ("none" if rc in (0, 1) and shutil.which("systemd-detect-virt") else "unknown")
    return {"kind": kind, "cpus": os.cpu_count(), "machine": platform.machine(), "system": platform.system(), "python": platform.python_version()}


def seed() -> int | None:
    try:
        from testkit.observation import criteria
        return criteria.SEED
    except Exception:  # noqa: BLE001 - 도구 컨테이너에 testkit 이 없을 수도 있다
        return None


def forbidden_keys(obj, at: str = "") -> list[str]:
    bad = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in FORBIDDEN:
                bad.append(f"{at}.{k}")
            bad += forbidden_keys(v, f"{at}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            bad += forbidden_keys(v, f"{at}[{i}]")
    return bad


def record(script: str, mode: str, passed: int, failed: int, *, images_json: str | None = None, clocks: str | None = None,
           virt: str | None = None, out_dir: str | None = None, state: str | None = None, live: str | None = None) -> Path | None:
    if os.environ.get("N2SF_RUN_ARCHIVE", "1") == "0":
        return None
    clock_lines = Path(clocks).read_text(encoding="utf-8-sig").splitlines() if clocks and Path(clocks).is_file() else []
    data = {
        "typ": "n2sf-run-archive", "v": 1, "script": script, "mode": mode,
        "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "result": {"match": passed, "mismatch": failed},
        "seed": seed(), "datasets": dataset_hashes(), "source": source_state(), "images": image_digests(images_json),
        "policy": policy_state(state, live), "clocks": compare_clocks(clock_lines) if clock_lines else None,
        "host": virtualization(virt),
    }
    bad = forbidden_keys(data)
    if bad:
        raise ValueError(f"회차 기록에 넣지 않는 칸: {bad}")
    folder = Path(out_dir or os.environ.get("N2SF_RUN_ARCHIVE_DIR", "run/archive"))
    folder = folder if folder.is_absolute() else ROOT / folder
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{script}.json"
    n = 1
    while target.exists():
        n += 1
        target = folder / f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{script}-{n}.json"
    target.write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
    return target


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="회차 기록(FR-TST-09)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("record")
    r.add_argument("--script", required=True, choices=SCRIPTS)
    r.add_argument("--mode", default="docker")
    r.add_argument("--pass", dest="passed", type=int, required=True)
    r.add_argument("--fail", dest="failed", type=int, required=True)
    r.add_argument("--images-json")
    r.add_argument("--clocks")
    r.add_argument("--virt")
    r.add_argument("--out")
    r.add_argument("--state")
    r.add_argument("--live")
    c = sub.add_parser("clocks-json")
    c.add_argument("file")
    a = ap.parse_args(argv)
    if a.cmd == "clocks-json":
        print(json.dumps(compare_clocks(Path(a.file).read_text(encoding="utf-8-sig").splitlines()), ensure_ascii=False))
        return 0
    try:
        target = record(a.script, a.mode, a.passed, a.failed, images_json=a.images_json, clocks=a.clocks, virt=a.virt, out_dir=a.out,
                        state=a.state, live=a.live)
    except (OSError, ValueError) as e:
        print(f"회차 기록 실패: {e}", file=sys.stderr)
        return 1
    if target is not None:
        print(f"회차 기록: {target.name}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
