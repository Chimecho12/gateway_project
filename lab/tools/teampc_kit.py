"""팀 PC 꾸러미 만들기(가이드 Phase 2-3·4 를 돕는 스크립트 묶음). 팀 PC 로 USB 등으로 옮겨 dp_install.sh 로 설치한다.

꾸러미 = deploy/teampc 의 스크립트·dptools.py·models.json·requirements + lib/ 아래 dptools 가 쓰는 저장소 모듈 사본
(backend.audit 의 agefile·baseline·classify, backend.common 의 canonical·codes_audit·signing·tokenizer) + SHA256SUMS.
DeepProve 실행 파일·소스·가중치·열쇠·증명·모의 증명기(testkit/audit/mock_deepprove)는 넣지 않는다.

사용: python -m lab.tools.teampc_kit build --out <폴더>   (폴더가 비어 있거나 없어야 한다)
      python -m lab.tools.teampc_kit check <폴더>         (SHA256SUMS 대조, 넣으면 안 되는 이름 검사)
"""
from __future__ import annotations

import argparse
import hashlib
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "deploy" / "teampc"
LIB_MODULES = (
    "backend/__init__.py",
    "backend/audit/__init__.py", "backend/audit/agefile.py", "backend/audit/baseline.py", "backend/audit/classify.py",
    "backend/common/__init__.py", "backend/common/canonical.py", "backend/common/codes_audit.py", "backend/common/signing.py",
    "backend/common/tokenizer.py",
)
# 꾸러미에 들어가면 안 되는 것(DeepProve 산출물·열쇠·가중치·모의 증명기)
DENY = re.compile(r"(?i)(^|/)(deep-prove|extract-logits|bench-llm|mock_dp|mock_deepprove)|\.(pk|vk|age|agekey|bin|safetensors|pem)$|"
                  r"(^|/)(rng_seed|result_sign\.json|token)$|llm-proof-")
SUMS = "SHA256SUMS"


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def kit_files() -> list[tuple[Path, str]]:
    files = [(p, p.name) for p in sorted(SRC.iterdir()) if p.is_file() and p.suffix in (".sh", ".py", ".json", ".txt", ".md")]
    files += [(ROOT / rel, f"lib/{rel}") for rel in LIB_MODULES]
    return files


def build(out: Path) -> list[str]:
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"꾸러미 폴더가 비어 있지 않다: {out}")
    names = []
    for src, rel in kit_files():
        if DENY.search(rel):
            raise SystemExit(f"꾸러미에 넣지 않는 이름: {rel}")
        target = out / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        data = src.read_bytes().replace(b"\r\n", b"\n")  # 팀 PC(리눅스)에서 도는 스크립트는 LF
        target.write_bytes(data)
        if rel.endswith(".sh") or rel == "dptools.py":
            target.chmod(0o755)
        names.append(rel)
    lines = [f"{_sha(out / n)}  {n}" for n in sorted(names)]
    (out / SUMS).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return sorted(names)


def check(folder: Path) -> list[str]:
    problems = []
    sums = folder / SUMS
    if not sums.is_file():
        return [f"{SUMS} 가 없다"]
    listed = {}
    for line in sums.read_text(encoding="utf-8").splitlines():
        digest, _, name = line.partition("  ")
        listed[name] = digest
    actual = {p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file() and p.name != SUMS and "__pycache__" not in p.parts}
    for name in sorted(actual - set(listed)):
        problems.append(f"목록에 없는 파일: {name}")
    for name, digest in sorted(listed.items()):
        p = folder / name
        if not p.is_file():
            problems.append(f"없는 파일: {name}")
        elif _sha(p) != digest:
            problems.append(f"해시 불일치: {name}")
        if DENY.search(name):
            problems.append(f"넣지 않는 이름: {name}")
    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--out", required=True)
    c = sub.add_parser("check")
    c.add_argument("folder")
    a = ap.parse_args(argv)
    if a.cmd == "build":
        names = build(Path(a.out))
        print(f"꾸러미 {len(names)}개 파일 + {SUMS}: {a.out}")
        print("팀 PC 에서: cd <꾸러미> && sha256sum -c SHA256SUMS && sudo -v && bash dp_install.sh")
        return 0
    problems = check(Path(a.folder))
    for p in problems:
        print(f"[실패] {p}")
    if not problems:
        print("[통과] 꾸러미 해시·이름")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
