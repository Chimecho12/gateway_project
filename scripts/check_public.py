"""공개본 검사(GOV-PRV-03): 공개할 결과 파일에 개인정보·열쇠·비밀번호·내부 주소가 없는지, 대조군(경로 ①, 음성 대조) 결과가 들었는지 본다.

사용: python scripts/check_public.py [파일·폴더 ...] [--no-controls]
  인자를 주지 않으면 docs/observation 과 docs/path_comparison.md(지금 공개 후보)를 본다.
  --no-controls  대조군 포함 검사를 건너뛴다(결과 파일이 아닌 문서만 볼 때).
허용: 문서용 주소 대역(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)과 루프백, example.com·example.org 메일, 해시·HMAC 참조값.
종료 코드: 0 통과, 1 발견, 2 읽을 파일 없음. 찾은 값은 앞 몇 글자만 보여 준다(검사 결과가 또 하나의 유출이 되지 않게).
"""
from __future__ import annotations

import argparse
import ipaddress
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT = ("docs/observation", "docs/path_comparison.md")
SUFFIXES = {".md", ".json", ".txt", ".csv", ".html", ".log"}
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]

PATTERNS = [
    ("열쇠", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("열쇠", re.compile(r"AGE-SECRET-KEY-1[0-9A-Z]{20,}")),
    ("열쇠", re.compile(r"\"(?:private|private_key|secret|seed)\"\s*:\s*\"[A-Za-z0-9+/=_-]{16,}\"")),
    ("토큰", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("토큰", re.compile(r"\b(?:sk|pk)-[A-Za-z0-9_-]{20,}\b")),
    ("토큰", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("비밀번호", re.compile(r"(?i)\b(?:password|passwd|pwd|비밀번호)\s*[:=]\s*\S{4,}")),
    ("비밀번호", re.compile(r"(?i)\b(?:api[_-]?key|secret|token)\s*[:=]\s*[\"']?[A-Za-z0-9+/_-]{16,}")),
    ("개인정보", re.compile(r"\b\d{6}-[1-4]\d{6}\b")),  # 주민등록번호 꼴
    ("개인정보", re.compile(r"\b01[016789]-\d{3,4}-\d{4}\b")),  # 휴대전화 번호 꼴
    ("개인정보", re.compile(r"\b[A-Za-z0-9._%+-]+@(?!example\.(?:com|org|net)\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
]
IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,2})?(?![\d.])")
HOSTS = re.compile(r"\b[a-z0-9-]+\.(?:internal|corp|lan|intra)\b", re.I)

# 대조군: (설명, 파일 이름, 들어 있어야 하는 표시)
CONTROLS = [
    ("경로 ① 대조(AT01 H)", "fr_tst_05.md", "| H |"),
    ("음성 대조 AN01", "fr_tst_05.md", "AN01"),
    ("음성 대조 AN02~AN05", "fr_tst_05_later.md", "AN05"),
]


def files_of(targets: list[str]) -> list[Path]:
    out = []
    for t in targets:
        p = Path(t)
        p = p if p.is_absolute() else ROOT / p
        if p.is_dir():
            out += sorted(f for f in p.rglob("*") if f.is_file() and f.suffix.lower() in SUFFIXES)
        elif p.is_file():
            out.append(p)
    return out


def internal_address(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if any(ip in n for n in DOC_NETS) or ip.is_unspecified or ip.is_loopback:  # 루프백(127.x)은 어느 망도 드러내지 않는다
        return False
    return ip.is_private or ip.is_link_local


def shown(value: str) -> str:
    return value[:6] + "…" if len(value) > 6 else value


def scan_text(text: str) -> list[tuple[int, str, str]]:
    found = []
    for no, line in enumerate(text.splitlines(), 1):
        for kind, rx in PATTERNS:
            for m in rx.finditer(line):
                found.append((no, kind, shown(m.group(0))))
        for m in IPV4.finditer(line):
            if internal_address(m.group(1)):
                found.append((no, "내부 주소", m.group(1).rsplit(".", 2)[0] + ".x.x"))
        for m in HOSTS.finditer(line):
            found.append((no, "내부 주소", shown(m.group(0))))
    return found


def check(targets: list[str], controls: bool = True) -> tuple[list[str], int]:
    files = files_of(targets)
    if not files:
        return ["읽을 파일이 없다"], 2
    problems = []
    for f in files:
        try:
            text = f.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            problems.append(f"{f.name}: 읽지 못함(UTF-8 이 아님)")
            continue
        for no, kind, value in scan_text(text):
            problems.append(f"{f.name}:{no}: {kind} {value}")
    if controls:
        names = {f.name: f for f in files}
        for label, name, mark in CONTROLS:
            f = names.get(name)
            if f is None or mark not in f.read_text(encoding="utf-8"):
                problems.append(f"대조군 빠짐: {label}({name})")
    return problems, (1 if problems else 0)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("targets", nargs="*")
    ap.add_argument("--no-controls", action="store_true")
    a = ap.parse_args(argv)
    targets = a.targets or list(DEFAULT)
    problems, rc = check(targets, controls=not a.no_controls)
    for p in problems:
        print(f"[발견] {p}")
    if rc == 0:
        print(f"[통과] 파일 {len(files_of(targets))}개: 열쇠·비밀번호·개인정보·내부 주소 없음" + ("" if a.no_controls else ", 대조군 포함"))
    return rc


if __name__ == "__main__":
    sys.exit(main())
