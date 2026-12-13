"""책임 분담표 검사(GOV-ORG-01·02): docs/governance/raci.md 의 '책임 분담' 표에서 활동마다 A 가 정확히 하나인지 본다.

사용: python scripts/check_raci.py [파일] [--final]
  --final  확정 검사: '역할을 맡는 사람' 표의 이름 칸, 판(0 이 아닌 수), 확정일이 채워졌는지도 본다.
종료 코드: 0 통과, 1 위반, 2 표를 찾지 못함.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT = Path(__file__).resolve().parents[1] / "docs" / "governance" / "raci.md"
VALUES = {"R", "A", "C", "I", "A/R", "-"}


def table_after(lines: list[str], heading: str) -> list[list[str]]:
    """'## heading' 아래 첫 표의 행(머리줄 포함, 구분줄 제외)."""
    rows, inside, started = [], False, False
    for line in lines:
        if line.startswith("## "):
            if inside and started:
                break
            inside = line[3:].strip() == heading
            continue
        if not inside:
            continue
        s = line.strip()
        if s.startswith("|"):
            started = True
            cells = [c.strip() for c in s.strip("|").split("|")]
            if all(re.fullmatch(r":?-{3,}:?", c) for c in cells):
                continue
            rows.append(cells)
        elif started:
            break
    return rows


def check(text: str, final: bool = False) -> tuple[list[str], int]:
    lines = text.splitlines()
    rows = table_after(lines, "책임 분담")
    if len(rows) < 2:
        return ["'## 책임 분담' 아래 표가 없다"], 2
    head, body = rows[0], rows[1:]
    problems = []
    for r in body:
        if len(r) != len(head):
            problems.append(f"{r[0]}: 칸 수 {len(r)}(머리줄 {len(head)})")
            continue
        bad = [f"{head[i]}={v!r}" for i, v in enumerate(r[1:], 1) if v not in VALUES]
        if bad:
            problems.append(f"{r[0]}: 알 수 없는 값 {', '.join(bad)}")
        owners = [head[i] for i, v in enumerate(r[1:], 1) if "A" in v.split("/")]
        if len(owners) != 1:
            problems.append(f"{r[0]}: A 가 {len(owners)}개({', '.join(owners) or '없음'}). 활동마다 A 는 한 주체(GOV-ORG-02)")
        if not any("R" in v.split("/") for v in r[1:]):
            problems.append(f"{r[0]}: R(실행)이 없다")
    if final:
        people = table_after(lines, "역할을 맡는 사람")
        roles = set(head[1:])
        named = {p[0] for p in people[1:] if len(p) > 1 and p[1]}
        missing = sorted(roles - named)
        if missing:
            problems.append(f"이름이 비어 있는 역할: {', '.join(missing)}")
        m = re.search(r"^판:\s*(\d+)", text, re.M)
        if not m or int(m.group(1)) < 1:
            problems.append("판이 0 이다(확정하면 1 이상으로 올린다)")
        if not re.search(r"^확정일:\s*\d{4}-\d{2}-\d{2}", text, re.M):
            problems.append("확정일이 비어 있다")
    return problems, (1 if problems else 0)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("file", nargs="?", default=str(DEFAULT))
    ap.add_argument("--final", action="store_true")
    a = ap.parse_args(argv)
    try:
        text = Path(a.file).read_text(encoding="utf-8")
    except OSError as e:
        print(f"[실패] 읽지 못함: {e}")
        return 2
    problems, rc = check(text, a.final)
    activities = max(0, len(table_after(text.splitlines(), "책임 분담")) - 1)
    for p in problems:
        print(f"[위반] {p}")
    if rc == 0:
        print(f"[통과] 활동 {activities}개, 활동마다 A 하나" + (", 이름·판·확정일 채움" if a.final else ""))
    return rc


if __name__ == "__main__":
    sys.exit(main())
