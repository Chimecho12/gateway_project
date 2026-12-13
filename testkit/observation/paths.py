"""경로 비교 결과(.run/attacks/results.jsonl, scripts/path_table.sh)를 시험 관측 탭이 읽는 JSON 으로 바꾼다(NFR-USE-03 셋째 가시화).

같은 공격을 경로 ②와 ③에서 보냈을 때 판정이 어떻게 바뀌는지 보인다. 요청 참조값은 싣지 않는다.
  python -m testkit.observation.paths
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from lab.terminal.attack import ATTACKS, RESULTS
from testkit.observation import report

AIDS = ("R01", "R02", "R03", "C06", "C07")


def _cell(r: dict | None) -> str:
    if r is None:
        return "-"
    return "통과(탐지 못함)" if r["action"] == "PASS" else f"{r['action']} {', '.join(r['codes'])}"


def build(rows: list[dict]) -> dict:
    rows = [r for r in rows if r.get("tag") == "path-table"]
    latest = {(r["aid"], r["path"]): r for r in rows}
    out = []
    for aid in AIDS:
        a = ATTACKS[aid]
        r2, r3 = latest.get((aid, "ohttp-only")), latest.get((aid, "ohttp"))
        out.append({"aid": aid, "title": a.title, "path2": _cell(r2), "path3": _cell(r3),
                    "expect3": f"{a.expect_action} {', '.join(a.expect_codes)}", "ok": bool(r2 and r3 and r2["ok"] and r3["ok"])})
    pvs = sorted({r["policy_version"] for r in rows if r.get("policy_version")})
    return {"generated_at": round(time.time(), 3), "policy_version": ", ".join(pvs) or None, "rows": out}


def markdown(d: dict) -> list[str]:
    rows = [[r["aid"], r["title"], r["path2"], r["path3"], r["expect3"], "일치" if r["ok"] else "불일치"] for r in d["rows"]]
    return ["# 경로를 바꾸면 같은 공격의 판정이 바뀐다", "", f"> {report.BANNER}", "",
            "scripts/path_table.sh 결과에서 만든다(docs/path_comparison.md 와 같은 자료). OHTTP 보호는 AI 쪽 게이트웨이가 캡슐을 여는 곳에서 끝나므로,",
            "노드 쪽 공격은 경로 ③의 확인서·처리 증거 대조로만 드러난다.", "",
            *report.table(["공격", "내용", "경로 ②", "경로 ③", "③ 기대", "일치"], rows), "", f"정책 판: {d['policy_version'] or '-'}"]


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--results", default=str(RESULTS))
    ap.add_argument("--out", default=str(report.OUT_DIR))
    a = ap.parse_args()
    path = Path(a.results)
    rows = [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()] if path.exists() else []
    d = build(rows)
    report.write("path_comparison", d, markdown(d), Path(a.out))
    for r in d["rows"]:
        print(f"{r['aid']:<4} ② {r['path2']:<16} ③ {r['path3']:<20} {'일치' if r['ok'] else '불일치'}")


if __name__ == "__main__":
    main()
