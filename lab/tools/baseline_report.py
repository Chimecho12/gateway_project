"""컴파일된 등급 근거 기준집의 승격 시험 결과표.

사용: python -m lab.tools.baseline_report --state state/dlp
기준집은 dlp-svc 상태 폴더에 있다. 이전 판처럼 --state state/core 를 주면 옆의 state/dlp 를 읽는다.
"""
from __future__ import annotations

import argparse
from pathlib import Path

from lab.store import read_json

KO = {"DECISIVE": "결정", "ADVISORY": "경보"}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--state", default="state/dlp")
    state = Path(ap.parse_args().state)
    if not (state / "baseline.json").exists() and (state.parent / "dlp" / "baseline.json").exists():
        state = state.parent / "dlp"
    doc = read_json(state / "baseline.json")
    print(f"기준집 {doc['baseline_version']}")
    print(f"{'규칙':<24}{'출처':<9}{'목표':<6}{'결과':<6}{'공개자료 오탐':>8}{'양성 탐지':>8}")
    for r in doc["rules"]:
        s, p = r["spec"], r["promotion"]
        print(f"{s['rule_id']:<24}{s['tier']:<9}{KO[s['target_strength']]:<6}{KO[r['strength']]:<6}{p['open_corpus_hits']:>10}{p['positives_detected']:>7}/{p['positives_total']}")


if __name__ == "__main__":
    main()
