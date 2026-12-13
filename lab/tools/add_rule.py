"""등급 근거 기준집 원본에 규칙을 추가한다. 추가한 뒤 프로비저닝을 다시 하면 승격 시험이 자동으로 돌아간다.

경보 규칙 : python -m lab.tools.add_rule --id AGY-BUDGET --title "예산 편성 초안" --pattern "예산[ ]*편성[ ]*초안" --grade S --law "기관 비공개 세부기준(정보공개법 제9조제1항제5호)"
결정 후보 : 위에 --decisive 와 --positive "양성 예시 문장"(여러 번 가능)을 더한다.
            결정 후보는 공개(O) 자료에서 한 번도 걸리지 않고 양성 예시를 모두 잡아야 결정 규칙이 된다.
"""
from __future__ import annotations

import argparse
import re

from backend.dlp.engines.baseline.baseline import SOURCE_PATH
from lab.store import read_json, write_json


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--id", required=True)
    ap.add_argument("--title", required=True)
    ap.add_argument("--pattern", required=True, help="정규식")
    ap.add_argument("--grade", required=True, choices=["S", "C"])
    ap.add_argument("--law", required=True, action="append", help="법적 근거(여러 번 쓰면 순서대로 연결)")
    ap.add_argument("--decisive", action="store_true")
    ap.add_argument("--positive", action="append", default=[])
    a = ap.parse_args()
    re.compile(a.pattern)
    if a.decisive and not a.positive:
        raise SystemExit("결정 후보에는 --positive 예시가 하나 이상 필요합니다.")
    source = read_json(SOURCE_PATH)
    if any(r["rule_id"] == a.id for r in source["rules"]):
        raise SystemExit(f"이미 있는 규칙 ID: {a.id}")
    source["rules"].append({
        "rule_id": a.id, "title": a.title, "tier": "AGENCY", "target_strength": "DECISIVE" if a.decisive else "ADVISORY",
        "grade": a.grade, "pattern": a.pattern, "legal_chain": a.law, "positives": a.positive,
    })
    write_json(SOURCE_PATH, source)
    print(f"추가함: {a.id}. 프로비저닝을 다시 실행하면 승격 시험 결과를 볼 수 있습니다.")


if __name__ == "__main__":
    main()
