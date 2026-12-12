"""판정 코드 사전(backend/common/codes.py, DR-SCH-10)과 사후 감사 결과 코드 사전(backend/common/codes_audit.py, FR-DPC-01)을
화면용 JSON 으로 내보낸다(NFR-MAI-02).

  python scripts/gen_ui_codes.py            frontend/shared/generated/verdict_codes.json·audit_codes.json 을 다시 쓴다
  python scripts/gen_ui_codes.py --check    생성물이 사전과 다르면 1 로 끝난다

화면의 판정 코드 배지(코드 → 의미·통제 ID)는 이 생성물만 읽는다. 사전을 고치면 이 스크립트를 다시 돌린다.
같은 대조를 testkit/scenarios/test_frontend.py 가 pytest 로 한다.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.common.codes import dictionary  # noqa: E402
from backend.common.codes_audit import audit_dictionary  # noqa: E402

OUT = ROOT / "frontend" / "shared" / "generated" / "verdict_codes.json"
AUDIT_OUT = ROOT / "frontend" / "shared" / "generated" / "audit_codes.json"


def render() -> str:
    return json.dumps(dictionary(), ensure_ascii=False, indent=2) + "\n"


def render_audit() -> str:
    return json.dumps(audit_dictionary(), ensure_ascii=False, indent=2) + "\n"


def main() -> int:
    outputs = ((OUT, render()), (AUDIT_OUT, render_audit()))
    if "--check" in sys.argv:
        for path, text in outputs:
            current = path.read_text(encoding="utf-8") if path.exists() else None
            if current != text:
                print(f"코드 사전과 화면 생성물이 다르다({path.name}): python scripts/gen_ui_codes.py", file=sys.stderr)
                return 1
        print("화면 생성물이 판정 코드 사전·감사 코드 사전과 같다.")
        return 0
    for path, text in outputs:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        print(f"썼음: {path.relative_to(ROOT).as_posix()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
