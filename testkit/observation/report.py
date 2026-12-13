"""결과 파일 쓰기(docs/observation/<이름>.json 과 .md). 원문·식별자 원값은 넣지 않는다."""
from __future__ import annotations

import json
from pathlib import Path

OUT_DIR = Path("docs") / "observation"
BANNER = "시험 관측 자료: 실제 운영에서는 볼 수 없음. 실험자가 시험 환경에서만 모은 결과다."
JUDGE = {"met": "기준 충족", "not_met": "기준 미충족", "precondition": "전제 미충족"}

# 결과 JSON 에 들어가면 안 되는 열쇠(화면의 frontend/shared/api.ts RAW_FIELDS 와 같은 뜻)
FORBIDDEN_KEYS = {"messages", "content", "prompt", "text", "texts", "raw", "raw_text", "body", "user_text", "plaintext", "preview",
                  "matched_text", "snippet", "sub", "terminal_id", "user_id", "request_id", "api_key", "authorization"}


def forbidden_keys(value: object, path: str = "$") -> list[str]:
    found: list[str] = []
    if isinstance(value, dict):
        for k, v in value.items():
            if k in FORBIDDEN_KEYS:
                found.append(f"{path}.{k}")
            found += forbidden_keys(v, f"{path}.{k}")
    elif isinstance(value, list):
        for i, v in enumerate(value):
            found += forbidden_keys(v, f"{path}[{i}]")
    return found


def table(header: list[str], rows: list[list[object]]) -> list[str]:
    def cell(v: object) -> str:
        return str(v).replace("|", "\\|").replace("\n", " ")

    return ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)] + ["| " + " | ".join(cell(v) for v in r) + " |" for r in rows]


def write(name: str, data: dict, lines: list[str], out_dir: Path = OUT_DIR) -> tuple[Path, Path]:
    bad = forbidden_keys(data)
    if bad:
        raise ValueError(f"결과에 원문·식별자 칸이 있다: {bad}")
    out_dir.mkdir(parents=True, exist_ok=True)
    jp, mp = out_dir / f"{name}.json", out_dir / f"{name}.md"
    jp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    body = "\n".join(lines).rstrip("\n")  # 끝 빈 줄 없이 줄바꿈 하나로 끝낸다(git diff --check)
    mp.write_text(body + "\n", encoding="utf-8", newline="\n")
    return jp, mp
