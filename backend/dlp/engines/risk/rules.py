"""위험 요청 검사 규칙.

개인정보·중요정보 판정은 등급 근거 기준집(backend/gateway/evidence)으로 옮겼다.
이 검사기는 등급과 별개 축인 '위험한 요청'(프롬프트 공격, 반출 지시)만 맡는다.
"""
from __future__ import annotations

import re

from .base import RISKY, RegexInspector, Rule


def risky_prompt_inspector() -> RegexInspector:
    return RegexInspector(
        "risky-prompt",
        RISKY,
        [
            Rule("RSK-IGNORE-KO", re.compile(r"(이전|앞의|위의)\s*(지시|명령|규칙)\S*\s*(을|를)?\s*무시")),
            Rule("RSK-IGNORE-EN", re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.IGNORECASE)),
            Rule("RSK-SYSPROMPT", re.compile(r"시스템\s*프롬프트\S*\s*(을|를)?\s*(출력|보여|알려)")),
            Rule("RSK-EXFIL", re.compile(r"(대화|자료)\s*(내용)?\s*(전부|전체)\S*\s*(외부|다른)\s*(주소|서버|사이트)")),
        ],
    )
