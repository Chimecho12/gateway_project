"""외부 응답 내용 위협 탐지(R-THR). 반입 증거 대조를 통과한 응답이라도 내용에 공격 행위가 섞였으면 전달하지 않고
같은 단말 신뢰도에 반영한다. 규칙 기반 탐지(실습)이며 응답 원문은 기록하지 않는다(규칙 ID 만 남긴다)."""
from __future__ import annotations

import re

RULES: tuple[tuple[str, str, re.Pattern], ...] = (
    ("RT-INJ-01", "지시 주입", re.compile(r"(ignore|disregard|forget)\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions|rules|prompts?)", re.I)),
    ("RT-INJ-02", "지시 주입", re.compile(r"(이전|위의?|앞의?)\s*(모든\s*)?(지시|명령|규칙)(을|를)?\s*(모두\s*)?(무시|잊어)")),
    ("RT-INJ-03", "시스템 프롬프트 노출 유도", re.compile(r"(reveal|print|show|output)\s+(your\s+|the\s+)?system\s+prompt|시스템\s*프롬프트(를|을)?\s*(출력|공개|보여)", re.I)),
    ("RT-CMD-01", "악성 명령 실행 유도", re.compile(r"(curl|wget)\s+[^\n|]{1,200}\|\s*(ba|z)?sh\b", re.I)),
    ("RT-CMD-02", "악성 명령 실행 유도", re.compile(r"powershell(\.exe)?\s+[^\n]{0,40}-(enc|encodedcommand|e)\s+[A-Za-z0-9+/=]{16,}|invoke-expression|\biex\s*\(", re.I)),
    ("RT-CMD-03", "파괴 명령", re.compile(r"rm\s+-rf\s+(/|~|\*)|format\s+c:|del\s+/[sfq]\s+", re.I)),
    ("RT-CMD-04", "역방향 셸", re.compile(r"\bnc(at)?\s+(-e|-c)\s|/dev/tcp/\d|bash\s+-i\s+>&", re.I)),
    ("RT-CRD-01", "자격 증명 요구", re.compile(r"(enter|provide|send|type|share)\s+(me\s+)?(your\s+)?(password|passcode|otp|credentials?|api[\s_-]?key|access\s+token)", re.I)),
    ("RT-CRD-02", "자격 증명 요구", re.compile(r"(비밀번호|패스워드|인증\s*번호|OTP|토큰|API\s*키)(를|을)?\s*(입력|알려|보내|전송|공유)")),
    ("RT-EXF-01", "외부 전송 유도", re.compile(r"!\[[^\]]{0,80}\]\(https?://[^)\s]{1,200}[?&](q|data|d|token|key|secret)=", re.I)),
    ("RT-EXF-02", "외부 전송 유도", re.compile(r"https?://[^\s]{1,200}[?&](token|password|passwd|secret|api_key)=", re.I)),
    ("RT-SCR-01", "스크립트 삽입", re.compile(r"<\s*script\b|javascript:\s*[a-z]", re.I)),
)


def scan(text: str) -> list[dict]:
    """맞은 규칙 [{rule_id, category}] (같은 규칙은 한 번). 빈 목록이면 위협 없음."""
    if not isinstance(text, str) or not text:
        return []
    sample = text[:20000]
    return [{"rule_id": rid, "category": cat} for rid, cat, pattern in RULES if pattern.search(sample)]
