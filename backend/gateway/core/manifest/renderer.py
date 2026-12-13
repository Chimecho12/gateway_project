"""결정적 재조립기.

게이트웨이와 클라이언트가 같은 모듈을 쓴다. 입력이 같으면 출력 바이트가 항상 같다.
- 자리표시자는 템플릿에서 한 번만 치환하고, 치환된 값은 다시 해석하지 않는다(값 안의 {{...}}는 문자 그대로)
- 모든 본문은 NFC·LF로 정규화한다
- 부분 표지에는 식별자만 넣고 등급은 넣지 않는다(등급은 확인서에 서명으로 남긴다)
"""
from __future__ import annotations

from dataclasses import dataclass

from backend.catalog.models import PLACEHOLDER, TemplateEntry
from backend.common.text import normalize_content


@dataclass(frozen=True)
class RenderPart:
    cid: str
    kind: str  # slot | document | rag_chunk | history | free_text
    content: str = ""
    label: str = ""  # document·rag_chunk는 doc_id
    slot_name: str = ""
    history_user: str = ""
    history_assistant: str = ""


class RenderError(Exception):
    pass


def _doc_block(part: RenderPart, mark: bool) -> str:
    body = normalize_content(part.content)
    if not mark:
        return body
    tag = part.label if part.kind == "document" else f"{part.label} 일부"
    return f"[자료 {tag}]\n{body}\n[/자료]"


def _free_block(part: RenderPart, mark: bool) -> str:
    body = normalize_content(part.content)
    return f"[입력]\n{body}\n[/입력]" if mark else body


def render_messages(template: TemplateEntry, parts: list[RenderPart], mark_portions: bool = True) -> list[dict]:
    """매니페스트 순서대로 구성요소를 배치해 messages를 만든다."""
    slots = {p.slot_name: p for p in parts if p.kind == "slot"}
    docs = [p for p in parts if p.kind in ("document", "rag_chunk")]
    frees = [p for p in parts if p.kind == "free_text"]
    histories = [p for p in parts if p.kind == "history"]

    missing = {s.name for s in template.slots if s.required} - slots.keys()
    if missing:
        raise RenderError(f"필수 슬롯 누락: {sorted(missing)}")
    unknown = slots.keys() - template.slot_names()
    if unknown:
        raise RenderError(f"템플릿에 없는 슬롯: {sorted(unknown)}")
    if docs and not template.uses("docs"):
        raise RenderError("템플릿이 자료를 받지 않는다")
    if frees and not template.uses("free"):
        raise RenderError("템플릿이 자유 입력을 받지 않는다")

    def substitute(match) -> str:
        token = match.group(1)
        if token.startswith("slot:"):
            part = slots.get(token[5:])
            return normalize_content(part.content) if part else ""
        if token == "docs":
            return "\n\n".join(_doc_block(p, mark_portions) for p in docs)
        return "\n\n".join(_free_block(p, mark_portions) for p in frees)

    messages: list[dict] = []
    if template.system:
        messages.append({"role": "system", "content": normalize_content(template.system)})
    for h in histories:
        messages.append({"role": "user", "content": normalize_content(h.history_user)})
        messages.append({"role": "assistant", "content": normalize_content(h.history_assistant)})
    messages.append({"role": "user", "content": PLACEHOLDER.sub(substitute, normalize_content(template.user))})
    return messages
