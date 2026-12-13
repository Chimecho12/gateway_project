"""직접 질문 보내기. 원하는 문장과 자료로 요청을 만들어 게이트웨이의 판정을 본다.

사용: python -m lab.terminal.ask --text "교육 일정을 요약해 줘" --doc D-1001
옵션: --declare O|S|C|none   작성자 등급 선언(기본 O, none은 선언 없이 전송)
      --model ext-ai|int-ai  목적지(기본 ext-ai: 외부 AI)
      --transport ohttp|plain|ohttp-only(경로 ② 실험 정책일 때만)
요청은 Terminal.question(업무 단말 화면 lab.terminal.termui 와 같은 만들기)으로 만든다. 첨부 자료는 O 로 신고한다.
"""
from __future__ import annotations

import argparse

from lab import config
from lab.terminal.client import ACTION_KO, Terminal


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--text", required=True)
    ap.add_argument("--doc", action="append", default=[])
    ap.add_argument("--declare", default="O", choices=["O", "S", "C", "none"])
    ap.add_argument("--model", default=config.EXT_MODEL, choices=[config.EXT_MODEL, config.INT_MODEL])
    ap.add_argument("--transport", default="ohttp", choices=["ohttp", "plain", "ohttp-only"])
    a = ap.parse_args()
    t = Terminal()
    declare = None if a.declare == "none" else a.declare
    text = a.text.replace("\\n", "\n")
    for doc_id in a.doc:
        if doc_id not in t.documents:
            raise SystemExit(f"업무 단말에 없는 자료: {doc_id}. 가진 자료: {', '.join(sorted(t.documents))}")
    reply = t.send(t.question(text, a.doc, declare, a.model), transport=a.transport)
    print(f"판정 : {reply.action} ({ACTION_KO.get(reply.action, '?')})   등급: {reply.grade or '-'}   경로: {reply.transport or '-'}")
    print(f"코드 : {', '.join(reply.codes)}")
    for e in reply.explain:
        print(f"  {e['code']}: {e['meaning']}")
    if reply.sdpn:  # SDPN 하이브리드 배정(등급·단말 신뢰도)
        s = reply.sdpn
        print(f"SDPN : {s.get('decision')} · 처리 목적지 {reply.routed_dest or s.get('route') or '-'} · 단말 신뢰도 {s.get('trust')}")
    for n in reply.notices:
        print(f"근거 : {n}")
    if reply.content:
        print(f"응답 : {reply.content}")


if __name__ == "__main__":
    main()
