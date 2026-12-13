"""시나리오 실행기.

사용: python -m lab.terminal.run list        시나리오 목록
      python -m lab.terminal.run A01         한 건 실행
      python -m lab.terminal.run basic       사전 설정이 필요 없는 시나리오 전부 실행하고 결과표 출력
      python -m lab.terminal.run A01 B01 ...  여러 건을 한 프로세스에서 실행하고 'ID 일치|불일치' 줄만 출력(하나라도 불일치면 종료 1)
"""
from __future__ import annotations

import argparse
import sys

from lab.terminal.client import ACTION_KO, MissingToken, Terminal
from lab.terminal.scenarios import BY_ID, SCENARIOS, Scenario


def matches(s: Scenario, action: str, codes: list[str]) -> bool:
    return action == s.expect_action and all(c in codes for c in s.expect_codes)


def run_one(t: Terminal, s: Scenario, verbose: bool = True) -> bool:
    reply = s.run(t)
    ok = matches(s, reply.action, reply.codes)
    if verbose:
        print(f"[{s.sid}] {s.title}")
        if s.requires:
            print(f"  사전 설정 : {s.requires} (가이드 Phase 9 참고)")
        print(f"  보낸 내용 : {s.sends}")
        print(f"  판정      : {reply.action} ({ACTION_KO.get(reply.action, '?')})   등급: {reply.grade or '-'}   경로: {reply.transport or '-'}")
        print(f"  코드      : {', '.join(reply.codes)}")
        for e in reply.explain:
            print(f"    {e['code']}: {e['meaning']}")
        for n in reply.notices:
            print(f"  근거 안내 : {n}")
        if reply.content:
            print(f"  AI 응답   : {reply.content}")
        if reply.evidence_check:
            print(f"  증거 대조 : {reply.evidence_check}")
        print(f"  기대      : {s.expect_action} / {', '.join(s.expect_codes)}  →  {'일치' if ok else '불일치'}")
    return ok


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("scenario", nargs="*", default=["list"])
    parser.add_argument("--experimenter", action="store_true", help="실험자 역할 토큰(N2SF_TOKEN_EXPERIMENTER)을 쓴다")
    args = parser.parse_args()
    ids = args.scenario or ["list"]
    arg = ids[0]
    if arg == "list":
        for s in SCENARIOS:
            print(f"{s.sid}  {s.title}" + (f"   [사전 설정: {s.requires}]" if s.requires else ""))
        return
    try:
        t = Terminal(experimenter=args.experimenter)
    except MissingToken as exc:
        print(f"토큰 없음: {exc}", file=sys.stderr)
        sys.exit(2)
    if len(ids) > 1:
        unknown = [i for i in ids if i not in BY_ID]
        if unknown:
            print(f"알 수 없는 시나리오: {', '.join(unknown)}")
            sys.exit(2)
        results = [(i, run_one(t, BY_ID[i], verbose=False)) for i in ids]
        for i, ok in results:
            print(f"{i} {'일치' if ok else '불일치'}")
        sys.exit(0 if all(ok for _, ok in results) else 1)
    if arg == "basic":
        rows = [(s, run_one(t, s, verbose=False)) for s in SCENARIOS if not s.requires]
        print(f"{'ID':<5}{'기대':<7}{'결과':<6} 제목")
        for s, ok in rows:
            print(f"{s.sid:<5}{s.expect_action:<7}{'일치' if ok else '불일치':<6} {s.title}")
        good = sum(1 for _, ok in rows if ok)
        print(f"합계: {good}/{len(rows)} 일치")
        sys.exit(0 if good == len(rows) else 1)
    if arg not in BY_ID:
        print(f"알 수 없는 시나리오: {arg}. 'list'로 목록을 확인하세요.")
        sys.exit(2)
    sys.exit(0 if run_one(t, BY_ID[arg]) else 1)


if __name__ == "__main__":
    main()
