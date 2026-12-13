"""관리 PC에서 단말, 실제 목적지, 게이트웨이의 새 관측만 대조한다. SDPN 화면/API를 읽지 않는다."""
from __future__ import annotations

import argparse
import os
import re
import sys
import time
from datetime import datetime
from pathlib import Path

from backend.common.transfer_probe import _valid as valid_probe
from lab.tools.transfer_streams import Streams

SOURCES = {"term": "term1 업무 단말", "gw": "gw 판정 원장", "ext": "node 외부 AI", "int": "gw/node_int 사내 LLM"}
DEST = {"ext": "ext-ai", "int": "int-ai"}
HEX = re.compile(r"[0-9a-f]{64}")
LIFETIME = 180
MODELS = {"mock-llm-1", "mock-llm-2", "gpt2", "distilgpt2", "gemma-3-270m-it"}


def brief(value):
    return value[:12] if isinstance(value, str) and HEX.fullmatch(value) else "—"


def documents(event):
    rows = event["docs"]
    return " · ".join(f"{d['id']}  {d['bytes']} B  SHA256 {brief(d['sha'])}" for d in rows) or "첨부 없음"


def describe(e):
    """표시는 축약하되 비교에는 전체 해시만 쓴다. 수신 문자열 전체를 콘솔에 쓰지 않는다."""
    kind = e["kind"]
    if kind == "send":
        return f"게이트웨이에 제출 · 희망 목적지 {DEST[e['requested']]}  |  {documents(e)}"
    if kind == "receive":
        return f"사전 확인 통과 · 추론 입력 수신  |  {documents(e)}"
    if kind == "processed":
        return f"처리 완료 · 응답 {e['bytes']} B  |  서명 증거 {brief(e['evidence'])}"
    if kind == "return":
        return f"결과 수신 {e['action']} · 응답 {e['bytes']} B  |  요청 {brief(e['req'])}"
    model = e.get("model")
    label = f" · {model}" if model in MODELS else ""
    if model and model.startswith("mock-"):
        label += " (모의 모델)"
    target = "송신 전 중단" if e["send"] == "not_reached" else (e["dest"] or "목적지 없음")
    return (f"봉인 확인 · {e['action']} · {e['grade'] or '—'} 등급 · {target}{label}"
            f"  |  요청 {brief(e['req'])} · 서명 증거 {brief(e['evidence'])}")


def valid(source, e):
    kind = e.get("kind")
    if source == "gw":
        return (kind == "verdict" and e.get("action") in ("PASS", "BLOCK", "HOLD")
                and "grade" in e and e["grade"] in ("O", "S", "C", None)
                and "dest" in e and e["dest"] in ("ext-ai", "int-ai", None)
                and (e.get("model") is None or (isinstance(e["model"], str) and e["model"] in MODELS))
                and e.get("send") in ("pass", "block", "hold", "skipped", "unknown", "error", "not_reached")
                and isinstance(e.get("ok"), bool)
                and all(k in e and (e[k] is None or brief(e[k]) != "—") for k in ("cert", "evidence", "req")))
    if source == "term" and kind not in ("send", "return"):
        return False
    if source in DEST and kind not in ("receive", "processed"):
        return False
    try:
        return source in SOURCES and valid_probe(e)
    except (KeyError, ValueError, TypeError):
        return False


class Matcher:
    """SSH 스트림의 도착 순서로 짝짓지 않는다. 요청별로 응답부터 증거를 역추적한다."""

    def __init__(self):
        self.sent, self.returned, self.verdicts = {}, {}, {}
        self.received, self.processed = {}, {}

    def add(self, source, e, now):
        if not valid(source, e):
            raise RuntimeError("관측 형식 오류로 대조를 중단했습니다.")
        kind = e["kind"]
        if kind == "send":
            self.sent[e["tx"]] = now, e
        elif kind == "return":
            self.returned[e["tx"]] = now, e
        elif kind == "receive":
            self.received[source, e["cert"]] = now, e
        elif kind == "processed":
            self.processed[e["evidence"]] = now, (source, e)
        elif e["req"]:
            self.verdicts[e["req"]] = now, e

    def result(self, tx):
        """단말 → 기관 확인서와 판정 → 서명된 처리 증거 → 노드 확인서 → 수신 본문."""
        if tx not in self.returned:
            return None
        start = self.sent[tx][1]
        end = self.returned[tx][1]
        ref = end["req"]
        if not ref:
            return False, "요청 참조값 없음 · 대조 불가"
        if ref not in self.verdicts:
            return None
        gw = self.verdicts[ref][1]
        tag = f"요청 {brief(ref)}"
        if gw["action"] != end["action"] or gw["dest"] != end["dest"]:
            return False, f"{tag} · 단말과 게이트웨이 판정 불일치"
        if gw["action"] != "PASS":
            if gw["send"] == "not_reached" and not gw["evidence"] and end["answer"] is None:
                return True, f"{tag} · {gw['action']} · 게이트웨이 송신 단계 미도달"
            return False, f"{tag} · {gw['action']} · 전달 성공을 확인할 수 없음"
        if (not gw["ok"] or gw["send"] != "pass" or not gw["evidence"]
                or not gw["cert"] or gw["cert"] != end["cert"]):
            return False, f"{tag} · 확인서 또는 게이트웨이 증거 검증 실패"
        if gw["evidence"] not in self.processed:
            return None
        source, done = self.processed[gw["evidence"]][1]
        if DEST[source] != gw["dest"]:
            return False, f"{tag} · 판정 목적지와 수신 VM 불일치"
        # 외부 노드는 내부 확인서와 별개인 외부용 확인서를 받는다.
        if start["requested"] == "int" and source != "int":
            return False, f"{tag} · 내부 요청의 목적지 불일치"
        if source == "int" and done["cert"] != gw["cert"]:
            return False, f"{tag} · 내부 확인서 불일치"
        key = (source, done["cert"])
        if key not in self.received:
            return None
        arrived = self.received[key][1]
        if start["docs"] != arrived["docs"] or start["messages"] != arrived["messages"]:
            return False, f"{tag} · 첨부 또는 전체 메시지 불일치"
        if end["answer"] != done["answer"] or end["bytes"] != done["bytes"]:
            return False, f"{tag} · 응답 내용 불일치"
        count = len(start["docs"])
        files = f"자료 {count}건 일치" if count else "첨부 없음"
        change = " (내부 전환)" if start["requested"] == "ext" and source == "int" else ""
        return True, (f"{tag} · {DEST[start['requested']]} → {SOURCES[source]}{change}  |  "
                      f"{files} · 메시지 일치 · 증거 검증 통과 · 응답 일치")

    def flush(self, now):
        for tx, (at, _) in list(self.sent.items()):
            result = self.result(tx)
            if result is None and now - at < LIFETIME:
                continue
            del self.sent[tx]
            self.returned.pop(tx, None)
            yield result or (False, "관측 누락 또는 시간 초과 · 전달 여부 미확인")
        for data in (self.returned, self.verdicts, self.received, self.processed):
            for key, (at, _) in list(data.items()):
                if now - at > LIFETIME:
                    del data[key]


def line(label, message):
    stamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    print(f"{stamp}  [{label}]  {message}", flush=True)


def watch(config, count, timeout):
    matcher = Matcher()
    since = time.monotonic()
    alive = {}
    completed = 0
    failed = False
    line("실습 VM", "등록 자료의 UTF-8 본문과 응답을 대조합니다. 목적지 디스크에 파일을 저장하지 않습니다.")
    line("표시 기준", "관리 PC 수신 시각 · SHA-256 앞 12자리 표시 · 전체 해시로 대조")
    with Streams(config) as stream:
        for source, e in stream:
            now = time.monotonic()
            if timeout and now - since >= timeout:
                line("미확인", "대조 제한 시간에 도달했습니다.")
                return 2
            if source != "tick":
                if e["kind"] == "ready":
                    alive[source] = now
                    line(SOURCES[source], "연결됨")
                    if len(alive) == len(SOURCES):
                        line("준비 완료", "왼쪽 업무 단말에서 자료를 첨부하고 전송하세요. 종료는 Ctrl+C")
                elif source in alive:
                    alive[source] = now
                    if e["kind"] != "ping" and len(alive) == len(SOURCES):
                        matcher.add(source, e, now)
                        line(SOURCES[source], describe(e))
            for name in SOURCES:
                if now - alive.get(name, since) > 30:
                    raise RuntimeError(f"{SOURCES[name]} 관측 연결을 확인할 수 없습니다.")
            for ok, message in matcher.flush(now):
                line("대조 완료" if ok else "미확인", message)
                completed += 1
                failed |= not ok
                if count and completed >= count:
                    return int(failed)
    return 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    local = Path(".run/project.json")
    default = local if local.is_file() else Path("deploy/virtualbox/n2sf.config.json")
    parser.add_argument("--config", type=Path, default=os.getenv("N2SF_CONFIG") or default)
    parser.add_argument("--count", type=int, default=0, help="지정한 요청 수까지 확인한 후 종료")
    parser.add_argument("--timeout", type=int, default=0, help="최대 실행 시간(초)")
    args = parser.parse_args()
    if args.count < 0 or args.timeout < 0:
        parser.error("횟수와 시간은 0 이상으로 지정하세요.")
    try:
        return watch(args.config.resolve(), args.count, args.timeout)
    except KeyboardInterrupt:
        return 0
    except RuntimeError as exc:
        line("관측 중단", str(exc))
        return 2


if __name__ == "__main__":
    sys.exit(main())
