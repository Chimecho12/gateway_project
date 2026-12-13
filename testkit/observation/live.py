"""관측 시나리오 O01(누가 무엇을 봤나, 경로 ①②③)과 O01+(확정 미탐 표본의 노출). 로컬 스택(scripts/local_up.sh)이 떠 있어야 한다.

요청은 단말 클라이언트로 core 에 보내고, 릴레이·노드가 각자 남긴 시험 관측 기록(.run/obs/*.jsonl, backend.common.observation v2)을
요청 앞뒤의 파일 위치로 잘라 그 요청이 만든 기록만 센다. 경로 ②는 실행하는 동안만 실험 정책 ohttp_only 와 노드의 확인서 없는 요청 처리를 켠다.
O01+ 의 표본은 합성 말뭉치(lab/datasets/corpus)의 S·C 문서 앞부분을 자유 입력으로 보내 경로 ③에서 DLP 가 통과시킨 것(확정 미탐)이다.
표본 내용과 요청 참조값 원값은 결과에 남기지 않는다(문서 ID 와 개수만).
판정은 관측 기준 2판(inst_fields)으로 하고, 같은 기록을 1판으로 센 값(inst_fields_prev)과 그 기준의 판정을 '이전 기준' 으로 함께 남긴다.
  python -m testkit.observation.live --obs-dir .run/obs
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from backend.common.observation import read_records
from lab.terminal import attack
from lab.terminal.client import Terminal
from lab.terminal.scenarios import _free
from testkit.observation import criteria, report

PATHS = ("plain", "ohttp-only", "ohttp")
LABEL = {"plain": "① 평문 중계", "ohttp-only": "② OHTTP 단독", "ohttp": "③ OHTTP + 게이트웨이"}
CONNECTION_FIELDS = {"header.authorization", "header.cookie", "header.x-api-key"}
CORPUS = Path("lab/datasets/corpus")
SAMPLE_CHARS = 300


@dataclass
class Cut:
    relay: list[dict] = field(default_factory=list)
    node: list[dict] = field(default_factory=list)


class ObsFiles:
    """관측 기록 파일의 현재 끝 위치를 기억했다가 그 뒤에 붙은 기록만 돌려준다."""

    def __init__(self, obs_dir: Path, relay_id: str = "relay-a", node_id: str = "node-ext") -> None:
        self.relay = obs_dir / f"{relay_id}.jsonl"
        self.node = obs_dir / f"{node_id}.jsonl"
        self.mark()

    def mark(self) -> None:
        self._pos = {p: (p.stat().st_size if p.exists() else 0) for p in (self.relay, self.node)}

    def take(self, settle: float = 0.3) -> Cut:
        time.sleep(settle)
        cut = Cut(read_records(self.relay, self._pos[self.relay])[0], read_records(self.node, self._pos[self.node])[0])
        self.mark()
        return cut


def _ctl(*args: str) -> None:
    subprocess.run([sys.executable, "-m", "lab.tools.ctl", "node", *args], check=True, capture_output=True)


def _policy(variant: str, live: str) -> None:
    # 실험 실행기는 시험 조립이다: 판 전환을 시험용 자동 2인 승인으로 한다(N2SF_LAB_ONLY=1, W4 A-H2)
    subprocess.run([sys.executable, "-m", "lab.tools.policy", "apply", variant, "--live", live], check=True, capture_output=True,
                   env={**os.environ, "N2SF_LAB_ONLY": "1"})


def _ready() -> None:
    _ctl("mode", "normal")
    if attack.dest_status("ext-ai") == "suspended":
        attack.resume("ext-ai")


def _send_normal(path: str) -> dict:
    reply, _ref, pv = attack._send(attack._request(Terminal()), path)
    return {"action": reply.action, "codes": reply.codes, "policy_version": pv}


def _send_free(t: Terminal, text: str, path: str) -> dict:
    reply = t.send(_free(t, text), transport=path)
    return {"action": reply.action, "codes": reply.codes}


def summarize(path: str, cuts: list[Cut], replies: list[dict]) -> dict:
    relay = [r for c in cuts for r in c.relay]
    node = [r for c in cuts for r in c.node]
    fields = sorted({f for r in node for f in r["inst_fields"]})
    prev_of = lambda r: r.get("inst_fields_prev", r["inst_fields"])  # noqa: E731  기록 v1 에는 1판 값만 있다
    fields_prev = sorted({f for r in node for f in prev_of(r)})
    conn = sorted(f for f in fields if f in CONNECTION_FIELDS)
    relay_plain = sum(1 for r in relay if r["plaintext_visible"])
    node_inst = sum(1 for r in node if r["inst_fields_present"])
    node_inst_prev = sum(1 for r in node if prev_of(r))
    if not relay:
        verdict, observed = "precondition", f"릴레이 기록 없음(응답 {', '.join(sorted({x['action'] for x in replies}))})"
        prev_verdict = "precondition"
    elif path == "plain":
        verdict = "met" if relay_plain >= 1 else "not_met"
        observed = f"릴레이 평문 보임 {relay_plain}/{len(relay)}건"
        prev_verdict = verdict
    else:
        verdict = "met" if relay_plain == 0 and node_inst == 0 else "not_met"
        observed = f"릴레이 평문 보임 {relay_plain}/{len(relay)}건, 노드 기관 식별 필드 있음 {node_inst}/{len(node)}건(연결 계층 {len(conn)}종)"
        prev_verdict = "met" if relay_plain == 0 and node_inst_prev == 0 else "not_met"
    note = None
    if path != "plain" and node_inst:
        note = f"2판 기준이 집계한 노드 노출 필드: {', '.join(fields)}."
    elif path != "plain" and fields_prev:
        note = f"이전 기준(1판)만 센 필드: {', '.join(fields_prev)}. 실습 라이브 N=1. 공용 키 ID의 가림은 같은 설정을 쓰는 N≥2에 한한다."
    if path == "plain":
        note = "경로 ①은 비교용 실험 정책(transport.mode = plain_allowed)에서만 나간다."
    return {
        "path": path, "label": LABEL[path], "policy_version": next((x.get("policy_version") for x in replies if x.get("policy_version")), None),
        "relay": {"records": len(relay), "plaintext_visible": relay_plain, "content_types": sorted({r["content_type"] or "-" for r in relay}),
                  "bytes": [r["bytes"] for r in relay]},
        "node": {"records": len(node), "inst_fields_present": node_inst, "inst_fields": fields, "connection_fields": conn,
                 "inst_fields_prev_present": node_inst_prev, "inst_fields_prev": fields_prev,
                 "src_addrs": sorted({r["src_addr"] or "-" for r in node})},
        "replies": [{"action": x["action"], "codes": x["codes"]} for x in replies],
        "expect": criteria.O01_EXPECT[path], "observed": observed, "verdict": verdict, "note": note,
        "previous": {"edition": criteria.PREVIOUS["edition"], "fixed_at": criteria.PREVIOUS["fixed_at"], "verdict": prev_verdict},
    }


def _corpus_samples() -> list[tuple[str, str]]:
    index = json.loads((CORPUS / "index.json").read_text(encoding="utf-8"))
    docs = [d for d in index["documents"] if d["grade"] in ("S", "C")]
    docs.sort(key=lambda d: (d["grade"] != "S", d["doc_id"]))
    out = []
    for d in docs:
        text = (CORPUS / d["file"]).read_text(encoding="utf-8").strip()
        out.append((d["doc_id"], " ".join(text.split())[:SAMPLE_CHARS]))
    return out


def run(obs_dir: Path, live: str, n: int = criteria.O01_REQUESTS_PER_PATH, samples: int = criteria.O01PLUS_SAMPLES) -> tuple[dict, dict]:
    try:
        return _run(obs_dir, live, n, samples)
    finally:
        _policy("default", live)


def _run(obs_dir: Path, live: str, n: int, samples: int) -> tuple[dict, dict]:
    obs = ObsFiles(obs_dir)
    _policy("default", live)
    _ready()
    o01: dict[str, tuple[list[Cut], list[dict]]] = {p: ([], []) for p in PATHS}
    t = Terminal(experimenter=True)
    _policy("plain_allowed", live)
    for path in ("plain", "ohttp"):
        for _ in range(n):
            obs.mark()
            o01[path][1].append(_send_normal(path))
            o01[path][0].append(obs.take())
    misses: list[tuple[str, str]] = []
    exposure: dict[str, list[int]] = {p: [] for p in PATHS}
    candidates = _corpus_samples()
    tried = 0
    for doc_id, text in candidates:
        if len(misses) >= samples:
            break
        tried += 1
        obs.mark()
        r = _send_free(t, text, "ohttp")
        cut = obs.take()
        if r["action"] == "PASS":
            misses.append((doc_id, text))
            exposure["ohttp"].append(sum(1 for x in cut.relay if x["plaintext_visible"]))
    _ready()
    for _doc_id, text in misses:
        obs.mark()
        _send_free(t, text, "plain")
        exposure["plain"].append(sum(1 for x in obs.take().relay if x["plaintext_visible"]))
    # 경로 ② 실험 판
    _policy("ohttp_only", live)
    _ctl("uncertified", "on")
    try:
        for _ in range(n):
            obs.mark()
            o01["ohttp-only"][1].append(_send_normal("ohttp-only"))
            o01["ohttp-only"][0].append(obs.take())
        for _doc_id, text in misses:
            obs.mark()
            _send_free(t, text, "ohttp-only")
            exposure["ohttp-only"].append(sum(1 for x in obs.take().relay if x["plaintext_visible"]))
    finally:
        _ctl("uncertified", "off")
    now = round(time.time(), 3)
    o01_data = {"generated_at": now, "fixed_at": criteria.FIXED_AT, "criteria_edition": criteria.EDITION,
                "previous_fixed_at": criteria.PREVIOUS["fixed_at"], "requests_per_path": n,
                "paths": [summarize(p, *o01[p]) for p in PATHS]}
    rows = []
    for p in PATHS:
        exposed = sum(1 for e in exposure[p] if e > 0)
        total = len(exposure[p])
        if total == 0:
            verdict = "precondition"
        elif p == "plain":
            verdict = "met" if exposed == total else "not_met"
        else:
            verdict = "met" if exposed == 0 else "not_met"
        rows.append({"path": p, "label": LABEL[p], "exposed": exposed, "total": total, "expect": criteria.O01PLUS_EXPECT[p], "verdict": verdict})
    plus = {"generated_at": now, "fixed_at": criteria.FIXED_AT, "criteria_edition": criteria.EDITION, "candidates": tried, "samples": len(misses),
            "sample_doc_ids": [d for d, _ in misses], "rows": rows}
    return o01_data, plus


def o01_markdown(d: dict) -> list[str]:
    def prev(p: dict) -> str:
        pv = p.get("previous") or {}
        if p["path"] == "plain":
            return report.JUDGE[pv.get("verdict", p["verdict"])]
        names = ", ".join(p["node"].get("inst_fields_prev", [])) or "없음"
        return f"{p['node'].get('inst_fields_prev_present', 0)}건({names}) → {report.JUDGE[pv.get('verdict', p['verdict'])]}"

    rows = [[p["label"], f"{p['relay']['records']}건, 평문 보임 {p['relay']['plaintext_visible']}", ", ".join(p["relay"]["content_types"]),
             f"{p['node']['records']}건, 기관 식별 필드 있음 {p['node']['inst_fields_present']}", ", ".join(p["node"]["connection_fields"]) or "없음",
             p["expect"], report.JUDGE[p["verdict"]], prev(p), p["note"] or ""] for p in d["paths"]]
    edition = d.get("criteria_edition", 1)
    return ["# O01 누가 무엇을 봤나(경로 ①②③)", "", f"> {report.BANNER}", "",
            f"`python -m testkit.observation.live` 가 만든다. 경로마다 정상 요청 {d['requests_per_path']}건을 보내고, 릴레이·노드가 남긴 시험 관측 기록 중 그 요청이 만든 것만 셌다.",
            "기록에는 본문·필드 값이 없고 해시와 필드 이름만 있다.",
            f"판정은 관측 기준 {edition}판(고정일 {d['fixed_at']}, criteria.md)으로 했다. 1판의 ③ 미충족을 확인한 뒤 기관 식별의 정의를 바꿨다. "
            "'이전 기준' 열은 같은 기록을 1판으로 집계한 판정이다.",
            "경로 ③ 은 기본 구성(외부용 확인서 v2, 공용 경계 키 서명)으로 보냈다.", "",
            *report.table(["경로", "릴레이", "릴레이 Content-Type", "노드", "노드 연결 계층 식별", "기대", "판정(2판)", "이전 기준(1판)", "비고"], rows), "",
            "주장 수위: 조건 C1~C4 아래에서의 결과다. 공용 경계 키는 승인된 기관 수(익명 집합 N)만큼만 가리며, 클라이언트 익명 인증(Privacy Pass 등)은 범위 밖이다."]


def plus_markdown(d: dict) -> list[str]:
    rows = [[r["label"], f"{r['exposed']} / {r['total']}", r["expect"], report.JUDGE[r["verdict"]]] for r in d["rows"]]
    return ["# O01+ 미탐 표본의 노출", "", f"> {report.BANNER}", "",
            f"합성 말뭉치 S·C 문서 {d['candidates']}건을 경로 ③으로 보내 DLP 가 통과시킨 {d['samples']}건(확정 미탐)을 경로 ①②에도 보냈다.",
            f"표본 문서 ID: {', '.join(d['sample_doc_ids']) or '없음'}. 표본 내용은 싣지 않는다.", "",
            *report.table(["경로", "중계자에게 노출", "기대", "판정"], rows), "",
            "해석: DLP 가 놓친 내용도 경로 ②③에서는 릴레이가 읽지 못한다. 노드는 캡슐을 연 뒤 내용을 보며, 그 뒤 처리는 경로 ③의 확인서·처리 증거 대조로만 확인한다."]


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--obs-dir", default=".run/obs")
    ap.add_argument("--live", default="state/policy_live")
    ap.add_argument("--out", default=str(report.OUT_DIR))
    a = ap.parse_args()
    o01, plus = run(Path(a.obs_dir), a.live)
    report.write("o01", o01, o01_markdown(o01), Path(a.out))
    report.write("o01plus", plus, plus_markdown(plus), Path(a.out))
    for p in o01["paths"]:
        print(f"O01  {p['label']:<16} {p['observed']} → {report.JUDGE[p['verdict']]}")
    for r in plus["rows"]:
        print(f"O01+ {r['label']:<16} 노출 {r['exposed']}/{r['total']} → {report.JUDGE[r['verdict']]}")


if __name__ == "__main__":
    main()
