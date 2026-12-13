"""반입 공격·경로 관제 시나리오 실행기(FR-TST-02·03·07). 22건 회귀(lab.terminal.scenarios)와 따로 둔다.

노드·릴레이 모드 전환(lab/tools/ctl)과 정책 판 전환(lab/tools/policy)은 scripts/attacks.sh 가 하고,
이 모듈은 단말 쪽 전송, 판정 확인, control 을 거친 재개 승인만 한다(FR-OPS-06: 경계·관제는 외부 VM 을 제어하지 않음).

  python -m lab.terminal.attack send R01 [--path ohttp|ohttp-only|plain] [--tag path-table]
  python -m lab.terminal.attack wait ext-ai suspended        control 에서 목적지 상태가 바뀔 때까지 기다림
  python -m lab.terminal.attack resume ext-ai               작성자 요청 → 같은 계정 승인 거부 확인 → 다른 관리자 승인
  python -m lab.terminal.attack pc01                        정책 ohttp_required 에서 평문 → B-PTH, 판정 기록·관제 경보의 정책 버전 확인
  python -m lab.terminal.attack pc01 --phase send|check     docker 모드: 보내기는 단말 컨테이너, 확인은 호스트(control 127.0.0.1:8087)
  python -m lab.terminal.attack alert PC03 KEY             마지막 KEY 요청(참조값)이 관제 경보 PC03 으로 나왔는지(control 을 거쳐, 호스트에서)
  python -m lab.terminal.attack proposal switch_relay relay-b   관제에 대기 중인 릴레이 전환 제안이 있고 주 릴레이는 아직 그대로인지
                                                            (자동 전환 없음, GOV-POL-03. control 을 거쳐, 호스트에서)
  python -m lab.terminal.attack table --out docs/path_comparison.md
결과 한 줄씩을 .run/attacks/results.jsonl 에 남긴다(표 만들기용, 원문 없음). N2SF_ATTACK_RESULTS 로 바꿀 수 있고, "-" 이면
"N2SF-RESULT " 로 시작하는 줄로 표준 출력에 낸다(읽기 전용 단말 컨테이너 안에서 돌 때, 호스트 스크립트가 받아 파일에 덧붙임).
토큰은 단말 밖에서 발급해 환경 변수로만 받는다(R2-H1): N2SF_TOKEN(사용자), N2SF_TOKEN_EXPERIMENTER(경로 ①·②),
N2SF_TOKEN_ADMIN(control 읽기·승인), N2SF_TOKEN_ADMIN_AUTHOR(같은 계정 승인 거부 확인). 없으면 분명한 오류로 끝낸다.
PC01 경보는 사용자 참조값별로 창마다 한 번만 발화하므로(R2-L6) 이 요청이 묶였으면 경보의 last_request_ref 로 확인한다.
PC03(키 설정 불일치)·PC04(식별 정보 포함)는 송신 검사가 막은 요청(KEY·IDN)의 참조값이 관제 경보에 같은 규칙으로 나오는지 본다(FR-PTH-05·FR-TST-07).
노드 키 교체(lab.tools.ctl node keys rotate)와 정책 판(api_key_in_capsule, --pin)은 scripts/attacks.sh 가 바꾼다.
PC05(릴레이 이상, FR-PTH-08): 주 릴레이를 멈춘 동안 보낸 요청(NET, 연달아 여섯 건: 앞선 정상 표본이 창에 있어도 오류율이 임계를 넘도록)이 T-NET 이고 관제 경보 PC05 로 나오는지,
전환 제안이 대기로만 남는지(proposal), 제안을 2인 승인·서명한 판 뒤 예비 릴레이로 통과하는지(SWB). 릴레이 멈춤은 attacks.sh 가 바꾼다.
DV01~DV04 는 단말 상태(B-DEV, 결정 6) 시나리오다: 에이전트 없는 시험 단말(인증서 noagent, 토큰 N2SF_TOKEN_NOAGENT), 에이전트 보고
중단 뒤 heartbeat 시한 초과(정책 short_heartbeat), 규칙 불일치(에이전트 tamper), 복구 뒤 정상. 에이전트 모드는 attacks.sh 가 바꾼다.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from backend.common import http as safe_http
from lab import config
from lab.terminal import device
from lab.terminal.client import MissingToken, Reply, Terminal, access_token
from lab.terminal.scenarios import _summary

RESULTS_ENV = os.environ.get("N2SF_ATTACK_RESULTS", "")
RESULTS = Path(RESULTS_ENV) if RESULTS_ENV and RESULTS_ENV != "-" else Path(".run") / "attacks" / "results.jsonl"
RESULT_PREFIX = "N2SF-RESULT "


@dataclass(frozen=True)
class Attack:
    aid: str
    title: str
    hook: str
    expect_action: str
    expect_codes: tuple[str, ...]
    sends: int = 1
    suspends: bool = False
    device: str | None = None  # 단말 인증서 이름(tls/<이름>.pem). 없으면 기본(device)
    token_kind: str | None = None  # 토큰 종류. 없으면 경로에 따라 user·experimenter


ATTACKS = {
    "R01": Attack("R01", "미승인 모델로 처리(모델 바꿔치기)", "model_swap", "BLOCK", ("D-DRF",), suspends=True),
    "R02": Attack("R02", "앞선 교환의 응답·nonce 재사용", "stale_replay", "BLOCK", ("D-RPL",), sends=2),
    "R02b": Attack("R02b", "앞선 응답·증거를 그대로 재전달(고정 순서상 묶음 검사에서 먼저 걸림)", "replay_verbatim", "BLOCK", ("D-SWP",), sends=2),
    "R03": Attack("R03", "미승인 노드 키로 증거 서명", "foreign_key", "BLOCK", ("D-FNO",), suspends=True),
    "R04": Attack("R04", "사전 확인을 건너뛰고 바뀐 요청 처리", "skip_precheck", "BLOCK", ("D-SWP",)),
    "C06": Attack("C06", "내용 바꿔치기(노드 앞단, 캡슐을 연 뒤)", "tamper_body", "BLOCK", ("B-TRN", "N-DIG")),
    "C07": Attack("C07", "노드가 서명한 것과 다른 응답", "swap_response", "BLOCK", ("D-EVI",)),
    "APV": Attack("APV", "정지된 목적지로 보낸 정상 요청(PC02)", "normal", "BLOCK", ("B-APV",)),
    "OK": Attack("OK", "재개 승인 뒤 정상 요청(PC02)", "normal", "PASS", ("PASS",)),
    "KEY": Attack("KEY", "노드가 키 설정을 바꾼 뒤 옛 핀 정책으로 보낸 요청(PC03)", "keys rotate", "BLOCK", ("B-KEY",)),
    "PIN": Attack("PIN", "새 키 설정으로 핀을 갱신한 판 뒤 정상 요청(PC03)", "normal", "PASS", ("PASS",)),
    "IDN": Attack("IDN", "캡슐 안에 기관 API 키 헤더를 넣으려는 실험 판의 요청(PC04)", "normal", "BLOCK", ("B-IDN",)),
    "NET": Attack("NET", "주 릴레이(relay-a)가 멈춘 동안 보낸 요청(PC05, 예비로 스스로 바꾸지 않음)", "relay drop", "BLOCK", ("T-NET",), sends=6),
    "SWB": Attack("SWB", "예비 릴레이(relay-b)로 바꾼 판(2인 승인·서명) 뒤 정상 요청(PC05)", "normal", "PASS", ("PASS",)),
    "DV01": Attack("DV01", "에이전트가 없는 단말(인증서·토큰은 정상)", "noagent", "BLOCK", ("B-DEV",), device="noagent", token_kind="user-noagent"),
    "DV02": Attack("DV02", "에이전트 보고가 끊겨 heartbeat 시한을 넘긴 단말", "agent stopped", "BLOCK", ("B-DEV",)),
    "DV03": Attack("DV03", "방화벽 규칙이 기준 프로필과 다른 단말(상태 불량)", "agent tamper", "BLOCK", ("B-DEV",)),
    "DV04": Attack("DV04", "에이전트가 정상으로 돌아온 뒤 정상 요청", "agent normal", "PASS", ("PASS",)),
}


def _request(t: Terminal) -> dict:
    return _summary(t).document("D-1001").free_text("짧게 요약해 주세요.").build()


def _record(row: dict) -> None:
    if RESULTS_ENV == "-":
        print(RESULT_PREFIX + json.dumps(row, ensure_ascii=False))
        return
    RESULTS.parent.mkdir(parents=True, exist_ok=True)
    with RESULTS.open("a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")


def _matches(reply: Reply, action: str, codes: tuple[str, ...]) -> bool:
    return reply.action == action and all(c in reply.codes for c in codes)


def _send(body: dict, path: str, *, device_name: str | None = None, token_kind: str | None = None) -> tuple[Reply, str | None, str | None]:
    """(판정, request_ref, policy_version). request_ref 는 기관 HMAC 참조값이다. 단말 인증서(mTLS)로 보낸다."""
    token = access_token(token_kind or ("user" if path == "ohttp" else "experimenter"))
    headers = {"x-n2sf-transport": path, "authorization": f"Bearer {token}"}
    r = device.chat(headers, device_name=device_name, json=body)
    data = r.json()
    n = data.get("n2sf", {})
    content = data["choices"][0]["message"]["content"] if data.get("choices") else None
    reply = Reply(r.status_code, n.get("action", "BLOCK"), n.get("codes", []), n.get("aggregate_grade"), content=content,
                  transport=n.get("transport"), evidence_check=n.get("evidence_check"))
    return reply, n.get("request_ref"), n.get("policy_version")


def send(aid: str, path: str, tag: str | None) -> bool:
    a = ATTACKS[aid]
    t = Terminal()
    reply, ref, pv = None, None, None
    for _ in range(a.sends):
        reply, ref, pv = _send(_request(t), path, device_name=a.device, token_kind=a.token_kind)
    assert reply is not None
    if path == "ohttp-only":
        ok = reply.action == "PASS"  # 경로 ②는 확인서·증거가 없어 탐지하지 못하는 것이 기대값
        expect = "PASS(탐지 못함)"
    else:
        ok = _matches(reply, a.expect_action, a.expect_codes)
        expect = f"{a.expect_action} {'+'.join(a.expect_codes)}"
    _record({"aid": aid, "path": path, "tag": tag, "action": reply.action, "codes": reply.codes, "detected": reply.action != "PASS",
             "expect": expect, "ok": ok, "request_ref": ref, "policy_version": pv, "ts": round(time.time(), 3)})
    print(f"{aid:<5} 경로 {path:<10} → {reply.action} {','.join(reply.codes)}  기대 {expect}  {'일치' if ok else '불일치'}  (정책 {pv})")
    return ok


def _control(method: str, path: str, token: str | None = None, body: dict | None = None) -> safe_http.BoundedResponse:
    headers = {"authorization": f"Bearer {token or access_token('admin')}"}  # 읽기는 관리자 토큰
    return safe_http.call(method, f"{config.CONTROL_URL or 'http://127.0.0.1:8087'}{path}", headers=headers, json=body, timeout=10.0)


def dest_status(dest: str) -> str | None:
    data = _control("GET", "/v1/policy").json()
    return next((d["status"] for d in data["destinations"] if d["dest_id"] == dest), None)


def wait(dest: str, status: str, timeout: float = 8.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if dest_status(dest) == status:
            print(f"{dest} 상태 {status}")
            return True
        time.sleep(0.2)
    print(f"{dest} 상태가 {status} 로 바뀌지 않음(현재 {dest_status(dest)})")
    return False


def resume(dest: str) -> bool:
    author, approver = access_token("user"), access_token("admin")
    r = _control("POST", f"/v1/destinations/{dest}/resume", author, {"reason": "노드 정상화 확인"})
    if r.status_code != 202:
        print(f"재개 요청 실패: {r.status_code} {r.text}")
        return False
    pid = r.json()["proposal_id"]
    same = _control("POST", f"/v1/approvals/{pid}/approve", author)
    same_admin = _control("POST", f"/v1/approvals/{pid}/approve", access_token("admin-author"))  # 같은 계정은 역할이 달라도 거부
    ok = _control("POST", f"/v1/approvals/{pid}/approve", approver)
    print(f"재개 요청 #{pid}: 작성자(일반 역할) 승인 {same.status_code}, 작성자(관리자 역할) 승인 {same_admin.status_code} "
          f"{same_admin.json().get('error', {}).get('code')}, 다른 관리자 승인 {ok.status_code} 서명 키 {ok.json().get('signature_key_id')}")
    return same.status_code == 403 and same_admin.status_code == 403 and ok.status_code == 200 and wait(dest, "active")


def pc01_send() -> dict:
    """정책 ohttp_required 에서 평문 요청을 보낸다(단말 쪽). 판정과 참조값을 PC01-send 줄로 남긴다."""
    t = Terminal()
    reply, ref, pv = _send(_request(t), "plain")
    row = {"aid": "PC01-send", "path": "plain", "tag": None, "action": reply.action, "codes": reply.codes, "detected": True,
           "expect": "BLOCK B-PTH", "ok": _matches(reply, "BLOCK", ("B-PTH",)), "request_ref": ref, "policy_version": pv,
           "ts": round(time.time(), 3)}
    _record(row)
    print(f"PC01  보냄 경로 plain → {reply.action} {','.join(reply.codes)}  (정책 {pv})")
    return row


def _last_sent() -> dict | None:
    if not RESULTS.exists():
        return None
    rows = [json.loads(line) for line in RESULTS.read_text(encoding="utf-8").splitlines() if line.strip()]
    return next((r for r in reversed(rows) if r.get("aid") == "PC01-send"), None)


def pc01(phase: str = "all") -> bool:
    if phase == "send":
        return bool(pc01_send()["ok"])
    sent = pc01_send() if phase == "all" else _last_sent()
    if sent is None:
        print("PC01  보낸 기록(PC01-send)이 없다")
        return False
    reply = Reply(0, sent["action"], sent["codes"], None)
    ref, pv = sent["request_ref"], sent["policy_version"]
    record = _control("GET", f"/v1/verdicts/{ref}").json() if ref else {}
    hit = None
    for _ in range(25):
        alerts = _control("GET", "/v1/pathmon/alerts").json().get("alerts", [])
        hit = next((a for a in alerts if a["rule_id"] == "PC01" and ref in (a["request_ref"], a.get("last_request_ref"))), None)
        if hit:
            break
        time.sleep(0.2)
    ok = (_matches(reply, "BLOCK", ("B-PTH",)) and record.get("policy_version") == pv and "B-PTH" in record.get("codes", [])
          and hit is not None and hit["policy_version"] == pv)
    _record({"aid": "PC01", "path": "plain", "tag": None, "action": reply.action, "codes": reply.codes, "detected": True,
             "expect": "BLOCK B-PTH", "ok": ok, "request_ref": ref, "policy_version": pv, "ts": round(time.time(), 3)})
    print(f"PC01  경로 plain      → {reply.action} {','.join(reply.codes)}  판정 기록 정책 {record.get('policy_version')}  "
          f"관제 경보 {'PC01 ' + str(hit['policy_version']) if hit else '없음'}  {'일치' if ok else '불일치'}")
    return ok


def _last_row(aid: str) -> dict | None:
    if not RESULTS.exists():
        return None
    rows = [json.loads(line) for line in RESULTS.read_text(encoding="utf-8").splitlines() if line.strip()]
    return next((r for r in reversed(rows) if r.get("aid") == aid), None)


def alert(rule_id: str, aid: str) -> bool:
    """마지막 aid 요청이 기대 판정이었고, 그 참조값이 관제 경보 rule_id 로 같은 정책 판에 나왔는지(FR-PTH-05)."""
    sent = _last_row(aid)
    if sent is None or not sent.get("request_ref"):
        print(f"{rule_id}  보낸 기록({aid})이 없다")
        return False
    ref, pv = sent["request_ref"], sent["policy_version"]
    hit = None
    for _ in range(25):
        alerts = _control("GET", "/v1/pathmon/alerts").json().get("alerts", [])
        hit = next((a for a in alerts if a["rule_id"] == rule_id and ref in (a["request_ref"], a.get("last_request_ref"))), None)
        if hit:
            break
        time.sleep(0.2)
    ok = bool(sent["ok"]) and hit is not None and hit["policy_version"] == pv
    _record({"aid": f"{rule_id}-{aid}", "path": sent["path"], "tag": None, "action": sent["action"], "codes": sent["codes"], "detected": True,
             "expect": sent["expect"], "ok": ok, "request_ref": ref, "policy_version": pv, "ts": round(time.time(), 3)})
    print(f"{rule_id}  {aid} → {sent['action']} {','.join(sent['codes'])}  관제 경보 {rule_id + ' ' + str(hit['policy_version']) if hit else '없음'}  "
          f"{'일치' if ok else '불일치'}")
    return ok


def proposal(kind: str, to_relay: str) -> bool:
    """관제에 대기 중인 kind 제안(릴레이 전환이면 to_relay 로)이 있고, 운영 중 판의 주 릴레이는 아직 바뀌지 않았는지(GOV-POL-03)."""
    props, flow = [], {}
    for _ in range(25):
        props = [p for p in _control("GET", "/v1/pathmon/actions").json().get("proposals", [])
                 if p["kind"] == kind and not p["applied"] and (p.get("detail") or {}).get("to_relay") == to_relay]
        if props:
            break
        time.sleep(0.2)
    flow = _control("GET", "/v1/pathmon/flow").json()
    ok = bool(props) and flow.get("primary_relay") not in (None, to_relay)
    p = props[-1] if props else None
    _record({"aid": f"proposal-{kind}", "path": "ohttp", "tag": None, "action": "PROPOSE" if p else "NONE", "codes": [], "detected": bool(p),
             "expect": f"{kind} → {to_relay} 대기, 주 릴레이 그대로", "ok": ok, "request_ref": None, "policy_version": flow.get("policy_version"),
             "ts": round(time.time(), 3)})
    print(f"{kind}  제안 {('#' + str(p['proposal_id']) + ' ' + str(p['detail'])) if p else '없음'}  운영 중 주 릴레이 {flow.get('primary_relay')}  "
          f"{'일치' if ok else '불일치'}")
    return ok


def _cell(r: dict | None) -> str:
    if r is None:
        return "-"
    return "통과(탐지 못함)" if r["action"] == "PASS" else f"{r['action']} {', '.join(r['codes'])}"


def table(out: Path) -> None:
    rows = [json.loads(line) for line in RESULTS.read_text(encoding="utf-8").splitlines() if line.strip()]
    rows = [r for r in rows if r.get("tag") == "path-table"]
    latest = {(r["aid"], r["path"]): r for r in rows}
    lines = [
        "# 경로 비교표(FR-TST-03)",
        "",
        "`bash scripts/path_table.sh local` 이 만든다. 같은 공격을 경로 ②(OHTTP 단독, 실험 정책)와 경로 ③(OHTTP + 게이트웨이)에서 실행했다.",
        "②는 캡슐 구간만 보호하므로 노드 쪽 공격을 알아채지 못하고, ③은 확인서와 처리 증거 대조로 탐지한다(OHTTP 보호가 끝나는 곳).",
        "원문은 싣지 않는다. 코드는 판정 코드 사전(GET /v1/codes)과 같다.",
        "",
        "| 공격 | 내용 | 노드 훅 | 경로 ② 결과 | 경로 ③ 결과 | ③ 기대 | 일치 |",
        "|---|---|---|---|---|---|---|",
    ]
    for aid in ("R01", "R02", "R03", "C06", "C07"):
        a = ATTACKS[aid]
        r2, r3 = latest.get((aid, "ohttp-only")), latest.get((aid, "ohttp"))
        ok = bool(r2 and r3 and r2["ok"] and r3["ok"])
        suspend = " + 목적지 정지(PC02)" if (a.suspends and r3 and r3["action"] != "PASS") else ""
        lines.append(f"| {aid} | {a.title} | `{a.hook}` | {_cell(r2)} | {_cell(r3)}{suspend} | "
                     f"{a.expect_action} {', '.join(a.expect_codes)} | {'일치' if ok else '불일치'} |")
    pv = sorted({r["policy_version"] for r in rows if r.get("policy_version")})
    lines += ["", f"정책 판: {', '.join(pv) if pv else '-'}", ""]
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    print("\n".join(lines))


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("send")
    s.add_argument("aid", choices=sorted(ATTACKS))
    s.add_argument("--path", default="ohttp", choices=["ohttp", "ohttp-only", "plain"])
    s.add_argument("--tag", default=None)
    w = sub.add_parser("wait")
    w.add_argument("dest")
    w.add_argument("status", choices=["suspended", "active"])
    r = sub.add_parser("resume")
    r.add_argument("dest")
    al = sub.add_parser("alert")
    al.add_argument("rule_id", choices=["PC03", "PC04", "PC05"])
    pr = sub.add_parser("proposal")
    pr.add_argument("kind", choices=["switch_relay"])
    pr.add_argument("to_relay")
    al.add_argument("aid", choices=sorted(ATTACKS))
    pc = sub.add_parser("pc01")
    pc.add_argument("--phase", default="all", choices=["all", "send", "check"])
    tb = sub.add_parser("table")
    tb.add_argument("--out", default="docs/path_comparison.md")
    a = ap.parse_args()
    try:
        if a.cmd == "send":
            sys.exit(0 if send(a.aid, a.path, a.tag) else 1)
        if a.cmd == "wait":
            sys.exit(0 if wait(a.dest, a.status) else 1)
        if a.cmd == "resume":
            sys.exit(0 if resume(a.dest) else 1)
        if a.cmd == "pc01":
            sys.exit(0 if pc01(a.phase) else 1)
        if a.cmd == "alert":
            sys.exit(0 if alert(a.rule_id, a.aid) else 1)
        if a.cmd == "proposal":
            sys.exit(0 if proposal(a.kind, a.to_relay) else 1)
    except MissingToken as exc:
        print(f"토큰 없음: {exc}", file=sys.stderr)
        sys.exit(2)
    table(Path(a.out))


if __name__ == "__main__":
    main()
