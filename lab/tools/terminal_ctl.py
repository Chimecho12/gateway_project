"""관리 PC 단말 제어 도구(FR-OPS-05, FR-ICN-04, 결정 4 와 같은 흐름): 승인된 단말 제어 초안만 서명·배포한다.

단말 정책은 초안(관리자 A) → 2인 승인(관리자 B, control 이 승인 전용 열쇠로 승인서 서명) → 관리 PC 서명 → 배포 순서로만 바뀐다.
이 도구는 승인서를 관리 PC 의 승인 공개키(admin/rings/policy_approval.json)로 확인하고, 승인서의 바탕 발행 번호가 지금 배포된
단말 정책의 번호와 같을 때만(그 사이 다른 단말 정책이 배포되지 않았을 때만) 정책 서명 열쇠(admin/keys/policy_signing.json)로
서명해 운영 중 단말 정책 폴더(N2SF_TERMINAL_POLICY_DIR, 기본 state/terminal_policy_live)에 terminal_policy.json 으로 쓴다.
서명 열쇠는 관리 PC 에만 있다. 단말은 admin/pki/issued.json 의 단말 ID → 참조값(HMAC) 표로 찾는다(control 에는 참조값만 간다).
인증서 폐기(revoke_cert)를 서명하면 admin/pki 의 CA 로 폐기 목록(CRL)을 다시 서명해 crl.pem 을 바꿔 넣는다(core·에이전트 수신이
수정 시각으로 다시 읽는다, 재기동 불필요).

  python -m lab.tools.terminal_ctl act isolate --terminal TERM-LAB-001 [--reason R]
                     초안(관리자 A) → 승인(관리자 B) → 승인서 확인 → 서명·배포를 한 번에(시험 스크립트, 시험용 관리자 두 명)
  python -m lab.tools.terminal_ctl act notice --terminal TERM-LAB-001 --notice "점검 예정"
  python -m lab.tools.terminal_ctl act release --terminal TERM-LAB-001 --no-approve   초안만(승인은 대시보드에서 다른 관리자가)
  python -m lab.tools.terminal_ctl sign T0003 | --draft-file FILE                       승인된 초안을 받아(또는 파일로) 확인 → 서명·배포
  python -m lab.tools.terminal_ctl show | refs
동작: allow, isolate, release, end_session, refresh_list, notice, revoke_cert.
조작 기록(FR-LOG-08): 서명마다 관리 PC 조작 기록(admin/audit, ADM-AUDIT-01)에 terminal_policy_sign 한 행을 남긴 뒤에만 배포한다.
토큰·열쇠 값은 출력하지 않는다.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from backend.common import terminal_policy as tp
from backend.common import tls as pki
from backend.common.canonical import hash_obj, hmac_hex
from backend.common.signing import KeyRing
from lab import config
from lab.store import load_ring, load_signing_key, read_json
from lab.tools.policy import SELF_APPROVED, ControlClient, PolicyToolError, _trail, admin_tokens, control_url, require_lab_only

DEFAULT_LIVE = "state/terminal_policy_live"
DEFAULT_ACTOR = "pc-admin"
TTL_SECONDS = tp.DEFAULT_TTL_SECONDS
CRL_TARGETS = ("core", "control_agent")  # 상태 폴더 안의 폐기 목록 사본(로컬·Docker). VM 은 n2sf.ps1 이 gw 로 보낸다


def terminal_refs(state: Path) -> dict[str, str]:
    """단말 ID → 참조값(provision 이 admin/pki/issued.json 에 남긴 값)."""
    issued = read_json(state / "admin" / "pki" / "issued.json").get("issued", [])
    return {i["terminal_id"]: i["terminal_ref"] for i in issued if isinstance(i, dict) and i.get("terminal_id") and i.get("terminal_ref")}


def resolve_ref(state: Path, terminal: str | None, ref: str | None) -> str:
    if ref:
        if not tp.REF_RE.match(ref):
            raise PolicyToolError("단말 참조값 형식이 아니다(64자 16진수)")
        return ref
    refs = terminal_refs(state)
    if terminal not in refs:
        raise PolicyToolError(f"모르는 단말 ID: {terminal} (알려진 단말: {', '.join(sorted(refs)) or '없음'})")
    return refs[terminal]


def live_policy(state: Path, live: Path) -> tp.TerminalPolicy | None:
    """지금 배포된 단말 정책(운영 중 폴더). 없으면 None(기준 판 = 발행 번호 1)."""
    path = live / tp.POLICY_FILE
    if not path.is_file():
        return None
    key = load_signing_key(state / "admin" / "keys" / "policy_signing.json")
    return tp.load_policy(read_json(path), KeyRing([key.verify_key()]))


def _issue_of(path: Path) -> int:
    try:
        return int(read_json(path)["issue"])
    except (OSError, ValueError, KeyError, TypeError):
        return 0


def current_issue(state: Path, live: Path) -> int:
    p = live_policy(state, live)
    return max(_issue_of(state / "admin" / tp.ISSUE_FILE), p.issue if p else 0, 1)


def used_drafts(state: Path) -> set[str]:
    return {str(r["draft_id"]) for r in _trail(state).rows(kinds=("terminal_policy_sign",)) if r.get("draft_id")}


def revoke_crl(state: Path, terminal_ref: str, roots: list[Path]) -> int:
    """admin/pki 의 CA 로 그 단말 인증서 일련번호를 넣은 폐기 목록을 다시 서명하고 crl.pem 을 바꿔 넣는다. 바꾼 사본 수."""
    folder = state / "admin" / "pki"
    issued = read_json(folder / "issued.json")
    serials = [int(i["serial"]) for i in issued.get("issued", []) if i.get("terminal_ref") == terminal_ref]
    if not serials:
        raise PolicyToolError("발급 기록에 그 단말 인증서가 없다(폐기 목록을 만들 수 없다)")
    revoked = sorted({int(s) for s in issued.get("crl_revoked", [])} | set(serials))
    ca = pki.load_ca((folder / pki.CA_FILE).read_bytes(), (folder / "ca.key").read_bytes())
    crl = pki.make_crl(ca, revoked)
    issued["crl_revoked"] = [str(s) for s in revoked]
    tmp = folder / "issued.json.tmp"
    tmp.write_text(json.dumps(issued, ensure_ascii=False, indent=1), encoding="utf-8", newline="\n")
    os.replace(tmp, folder / "issued.json")
    n = 0
    for target in [folder] + [r / area / "tls" for r in roots for area in CRL_TARGETS]:
        if target.is_dir():
            pki.write_pem(target / pki.CRL_FILE, crl)
            n += 1
    return n


def sign_approved(state: Path, live: Path, detail: dict, *, actor: str = DEFAULT_ACTOR, crl_roots: list[Path] | None = None,
                  now: float | None = None, self_approved: bool = False) -> dict:
    """control 의 단말 초안 상세({"draft", "final", "approval"})를 확인하고 서명해 운영 중 단말 정책 폴더에 쓴다.
    self_approved: 시험용 자동 2인 승인으로 온 초안(시험 조립에서만, 조작 기록에 confirm=self_approved_test)."""
    if self_approved:
        require_lab_only("단말 자동 승인 서명")
    approval, final = detail.get("approval"), detail.get("final")
    if not isinstance(approval, dict) or not isinstance(final, dict):
        raise PolicyToolError("승인되지 않은 단말 초안이다(2인 승인 뒤에만 서명한다)")
    ring_file = state / "admin" / "rings" / config.APPROVAL_RING_FILE
    if not ring_file.is_file():
        raise PolicyToolError(f"승인서 검증 공개키가 없다({ring_file}). 다시 프로비저닝한다")
    try:
        tp.verify_for_signing(approval, final, load_ring(ring_file), now=now, used=used_drafts(state))
    except tp.TerminalPolicyError as exc:
        raise PolicyToolError(f"승인서 확인 실패({exc.code}): {exc.message}") from exc
    issue = current_issue(state, live)
    if approval["base_issue"] != issue:
        raise PolicyToolError(f"초안 {approval['draft_id']} 은 단말 정책 발행 번호 {approval['base_issue']} 바탕으로 승인됐는데 지금은 {issue} 다"
                              "(그 사이 다른 단말 정책이 배포됐다). 초안을 다시 만들어 승인받는다")
    at = int(time.time() if now is None else now)
    body = {**final, "issue": issue + 1, "issued_at": at, "expires_at": at + TTL_SECONDS, "approval": approval}
    signed = tp.sign_policy(load_signing_key(state / "admin" / "keys" / "policy_signing.json"), body)
    trail = _trail(state)
    actor_ref = hmac_hex(trail.writer.key, b"actor:" + actor.encode("utf-8"))[:16]
    trail.append("terminal_policy_sign", actor_ref=actor_ref, issue=signed["issue"], policy_hash=hash_obj(signed),
                 draft_id=approval["draft_id"], action=approval["action"], terminal_ref=approval["terminal_ref"],
                 author_ref=approval["author_ref"], approver_ref=approval["approver_ref"], signer_key_id=signed["sig"]["key_id"],
                 **({"confirm": SELF_APPROVED} if self_approved else {}))
    if approval["action"] == "revoke_cert":
        revoke_crl(state, approval["terminal_ref"], crl_roots if crl_roots is not None else [state])
    live.mkdir(parents=True, exist_ok=True)
    tmp = live / (tp.POLICY_FILE + ".tmp")
    tmp.write_text(json.dumps(signed, ensure_ascii=False, indent=1), encoding="utf-8", newline="\n")
    os.replace(tmp, live / tp.POLICY_FILE)
    (state / "admin" / tp.ISSUE_FILE).write_text(json.dumps({"issue": signed["issue"]}), encoding="utf-8", newline="\n")
    return signed


class TerminalControlClient(ControlClient):
    def create(self, terminal_ref: str, action: str, notice: str | None, reason: str) -> dict:
        body = {"action": action, "reason": reason, "origin": "tool", **({"notice": notice} if notice else {})}
        return self._call("POST", f"/admin/terminals/{terminal_ref}/actions", self.author, body)["draft"]

    def approve(self, draft_id: str) -> dict:
        return self._call("POST", f"/admin/terminal-drafts/{draft_id}/approve", self.approver)["draft"]

    def detail(self, draft_id: str) -> dict:
        return self._call("GET", f"/admin/terminal-drafts/{draft_id}", self.approver or self.author)


def act(state: Path, live: Path, action: str, terminal_ref: str, *, notice: str | None = None, reason: str | None = None,
        url: str | None = None, actor: str = DEFAULT_ACTOR, approve: bool = True, client: TerminalControlClient | None = None) -> dict:
    if action not in tp.ACTIONS:
        raise PolicyToolError(f"고정 동작이 아니다: {action} ({', '.join(tp.ACTIONS)})")
    if approve:
        require_lab_only(f"단말 {action}")  # 시험용 자동 2인 승인(W4 A-H2). 운영은 --no-approve → 대시보드 승인 → sign
    if client is None:
        author, approver = admin_tokens(state)
        client = TerminalControlClient(control_url(url), author, approver if approve else None)
    draft = client.create(terminal_ref, action, notice, reason or f"관리 PC 도구: {action}")
    if not approve:
        return {"draft": draft}
    client.approve(draft["draft_id"])
    return sign_approved(state, live, client.detail(draft["draft_id"]), actor=actor, self_approved=True)


def summary(doc: dict) -> str:
    a = doc.get("approval") or {}
    return (f"단말 정책 발행 번호 {doc['issue']} 초안 {a.get('draft_id') or '-'} 동작 {a.get('action') or '기준 판'} "
            f"단말 {(a.get('terminal_ref') or '-')[:12]} (격리 {sum(1 for e in doc['terminals'] if e['state'] == 'isolated')}대)")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("cmd", choices=["act", "sign", "show", "refs"])
    ap.add_argument("args", nargs="*", help="act: 동작, sign: 초안 번호")
    ap.add_argument("--state", default="state")
    ap.add_argument("--live", default=config.TERMINAL_POLICY_DIR or DEFAULT_LIVE)
    ap.add_argument("--terminal", default=None, help="단말 ID(admin/pki/issued.json 표에서 참조값을 찾는다)")
    ap.add_argument("--ref", default=None, help="단말 참조값(64자 16진수)")
    ap.add_argument("--notice", default=None)
    ap.add_argument("--reason", default=None)
    ap.add_argument("--no-approve", action="store_true")
    ap.add_argument("--draft-file", default=None)
    ap.add_argument("--control-url", default=None)
    ap.add_argument("--actor", default=DEFAULT_ACTOR)
    a = ap.parse_args()
    state, live = Path(a.state), Path(a.live)
    try:
        if a.cmd == "refs":
            for tid, ref in sorted(terminal_refs(state).items()):
                print(f"{tid} {ref}")
        elif a.cmd == "show":
            p = live_policy(state, live)
            print(summary(p.signed_doc) if p else "운영 중 단말 정책 없음(기준 판, 발행 번호 1)")
        elif a.cmd == "act":
            if len(a.args) != 1:
                ap.error("act 는 동작 하나가 필요하다")
            out = act(state, live, a.args[0], resolve_ref(state, a.terminal, a.ref), notice=a.notice, reason=a.reason,
                      url=a.control_url, actor=a.actor, approve=not a.no_approve)
            if "draft" in out:
                print(f"단말 초안 {out['draft']['draft_id']}: {out['draft']['action']}(승인 대기, 다른 관리자가 승인한다)")
            else:
                print("서명·배포: " + summary(out))
        elif a.cmd == "sign":
            if a.draft_file:
                detail = json.loads(Path(a.draft_file).read_text(encoding="utf-8-sig"))
            elif len(a.args) == 1:
                detail = TerminalControlClient(control_url(a.control_url), None, admin_tokens(state)[1]).detail(a.args[0])
            else:
                ap.error("sign 은 초안 번호 하나 또는 --draft-file 이 필요하다")
            print("서명·배포: " + summary(sign_approved(state, live, detail, actor=a.actor)))
    except (tp.TerminalPolicyError, OSError, ValueError, KeyError) as exc:
        sys.exit(f"단말 제어 실패: {getattr(exc, 'message', None) or exc}")


if __name__ == "__main__":
    main()
