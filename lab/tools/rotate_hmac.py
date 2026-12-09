"""기관 HMAC 키 교체와 옛 기록 대조(GOV-PRV-01).

  python -m lab.tools.rotate_hmac rotate --state state [--kid HMAC-02] [--actor pc-admin]
      core/keys/hmac_key.json 을 새 키(새 키 ID)로 바꾸고, 지금 키는 core/keys/hmac_retired.json(접근 통제 보관소,
      파일 권한 0600, core 는 읽지 않는다)에 옮긴다. 교체는 관리 PC 조작 기록(state/admin/audit/admin_audit.jsonl)에
      hmac_rotate 로 남긴다(키 값은 남기지 않고 키 ID 와 키 지문만). core 를 다시 띄우면 새 기록부터 새 키 ID(ref_kid)로 남는다.
  python -m lab.tools.rotate_hmac match --state state --label request-ref < 원값
      표준 입력의 원값 한 줄로 지금 키와 옛 키마다 참조값을 만든다. 판정 기록의 ref_kid 와 같은 키 ID 의 참조값으로 찾는다.
      원값은 화면·파일에 남기지 않는다.

판정 기록은 바꾸지 않는다(봉인 사슬 그대로). 옛 기록은 옛 키 ID 를 그대로 가진다(판 1·2 기록은 HMAC-01).
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
from pathlib import Path

from backend.common.audit_trail import KEY_FILE as AUDIT_KEY_FILE
from backend.common.audit_trail import open_trail
from backend.common.canonical import hmac_hex, sha256_hex
from backend.common.refs import KEY_FILE, RETIRED_FILE, InstitutionRefs, candidates, load_refs, parse_key_record
from lab.tools.policy import AUDIT_FILE, DEFAULT_ACTOR

KID_RE = re.compile(r"^HMAC-[0-9]{2,6}$")
DEFAULT_STATE = Path("state")


def _keys_dir(state: Path) -> Path:
    return state / "core" / "keys"


def _write_private(path: Path, obj: object) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=1), encoding="utf-8", newline="\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def retired_refs(state: Path) -> list[InstitutionRefs]:
    path = _keys_dir(state) / RETIRED_FILE
    if not path.exists():
        return []
    records = json.loads(path.read_text(encoding="utf-8")).get("keys", [])
    return [InstitutionRefs(master, kid) for kid, master in (parse_key_record(r) for r in records)]


def fingerprint(master: bytes) -> str:
    return sha256_hex(b"n2sf-hmac-fingerprint:" + master)[:16]


def next_kid(active: str, retired: list[InstitutionRefs]) -> str:
    used = [active, *(r.kid for r in retired)]
    numbers = [int(k.split("-")[1]) for k in used if KID_RE.fullmatch(k)]
    return f"HMAC-{max(numbers, default=1) + 1:02d}"


def rotate(state: Path, kid: str | None = None, actor: str = DEFAULT_ACTOR) -> dict:
    keys = _keys_dir(state)
    current_path = keys / KEY_FILE
    old_kid, old_master = parse_key_record(json.loads(current_path.read_text(encoding="utf-8")))
    retired = retired_refs(state)
    new_kid = kid or next_kid(old_kid, retired)
    if not KID_RE.fullmatch(new_kid) or new_kid in {old_kid, *(r.kid for r in retired)}:
        raise SystemExit(f"새 키 ID 는 HMAC-NN 형식이고 이미 쓴 적이 없어야 한다: {new_kid}")
    audit_key = state / "admin" / "keys" / AUDIT_KEY_FILE
    if not audit_key.exists():
        raise SystemExit(f"조작 기록 키가 없다({audit_key}). 기록 없이 키를 바꾸지 않는다")
    trail = open_trail(state / "admin" / "audit" / AUDIT_FILE, audit_key)
    new_master = os.urandom(32)
    actor_ref = hmac_hex(trail.writer.key, b"actor:" + actor.encode("utf-8"))[:16]
    row = trail.append("hmac_rotate", actor_ref=actor_ref, old_kid=old_kid, new_kid=new_kid,
                       old_fingerprint=fingerprint(old_master), new_fingerprint=fingerprint(new_master))
    retired_path = keys / RETIRED_FILE
    records = json.loads(retired_path.read_text(encoding="utf-8")).get("keys", []) if retired_path.exists() else []
    records.append({"kid": old_kid, "key": base64.b64encode(old_master).decode("ascii"), "retired_at": row["ts"]})
    _write_private(retired_path, {"keys": records})
    _write_private(current_path, {"kid": new_kid, "key": base64.b64encode(new_master).decode("ascii")})
    return {"old_kid": old_kid, "new_kid": new_kid, "retired": len(records), "audit_seq": row["seq"]}


def match(state: Path, label: str, value: str) -> list[dict]:
    active = load_refs(_keys_dir(state) / KEY_FILE)
    return candidates(active, retired_refs(state), label, value)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("rotate", help="기관 HMAC 키를 새 키 ID 로 바꾼다")
    r.add_argument("--state", type=Path, default=DEFAULT_STATE)
    r.add_argument("--kid", default=None)
    r.add_argument("--actor", default=DEFAULT_ACTOR)
    m = sub.add_parser("match", help="표준 입력의 원값으로 키 ID 별 참조값을 만든다")
    m.add_argument("--state", type=Path, default=DEFAULT_STATE)
    m.add_argument("--label", choices=("request-ref", "terminal-ref", "user-ref"), default="request-ref")
    a = ap.parse_args(argv)
    if a.cmd == "rotate":
        out = rotate(a.state, a.kid, a.actor)
        print(f"기관 HMAC 키를 {out['old_kid']} 에서 {out['new_kid']} 로 바꿨다(옛 키 {out['retired']}개 보관, 조작 기록 {out['audit_seq']}번).")
        print("core 를 다시 띄우면 새 판정 기록부터 새 키 ID 로 남는다.")
        return 0
    value = sys.stdin.readline().rstrip("\r\n")
    if not value:
        print("표준 입력에 원값 한 줄을 넣는다", file=sys.stderr)
        return 2
    for c in match(a.state, a.label, value):
        print(f"{c['kid']}{' (지금 키)' if c['active'] else ''}  {c['ref']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
