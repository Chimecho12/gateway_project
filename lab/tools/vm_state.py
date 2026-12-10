"""다중 VM 배포용 상태 나누기와 검사(deploy/README.md 'VM 별로 받는 열쇠', scripts/multivm_sim.sh).

provision 은 관리 PC 한 곳에서 전체 상태를 만든다. 이 도구는 그 상태를 VM 별 폴더로 나눠, 각 VM 이 자기 구성요소의
폴더만 받게 한다. 정책 묶음 서명 열쇠(admin)와 시험 발급자 비밀 JWK(issuer)는 어느 VM 에도 보내지 않는다(관리 PC 전용).

  python -m lab.tools.vm_state split --master state --out <폴더>    <폴더>/{gw,term,term2,relay,node}/ 를 만든다(이미 있으면 거부)
  python -m lab.tools.vm_state check --root <폴더>                   VM 마다 다른 VM·관리 PC 의 비밀 열쇠가 없는지 확인
  python -m lab.tools.vm_state table                                 VM 별 비밀 열쇠 표(Markdown)

비밀 열쇠의 구성요소 배치는 provision.KEY_PLACEMENT 가 정본이다. 여기서는 구성요소 → VM 대응만 정한다.
정책 묶음·상태, runtime, control_data, obs 폴더를 준비한다. 값은 출력하지 않는다(파일 이름만).
"""
from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

from lab.tools.provision import KEY_PLACEMENT

# 구성요소(상태 폴더) → VM. PC 는 관리 PC(VM 아님)
COMPONENT_VM = {
    "core": "gw", "egress": "gw", "dlp": "gw", "node_int": "gw", "pathmon": "gw", "control": "gw", "iam": "gw",
    "control_agent": "gw",  # 업무망 에이전트 수신(/agent/* 만, D4)
    "terminal": "term", "agent": "term",  # 업무 단말 term-1 과 그 단말의 모의 에이전트(같은 단말 인증서 TERM-LAB-001)
    "terminal2": "term2", "agent2": "term2",  # 업무 단말 term-2(TERM-LAB-002, 단말마다 다른 인증서·참조값, D5)
    "relay": "relay",
    "node": "node",
    "admin": "pc", "issuer": "pc",
}
VMS = ("gw", "term", "term2", "relay", "node")
# VM 별 빈 쓰기 폴더(컨테이너가 쓰는 곳)
WRITABLE = {
    "gw": ("policy_live", "policy_status", "control_data", "terminals", "terminal_policy_live", "runtime/core", "runtime/egress",
           "runtime/pathmon", "runtime/node_int", "runtime/control_agent"),
    "term": ("runtime/agent", "runtime/fw"),  # fw: 단말 방화벽 적용기(호스트 서비스·모의 컨테이너)의 상태
    "term2": ("runtime/agent", "runtime/fw"),
    "relay": ("obs",),
    "node": ("obs", "runtime/node"),
}
# KEY_PLACEMENT 에 없지만 비밀인 파일(구성요소 폴더 기준 상대 경로 → 구성요소)
EXTRA_SECRETS = {
    "keys/telemetry.json": ("core", "egress", "pathmon"),
    "keys/user-001.json": ("terminal", "terminal2"),
    "login/accounts.json": ("terminal", "terminal2"),  # 단말 화면 로그인 비밀번호 대조값(scrypt, 원문 없음, FR-OPS-07)
}


def secrets_by_vm() -> dict[str, list[str]]:
    """VM → 그 VM 만 가져야 하는 비밀 파일(상태 루트 기준 상대 경로)."""
    out: dict[str, list[str]] = {vm: [] for vm in (*VMS, "pc")}
    for table in (KEY_PLACEMENT, EXTRA_SECRETS):
        for rel, comps in table.items():
            for comp in comps:
                out[COMPONENT_VM[comp]].append(f"{comp}/{rel}")
    return {vm: sorted(set(v)) for vm, v in out.items()}


def split(master: Path, out: Path) -> None:
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"{out} 가 비어 있지 않다. 새 폴더로 나눈다(섞지 않음)")
    for vm in VMS:
        root = out / vm
        root.mkdir(parents=True)
        for comp, owner in COMPONENT_VM.items():
            if owner == vm and (master / comp).is_dir():
                shutil.copytree(master / comp, root / comp)
        for rel in WRITABLE[vm]:
            (root / rel).mkdir(parents=True, exist_ok=True)
        if vm == "gw":
            status = master / "policy_status" / "policy_status.json"
            if not status.is_file():
                status = master / "policy_live" / "policy_status.json"
            if status.is_file():
                shutil.copy2(status, root / "policy_status" / status.name)
    print(f"VM 별 상태를 나눴다: {', '.join(VMS)} (관리 PC 전용: admin, issuer)")


def check(root: Path) -> int:
    table = secrets_by_vm()
    fail = 0
    for vm in VMS:
        base = root / vm
        if not base.is_dir():
            print(f"{vm}: 폴더 없음")
            fail += 1
            continue
        allowed = {c for c, o in COMPONENT_VM.items() if o == vm} | {p.split("/")[0] for p in WRITABLE[vm]}
        extra = sorted(p.name for p in base.iterdir() if p.name not in allowed)
        foreign = [rel for other, rels in table.items() if other != vm for rel in rels if (base / rel).exists()]
        own_missing = [rel for rel in table[vm] if not (base / rel).exists() and not rel.startswith("iam/")]
        ok = not extra and not foreign
        print(f"{vm}: 구성요소 폴더 {sorted(p.name for p in base.iterdir())}  다른 VM 열쇠 {len(foreign)}건  "
              f"자기 열쇠 {len(table[vm]) - len(own_missing)}/{len(table[vm])}  {'정상' if ok else '위반'}")
        for rel in foreign:
            print(f"  다른 VM 의 열쇠: {rel}")
        for name in extra:
            print(f"  이 VM 에 없어야 할 폴더: {name}")
        fail += 0 if ok else 1
    return fail


def markdown_table() -> str:
    table = secrets_by_vm()
    rows = ["| 받는 곳 | 비밀 파일(상태 폴더 기준) |", "|---|---|"]
    names = {"gw": "gw", "term": "term-1", "term2": "term-2", "relay": "relay", "node": "node", "pc": "관리 PC(어느 VM 에도 보내지 않음)"}
    for vm in (*VMS, "pc"):
        rows.append(f"| {names[vm]} | {', '.join(f'`{r}`' for r in table[vm]) or '없음'} |")
    return "\n".join(rows)


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("split")
    s.add_argument("--master", required=True, type=Path)
    s.add_argument("--out", required=True, type=Path)
    c = sub.add_parser("check")
    c.add_argument("--root", required=True, type=Path)
    sub.add_parser("table")
    a = ap.parse_args()
    if a.cmd == "split":
        split(a.master, a.out)
    elif a.cmd == "check":
        sys.exit(1 if check(a.root) else 0)
    else:
        print(markdown_table())


if __name__ == "__main__":
    main()
