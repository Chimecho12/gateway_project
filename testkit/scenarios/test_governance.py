"""거버넌스 틀(GOV-ORG-01·02 책임 분담표, GOV-PRV-03 공개본 검사)과 사람·장비 항목 명령(NFR-ENV-08·10, NFR-SEC-11)의 자리."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


raci = _load("check_raci")
public = _load("check_public")


def test_raci_template_has_one_accountable_per_activity_and_empty_names():
    text = (ROOT / "docs" / "governance" / "raci.md").read_text(encoding="utf-8")
    problems, rc = raci.check(text)
    assert rc == 0 and problems == []
    people = raci.table_after(text.splitlines(), "역할을 맡는 사람")
    assert len(people) == 7 and all(row[1] == "" and row[2] == "" for row in people[1:])  # 이름·대리 칸은 비움(팀이 채움)
    problems, rc = raci.check(text, final=True)
    assert rc == 1 and any("이름이 비어" in p for p in problems) and any("판이 0" in p for p in problems)


def test_raci_check_rejects_two_or_no_accountable_and_unknown_values():
    text = (ROOT / "docs" / "governance" / "raci.md").read_text(encoding="utf-8")
    two = text.replace("| 단말 격리 | A/R | R | I | - | - | - |", "| 단말 격리 | A/R | A | I | - | - | - |")
    none = text.replace("| 릴레이 운영 | I | I | - | - | A/R | - |", "| 릴레이 운영 | I | I | - | - | R | - |")
    odd = text.replace("| 증적 조회·내보내기 | I | C | A/R | - | - | - |", "| 증적 조회·내보내기 | I | X | A/R | - | - | - |")
    for changed, expect in ((two, "A 가 2개"), (none, "A 가 0개"), (odd, "알 수 없는 값")):
        problems, rc = raci.check(changed)
        assert rc == 1 and any(expect in p for p in problems), (expect, problems)
    filled = text.replace("판: 0(틀, 이름 없음)", "판: 1").replace("확정일:\n", "확정일: 2026-12-20\n")
    for role in ("보안 관리자", "시스템 운영자", "감사자", "개발팀", "중계 사업자", "AI 서비스 제공자"):
        filled = filled.replace(f"| {role} |  |", f"| {role} | 담당 |", 1)
    assert raci.check(filled, final=True) == ([], 0)


def test_public_check_passes_current_results_and_flags_leaks(tmp_path):
    assert public.check(list(public.DEFAULT)) == ([], 0)
    (tmp_path / "fr_tst_05.md").write_text("| H | x |\nAN01\n", encoding="utf-8")
    (tmp_path / "fr_tst_05_later.md").write_text("AN05\n노드 203.0.113.5, 루프백 127.0.0.1\n", encoding="utf-8")
    assert public.check([str(tmp_path)]) == ([], 0)
    leak = tmp_path / "leak.json"
    leak.write_text(json.dumps({"addr": "10.20.30.40", "who": "kim@agency.go.kr", "rrn": "900101-1234567", "phone": "010-1234-5678",
                                "note": "AGE-SECRET-KEY-1" + "Q" * 40, "hf": "hf_" + "a" * 34}), encoding="utf-8")
    problems, rc = public.check([str(tmp_path)])
    kinds = " ".join(problems)
    assert rc == 1 and "내부 주소 10.20.x.x" in kinds and kinds.count("개인정보") == 3 and "열쇠" in kinds and "토큰" in kinds
    assert "900101-1234567" not in kinds and "a" * 34 not in kinds  # 찾은 값은 앞 몇 글자만
    (tmp_path / "fr_tst_05.md").unlink()
    problems, rc = public.check([str(tmp_path)])
    assert any("경로 ① 대조" in p for p in problems) and any("음성 대조 AN01" in p for p in problems)


def test_people_and_equipment_commands_exist():
    ps = (ROOT / "deploy" / "virtualbox" / "n2sf.ps1").read_text(encoding="utf-8-sig")
    for name in ("function Cmd-Memory", "function Cmd-Snapshot", "function Cmd-ZoneCheck", '"memory"', '"snapshot"', '"zone-check"'):
        assert name in ps, name
    vm = (ROOT / "deploy" / "vm" / "common" / "n2sf-vm.sh").read_text(encoding="utf-8")
    assert "  mem)\n" in vm and "  keys)\n" in vm
    cfg = json.loads((ROOT / "deploy" / "virtualbox" / "n2sf.config.json").read_text(encoding="utf-8"))
    assert cfg["vbox"]["memory_mb"] == {"gw": 5120, "term1": 1536, "term2": 768, "relay": 768, "node": 2048}  # NFR-ENV-08 시작값
