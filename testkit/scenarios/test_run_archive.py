"""회차 기록(FR-TST-09): 시드·자료 해시·이미지·정책 판·VM 시각 비교·가상화 방식을 남기고, 회귀 스크립트의 요약 줄과 종료 코드는 그대로."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from lab.tools import run_archive as ra

ROOT = Path(__file__).resolve().parents[2]


def test_record_has_reproducibility_fields_and_no_forbidden_keys(tmp_path, monkeypatch):
    state = tmp_path / "state"
    (state / "policy_live").mkdir(parents=True)
    (state / "policy_live" / "policy_bundle.json").write_text(json.dumps({"policy_version": "p-x", "scope_version": "s-y", "issue": 4,
                                                                          "bundle_version": "8"}), encoding="utf-8")
    images = tmp_path / "images.json"
    images.write_text(json.dumps({"n2sf-lab:local": "sha256:" + "a" * 64}), encoding="utf-8-sig")  # PowerShell 이 BOM 을 붙여도 읽는다
    clocks = tmp_path / "clocks.txt"
    clocks.write_text("gw 1000.5 1000.0\nrelay 999.0 1000.0\nnode 1000.1 1000.0\n", encoding="utf-8")
    monkeypatch.delenv("N2SF_RUN_ARCHIVE", raising=False)
    target = ra.record("regress", "sim", 22, 0, images_json=str(images), clocks=str(clocks), virt="sim", out_dir=str(tmp_path / "out"), state=str(state))
    data = json.loads(target.read_text(encoding="utf-8"))
    assert data["seed"] == 20261207 and data["result"] == {"match": 22, "mismatch": 0}
    assert data["policy"]["policy_version"] == "p-x" and data["policy"]["scope_version"] == "s-y" and data["policy"]["issue"] == 4
    assert data["images"]["images"] == {"n2sf-lab:local": "sha256:" + "a" * 64}
    assert data["clocks"]["offsets_sec"] == {"gw": 0.5, "node": 0.1, "relay": -1.0} and data["clocks"]["max_abs_offset_sec"] == 1.0
    assert data["clocks"]["spread_sec"] == 1.5 and data["host"]["kind"] == "sim" and data["host"]["cpus"] >= 1
    assert set(data["datasets"]) >= {"corpus", "documents", "templates", "institutions.py"} and data["datasets"]["corpus"]["files"] > 0
    assert ra.forbidden_keys(data) == [] and str(tmp_path) not in target.read_text(encoding="utf-8")
    again = ra.record("regress", "sim", 22, 0, out_dir=str(tmp_path / "out"), state=str(state))
    assert again != target and again.exists()  # 같은 초에 두 번 남겨도 덮어쓰지 않는다


def test_record_can_be_switched_off_and_rejects_forbidden_keys(tmp_path, monkeypatch):
    monkeypatch.setenv("N2SF_RUN_ARCHIVE", "0")
    assert ra.record("suite", "docker", 1, 0, out_dir=str(tmp_path)) is None and not any(tmp_path.iterdir())
    assert ra.forbidden_keys({"a": {"token": 1}, "b": [{"path": 2}]}) == [".a.token", ".b[0].path"]


def test_dataset_hash_ignores_line_endings(tmp_path):
    for name, data in (("a", b"x\ny\n"), ("b", b"x\r\ny\r\n")):
        d = tmp_path / name / "lab" / "datasets" / "corpus"
        d.mkdir(parents=True)
        (d / "one.txt").write_bytes(data)
    assert ra.dataset_hashes(tmp_path / "a")["corpus"] == ra.dataset_hashes(tmp_path / "b")["corpus"]


@pytest.mark.parametrize("script,summary", [("suite", 'echo "합계: $PASS 일치, $FAIL 불일치"'), ("attacks", 'echo "합계: $PASS 일치, $FAIL 불일치"'),
                                            ("path_table", 'echo "불일치 $FAIL 건"')])
def test_regression_scripts_archive_after_summary_and_keep_exit_code(script, summary):
    text = (ROOT / "scripts" / f"{script}.sh").read_text(encoding="utf-8")
    lines = text.rstrip("\n").splitlines()
    assert lines[-1] == '[ "$FAIL" -eq 0 ]'  # 종료 코드는 여전히 불일치 수로 정한다
    assert lines[-4] == summary and "lab.tools.run_archive record --script " + script in lines[-2] and lines[-2].endswith(">&2")


def test_pc_regress_keeps_summary_and_collects_vm_clocks():
    ps = (ROOT / "deploy" / "virtualbox" / "n2sf.ps1").read_text(encoding="utf-8-sig")
    assert 'Say "합계: $pass 일치, $fail 불일치"' in ps and 'Save-RunArchive "regress" $pass $fail' in ps
    assert '"$VmSh clock"' in ps and "lab.tools.run_archive" in ps
    vm = (ROOT / "deploy" / "vm" / "common" / "n2sf-vm.sh").read_text(encoding="utf-8")
    assert "  clock)\n" in vm and "date +%s.%N" in vm
