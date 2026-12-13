"""검증 스크립트의 정리 실패 집계와 종료 코드를 대조한다."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CHECKS = ("docker_check", "iam_check", "multivm_sim")


@pytest.mark.parametrize("name", CHECKS)
def test_stale_checks_point_to_owned_cleanup(name):
    script = (ROOT / "scripts" / f"{name}.sh").read_text(encoding="utf-8")
    assert f"bash scripts/{name}.sh --down 으로 정리한다" in script
    assert '"--down"' in script
    assert "check_owner_init || exit 1" in script
    assert "check_cleanup_owned " in script


def _git_bash(git: str | None) -> str | None:
    if git:
        for parent in Path(git).resolve().parents:
            bash = parent / "bin" / "bash.exe"
            if bash.is_file() and ((parent / "git-bash.exe").is_file() or (parent / "usr" / "bin").is_dir()):
                return str(bash)
    return None


def _require_bash() -> str:
    bash = _git_bash(shutil.which("git")) if os.name == "nt" else shutil.which("bash")
    if not bash:
        pytest.skip("Git Bash 또는 Bash 필요")
    return bash


@pytest.mark.parametrize(("git_path", "layout"), [("cmd/git.exe", "git-bash.exe"), ("mingw64/bin/git.exe", "usr/bin")])
def test_git_bash_for_both_windows_git_paths(tmp_path, git_path, layout):
    git_root = tmp_path / "Git"
    bash = git_root / "bin" / "bash.exe"
    bash.parent.mkdir(parents=True)
    bash.touch()
    git = git_root / git_path
    git.parent.mkdir(parents=True, exist_ok=True)
    git.touch()
    if layout.endswith(".exe"):
        (git_root / layout).touch()
    else:
        (git_root / layout).mkdir(parents=True)
    assert _git_bash(str(git)) == str(bash.resolve())


def test_git_bash_ignores_unrelated_bash(tmp_path):
    bash = tmp_path / "bin" / "bash.exe"
    bash.parent.mkdir()
    bash.touch()
    git = tmp_path / "child" / "cmd" / "git.exe"
    git.parent.mkdir(parents=True)
    git.touch()
    assert _git_bash(str(git)) is None


@pytest.mark.parametrize("name", CHECKS)
def test_cleanup_is_in_final_exit_status(name):
    text = (ROOT / "scripts" / f"{name}.sh").read_text(encoding="utf-8")
    assert "source scripts/check_cleanup.sh" in text
    assert f"""trap 'finish_check "$?" {name}' EXIT""" in text
    assert "trap cleanup EXIT" not in text

    bash = _require_bash()
    for prior, clean, expected in [(0, 0, 0), (0, 1, 1), (2, 1, 3)]:
        script = f"""
source scripts/check_cleanup.sh
FAIL={prior}
step() {{ if [ "$2" -ne 0 ]; then FAIL=$((FAIL+1)); fi; }}
cleanup() {{ return {clean}; }}
trap 'finish_check "$?" {name}' EXIT
[ "$FAIL" -eq 0 ]
"""
        result = subprocess.run([bash, "-c", script], cwd=ROOT, capture_output=True, check=False)
        assert result.returncode == int(expected > 0)
        assert result.stdout.decode("utf-8").splitlines()[-1] == f"=== {name} 결과 fail={expected}"


@pytest.mark.parametrize("name", CHECKS)
def test_down_cleans_empty_work_and_refuses_foreign_resources(name, tmp_path):
    bash = _require_bash()
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    for script in (f"{name}.sh", "check_cleanup.sh"):
        shutil.copyfile(ROOT / "scripts" / script, scripts / script)
    work = tmp_path / ".run" / name
    script = """
docker() {
  case " $* " in
    *" --filter label=n2sf.check.owner="*) return 0 ;;
  esac
  case "$1 $2" in
    'ps -aq') [ "$FOREIGN" != containers ] || echo foreign-container ;;
    'network ls') [ "$FOREIGN" != networks ] || echo foreign-network ;;
    *) touch unexpected-docker-call; return 99 ;;
  esac
}
source "$0" --down
"""

    def down(foreign=""):
        result = subprocess.run([bash, "-c", script, f"scripts/{name}.sh"], cwd=tmp_path,
                                env={**os.environ, "FOREIGN": foreign}, capture_output=True, encoding="utf-8", check=False)
        assert not (tmp_path / "unexpected-docker-call").exists()
        return result

    for _ in range(2):
        result = down()
        assert result.returncode == 0 and "정리할 것 없음" in result.stdout
    assert down("containers").returncode == 1
    work.mkdir(parents=True)
    assert down("networks").returncode == 1 and work.is_dir()
    (work / "data").touch()
    assert down().returncode == 1 and (work / "data").is_file()
    (work / "data").unlink()
    marker = work / "owner"
    marker.write_text("invalid\n", encoding="utf-8", newline="\n")
    assert down().returncode == 1 and marker.is_file()
    marker.write_text("a" * 32 + "\n", encoding="utf-8", newline="\n")
    for foreign in ("containers", "networks"):
        result = down(foreign)
        assert result.returncode == 1 and "다른 자원" in result.stderr and marker.is_file()
    marker.unlink()
    assert down().returncode == 0 and not work.exists()
    assert down().returncode == 0
