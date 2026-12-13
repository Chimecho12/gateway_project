"""실제 VM 5대 배포 도구와 리허설 모의 시험.

- PC 도구 deploy/virtualbox/n2sf.ps1: UTF-8 BOM, Windows PowerShell 5.1 파서로 구문 확인, 도움말·설정 오류 메시지
- VM 안 스크립트 deploy/vm/common/install-bundle.sh·n2sf-vm.sh: bash -n, 가짜 docker·sudo 로 동작(옛 폴더 보관, .env, 토큰 값 비노출)
- 묶음 도구 lab/tools/vm_bundle.py: VM 마다 자기 열쇠만, 관리 PC 전용 열쇠 없음, sha256 목록 대조, 22건 순서
- 리허설 모의 deploy/vm/sim/rehearsal, scripts/vm_rehearsal.sh: 127.0.0.1 공개만, Docker 소켓 없음, 소유 표식 정리(--down)
실제 VM·Docker 데몬은 쓰지 않는다(scripts/vm_rehearsal.sh 가 모의 위에서 실제로 돌린다).
"""
from __future__ import annotations

import base64
import gzip
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
from pathlib import Path

import pytest
import yaml

from backend.node.serving.engine import PINS
from lab.tools import vm_bundle, vm_state

ROOT = Path(__file__).resolve().parents[2]
PS1 = ROOT / "deploy" / "virtualbox" / "n2sf.ps1"
INSTALL = ROOT / "deploy" / "vm" / "common" / "install-bundle.sh"
VMSH = ROOT / "deploy" / "vm" / "common" / "n2sf-vm.sh"
REHEARSAL = ROOT / "deploy" / "vm" / "sim" / "rehearsal"
SUBCOMMANDS = ("doctor", "vm-prepare", "build", "push", "recover", "backups", "up", "down", "status", "logs", "check", "regress", "token", "ui",
               "attack", "send", "observe", "path2", "policy-draft", "policy-sign", "wait", "resume", "reset", "model", "clip", "hf-token", "open",
               "terminal", "terminal-draft", "terminal-sign", "relay", "audit", "zone-check", "memory", "snapshot")
VM_PORTS = {"gw": 2231, "term1": 2232, "term2": 2233, "relay": 2234, "node": 2235}


def _bash() -> str:
    if os.name == "nt":
        git = shutil.which("git")
        for parent in Path(git).resolve().parents if git else []:
            bash = parent / "bin" / "bash.exe"
            if bash.is_file() and ((parent / "git-bash.exe").is_file() or (parent / "usr" / "bin").is_dir()):
                return str(bash)
        pytest.skip("Git Bash 필요")
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("bash 필요")
    return bash


def _powershell() -> str:
    exe = shutil.which("powershell.exe") if os.name == "nt" else None
    if not exe:
        pytest.skip("Windows PowerShell 5.1(powershell.exe) 필요")
    return exe


def _ps_run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([_powershell(), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(PS1), *args], cwd=ROOT,
                          capture_output=True, encoding="utf-8", errors="replace", check=False, timeout=120)


# PC 도구(n2sf.ps1) --------------------------------------------------------------------------------------------------


def test_pc_tool_is_utf8_bom_without_powershell7_only_syntax():
    data = PS1.read_bytes()
    assert data.startswith(b"\xef\xbb\xbf")  # 한국어가 들어 있어 5.1 이 UTF-8 로 읽도록
    code = "\n".join(line for line in data[3:].decode("utf-8").splitlines() if not line.lstrip().startswith("#"))
    for ps7 in ("??", "?.", "-Parallel", "$PSStyle", "Join-String", "-AsHashtable", "ConvertFrom-Json -Depth", "clean {"):
        assert ps7 not in code, ps7
    assert "$Utf8 = New-Object System.Text.UTF8Encoding $false" in code
    # 5.1 은 첫 출력 때 쓰기 인코딩을 정하므로 어떤 출력보다 먼저 바꾼다(G6-1). 끝날 때와 Die 에서 되돌린다(N-L1).
    assert code.index("[Console]::InputEncoding = $Utf8") < code.index("Write-Host")
    assert code.index("[Console]::OutputEncoding = $Utf8") < code.index("Write-Host")
    assert "[Console]::InputEncoding = $priorConsoleInput" in code
    assert "[Console]::OutputEncoding = $priorConsoleOutput" in code
    assert re.search(r"function Die\(.*Restore-Console; exit \$code", code)
    assert re.search(r"\} finally \{\n  Restore-Console\n\}\nexit ", code)


def test_pc_tool_parses_with_windows_powershell_5():
    exe = _powershell()
    script = ("$e=$null; $t=$null; [void][System.Management.Automation.Language.Parser]::ParseFile($env:N2SF_PS1, [ref]$t, [ref]$e); "
              "'{0} {1}' -f $PSVersionTable.PSVersion.Major, $e.Count; $e | ForEach-Object { $_.Extent.StartLineNumber.ToString() + ': ' + $_.Message }")
    r = subprocess.run([exe, "-NoProfile", "-Command", script], env={**os.environ, "N2SF_PS1": str(PS1)},
                       capture_output=True, encoding="utf-8", errors="replace", check=False, timeout=120)
    assert r.stdout.splitlines()[0] == "5 0", r.stdout + r.stderr


def test_pc_tool_ssh_remote_command_literals_do_not_contain_double_quotes():
    script = """
$t = $null; $e = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($env:N2SF_PS1, [ref]$t, [ref]$e)
$calls = $ast.FindAll({
  param($node)
  $node -is [System.Management.Automation.Language.CommandAst] -and
    $node.GetCommandName() -in @('Invoke-Vm', 'Get-VmOutput', 'Invoke-VmTty', 'Ssh-Args')
}, $true)
if ($calls.Count -lt 10 -or $e.Count) { exit 2 }
foreach ($call in $calls) {
  $arg = $call.CommandElements[2]
  if ($arg -is [System.Management.Automation.Language.VariableExpressionAst]) { continue }
  if ($arg -isnot [System.Management.Automation.Language.StringConstantExpressionAst] -and
      $arg -isnot [System.Management.Automation.Language.ExpandableStringExpressionAst]) { exit 3 }
  if ($arg.Value.Contains([char]34)) { Write-Output $arg.Extent.StartLineNumber; exit 1 }
}
"""
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    r = subprocess.run([_powershell(), "-NoProfile", "-EncodedCommand", encoded],
                       env={**os.environ, "N2SF_PS1": str(PS1)}, capture_output=True,
                       encoding="utf-8", errors="replace", check=False, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr


def test_pc_tool_sdpn_reset_sends_an_admin_token_and_ask_binds_the_vm_terminal():
    # control 의 /sdpn/api/gov 는 OIDC 관리자 JWT 를 검증한다(토큰 없이 보내면 401). term2 의 질문은 TERM-LAB-002 결속 토큰으로
    text = PS1.read_text(encoding="utf-8-sig")
    body = text[text.index("function Cmd-Sdpn"):text.index("function Cmd-Send")]
    reset = body[body.index('"reset" {'):body.index('"ask" {')]
    assert 'Get-Tokens "admin"' in reset and re.search(r'Invoke-Api "POST" "/sdpn/api/gov" \$t\.admin ', reset)
    assert "$t = $null" in reset  # 토큰 값을 오래 들고 있지 않는다
    ask = body[body.index('"ask" {'):]
    assert '"--terminal-id", $TermIds[$vm]' in ask
    assert re.search(r'\$TermIds = @\{ "term1" = "TERM-LAB-001"; "term2" = "TERM-LAB-002" \}', text)


def test_pc_tool_ssh_without_input_does_not_inherit_the_console():
    # 실제 콘솔에서 push 의 ssh -t(설치) 뒤 입력 없는 ssh 가 콘솔 입력을 물려받아 끝나지 않았다. -n 으로 막는다.
    script = """
$t = $null; $e = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($env:N2SF_PS1, [ref]$t, [ref]$e)
if ($e.Count) { exit 2 }
$defs = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
  $n.Name -in @('Get-Opt', 'Vm-Port', 'Ssh-Opts', 'Assert-RemoteCommand', 'Ssh-Args') }, $true)
foreach ($d in $defs) { . ([scriptblock]::Create($d.Extent.Text)) }
$Cfg = [pscustomobject]@{ vms = [pscustomobject]@{ gw = [pscustomobject]@{ port = 2231 } } }
$Key = 'k'; $KnownHosts = 'kh'; $User = 'u'; $SshHost = 'h'; $Interactive = $true
'none=' + (@(Ssh-Args gw 'true') -join ' ')
'with=' + (@(Ssh-Args gw 'cat' -WithInput) -join ' ')
'batch=' + (@(Ssh-Args gw 'true' -Batch) -join ' ')
$users = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and
  $n.GetCommandName() -eq 'Ssh-Opts' }, $true) | ForEach-Object {
  $p = $_.Parent
  while ($p -and $p -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $p = $p.Parent }
  $p.Name
}
'opts=' + ((@($users) | Sort-Object -Unique) -join ' ')
"""
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    r = subprocess.run([_powershell(), "-NoProfile", "-EncodedCommand", encoded],
                       env={**os.environ, "N2SF_PS1": str(PS1)}, capture_output=True,
                       encoding="utf-8", errors="replace", check=False, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
    out = dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line and line.split("=", 1)[0].isalpha())
    assert out["none"].split()[-3:] == ["-n", "u@h", "true"], out
    assert "-n" not in out["with"].split() and out["with"].split()[-2:] == ["u@h", "cat"], out
    assert "BatchMode=yes" in out["batch"].split() and out["batch"].split()[-3:] == ["-n", "u@h", "true"], out
    # 입력 없는 ssh 는 모두 Ssh-Args 를 거친다. -t(sudo 비밀번호)와 별도 창의 -N 전달만 Ssh-Opts 를 직접 쓴다.
    assert out["opts"].split() == ["Cmd-Ui", "Invoke-VmTty", "Ssh-Args"], out


def test_pc_tool_help_lists_every_subcommand_and_reports_config_errors(tmp_path):
    r = _ps_run("help")
    assert r.returncode == 0, r.stdout + r.stderr
    # 명령 칸: "  doctor  ..." 또는 "  up | down  ..."
    listed = {w for m in re.finditer(r"^  ([a-z0-9-]+(?: \| [a-z0-9-]+)*)", r.stdout, re.M) for w in m.group(1).split(" | ")}
    assert set(SUBCOMMANDS) <= listed, set(SUBCOMMANDS) - listed
    r = _ps_run("-Config", str(tmp_path / "missing.json"), "status")
    assert r.returncode == 2 and "설정 파일이 없다" in r.stdout
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    r = _ps_run("-Config", str(bad), "status")
    assert r.returncode == 2 and "설정 파일 JSON 오류" in r.stdout
    r = _ps_run("-Config", str(REHEARSAL / "rehearsal.config.json"), "no-such-command")
    assert r.returncode != 0


def _ps_env(*args: str, env: dict) -> subprocess.CompletedProcess:
    return subprocess.run([_powershell(), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(PS1), *args], cwd=ROOT, env=env,
                          capture_output=True, encoding="utf-8", errors="replace", check=False, timeout=120)


def test_pc_tool_reads_the_config_from_n2sf_config_when_none_is_given(tmp_path):
    # 가이드는 명령어 파일 블록을 실제 VM·리허설 모의에서 그대로 쓰고, 모의에서는 창마다 $env:N2SF_CONFIG 만 바꾼다
    env = {**os.environ, "N2SF_CONFIG": str(tmp_path / "from-env.json")}
    r = _ps_env("status", env=env)
    assert r.returncode == 2 and "설정 파일이 없다" in r.stdout and "from-env.json" in r.stdout
    r = _ps_env("-Config", str(tmp_path / "given.json"), "status", env=env)  # -Config 가 먼저다
    assert r.returncode == 2 and "given.json" in r.stdout and "from-env.json" not in r.stdout
    r = _ps_env("model", "bogus", env={**os.environ, "N2SF_CONFIG": str(REHEARSAL / "rehearsal.config.json")})
    assert r.returncode == 2 and "N2SF_CONFIG" in r.stdout and "종류 rehearsal" in r.stdout and "사용: model" in r.stdout
    r = _ps_env("clip", "C", env={**os.environ, "N2SF_CONFIG": str(REHEARSAL / "rehearsal.config.json")})
    assert r.returncode == 2 and "사용: clip" in r.stdout


def test_pc_tool_open_builds_screen_addresses_from_the_config_without_a_browser_when_asked():
    # 가이드 4장: 관리자 B 탭(위험·통제)과 관리 대시보드를 같은 명령으로 연다. 자동 점검은 N2SF_NO_BROWSER=1 로 브라우저를 띄우지 않는다
    sim = {**os.environ, "N2SF_CONFIG": str(REHEARSAL / "rehearsal.config.json"), "N2SF_NO_BROWSER": "1"}
    expect = {"term": "http://127.0.0.1:18090/", "live": "http://127.0.0.1:18087/ui/pathctl/#/live",
              "risk": "http://127.0.0.1:18087/ui/pathctl/#/risk", "admin": "http://127.0.0.1:18087/ui/admin/#/verdicts",
              "flow": "http://127.0.0.1:18087/ui/pathctl/#/flow", "conditions": "http://127.0.0.1:18087/ui/pathctl/#/conditions",
              "policy": "http://127.0.0.1:18087/ui/admin/#/policy", "terminals": "http://127.0.0.1:18087/ui/admin/#/terminals",
              "dp-audit": "http://127.0.0.1:18087/ui/admin/#/dp-audit", "sdpn": "http://127.0.0.1:18087/sdpn/"}
    for page, url in expect.items():
        r = _ps_env("open", page, env=sim)
        assert r.returncode == 0 and f"주소: {url}" in r.stdout, (page, r.stdout + r.stderr)
    r = _ps_env("open", "risk", "-NoBrowser", env={**os.environ, "N2SF_CONFIG": str(ROOT / "deploy" / "virtualbox" / "n2sf.config.json")})
    assert r.returncode == 0 and "주소: http://192.168.60.10:8087/ui/pathctl/#/risk" in r.stdout
    r = _ps_env("open", "nothing", env=sim)
    assert r.returncode == 2 and "사용: open <term|live|flow|risk|conditions|admin|policy|terminals|dp-audit|sdpn>" in r.stdout
    text = PS1.read_text(encoding="utf-8-sig")
    assert 'if ($env:N2SF_NO_BROWSER -eq "1") { $NoBrowser = [switch]$true }' in text
    ui = text[text.index("function Cmd-Ui"):text.index("function Cmd-Attack")]
    assert "if (-not $NoBrowser) {" in ui  # ui 도 같은 스위치를 따른다


def test_pc_tool_down_reports_each_vm_and_fails_when_one_does_not_stop():
    text = PS1.read_text(encoding="utf-8-sig")
    down = text[text.index("function Cmd-Down"):text.index("function Cmd-Status")]
    assert '$rc = Invoke-Vm $vm "$VmSh down"' in down and "if ($fail -gt 0) { return 1 }" in down and "down 끝" in down


# 시연 가이드와 명령어 파일(docs/live_demo) --------------------------------------------------------------------------

LIVE_DEMO = ROOT / "docs" / "live_demo"


def _command_blocks() -> dict[str, str]:
    text = (LIVE_DEMO / "COMMANDS.txt").read_bytes()
    assert text.startswith(b"\xef\xbb\xbf")  # 메모장·PowerShell 5.1 이 UTF-8 로 읽도록
    body = text[3:].decode("utf-8")
    assert "\r" not in body  # 저장소 규칙 LF(메모장은 LF 를 그대로 줄바꿈으로 보인다)
    heads = list(re.finditer(r"^# \[(\d+-\d+)\] (.+)$", body, re.M))
    blocks = {}
    for i, m in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(body)
        assert m.group(1) not in blocks, f"번호 겹침 {m.group(1)}"
        blocks[m.group(1)] = body[m.start():end]
    return blocks


def test_command_file_blocks_are_numbered_located_and_free_of_secrets():
    blocks = _command_blocks()
    assert len(blocks) >= 40
    for bid, b in blocks.items():
        assert re.search(r"^# 실행 위치: \[(PC PowerShell|PC PowerShell\(관리자\)|VM 안|팀 PC WSL)\]", b, re.M), bid
        assert re.search(r"^# 바꿀 값: ", b, re.M), bid
        if "n2sf.ps1" in b and "Set-Location" in b:  # 저장소 폴더를 쓰는 블록은 맨 위에 $REPO 를 둔다
            assert '$REPO = "C:\\n2sf\\gateway_project"' in b, bid
    whole = "\n".join(blocks.values())
    assert not re.search(r"C:\\Users\\(?!<)", whole)  # 사용자 계정 경로 대신 $env:USERPROFILE
    assert not re.search(r"eyJ[A-Za-z0-9_-]{10,}|BEGIN [A-Z ]*PRIVATE KEY|ssh-ed25519 AAAA", whole)
    assert "Read-Host" not in whole and "-AsPlainText" not in whole  # 비밀번호를 파일·변수로 받지 않는다
    # n2sf.ps1 하위 명령은 도구가 아는 것만
    used = {m.group(1) for m in re.finditer(r"n2sf\.ps1 ([a-z0-9-]+)", whole)}
    assert used <= set(SUBCOMMANDS) | {"help"}, used - set(SUBCOMMANDS)


def test_guide_points_only_at_command_blocks_that_exist_and_covers_every_scene():
    blocks = _command_blocks()
    guide = (LIVE_DEMO / "GUIDE.md").read_text(encoding="utf-8")
    refs = set(re.findall(r"명령어 파일 \[(\d+-\d+)\]", guide))
    assert refs and refs <= set(blocks), refs - set(blocks)
    assert set(blocks) <= refs, set(blocks) - refs  # 명령어 파일의 블록은 모두 가이드 어딘가에서 쓴다
    for scene in ("L1", "L2", "L3", "L4", "L5", "L6", "L7"):
        assert re.search(rf"^#+ .*{scene}\b", guide, re.M), scene
    for img in re.findall(r"\]\((img/[^)]+)\)", guide):
        assert (LIVE_DEMO / img).is_file(), img
    assert not re.search(r"C:\\Users\\(?!<)", guide)
    assert not re.search(r"eyJ[A-Za-z0-9_-]{10,}|BEGIN [A-Z ]*PRIVATE KEY", guide)


def test_live_demo_native_argument_literals_keep_their_value_in_windows_powershell(tmp_path):
    exe = _powershell()
    script = """
$names = @('ssh', 'scp', 'ssh-keygen', 'ssh-add', 'git', 'docker', 'icacls', 'powershell', 'bash', 'VBoxManage')
foreach ($file in Get-ChildItem -LiteralPath $env:N2SF_PS_BLOCKS -Filter '*.ps1') {
  $tokens = $null
  $errors = $null
  $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
  if ($errors.Count) { Write-Output "$($file.Name): $errors"; exit 2 }
  $calls = $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true)
  foreach ($call in $calls) {
    $cmd = $call.CommandElements[0]
    $name = $call.GetCommandName() -replace '\\.exe$', ''
    if ($name -notin $names -and $cmd -isnot [System.Management.Automation.Language.VariableExpressionAst] -and
        $cmd.Value -notmatch '\\.exe$') { continue }
    foreach ($arg in $call.CommandElements | Select-Object -Skip 1) {
      if (($arg -is [System.Management.Automation.Language.StringConstantExpressionAst] -or
           $arg -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) -and $arg.Value.Contains([char]34)) {
        Write-Output "$($file.Name):$($arg.Extent.StartLineNumber)"
        exit 1
      }
    }
  }
}
"""
    sources = {bid: code for bid, code in _command_blocks().items() if "# 실행 위치: [PC PowerShell" in code}
    guide = (LIVE_DEMO / "GUIDE.md").read_text(encoding="utf-8")
    sources.update({f"guide-{i}": code for i, code in enumerate(
        re.findall(r"^\s*\x60{3}(?:powershell|ps1)\n(.*?)^\s*\x60{3}", guide, re.I | re.M | re.S))})
    for bid, code in sources.items():
        (tmp_path / f"{bid}.ps1").write_text(code, encoding="utf-8-sig")
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    command = [exe, "-NoProfile", "-EncodedCommand", encoded]
    env = {**os.environ, "N2SF_PS_BLOCKS": str(tmp_path)}
    r = subprocess.run(command, env=env, capture_output=True, encoding="utf-8", errors="replace", timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
    (tmp_path / "bad.ps1").write_text("""ssh host 'tr -d "\\r"'\n""", encoding="utf-8-sig")
    r = subprocess.run(command, env=env, capture_output=True, encoding="utf-8", errors="replace", timeout=120)
    assert r.returncode == 1 and "bad.ps1:1" in r.stdout


def _keys(obj) -> set[str]:
    if isinstance(obj, dict):
        return set(obj) | {k for v in obj.values() for k in _keys(v)}
    return set()


def test_configs_point_at_the_same_five_vms_and_hold_no_secrets():
    real = json.loads((ROOT / "deploy" / "virtualbox" / "n2sf.config.json").read_text(encoding="utf-8"))
    sim = json.loads((REHEARSAL / "rehearsal.config.json").read_text(encoding="utf-8"))
    for cfg in (real, sim):
        assert {vm: v["port"] for vm, v in cfg["vms"].items()} == VM_PORTS
        assert {vm: v["role"] for vm, v in cfg["vms"].items()} == {"gw": "gw", "term1": "term", "term2": "term2", "relay": "relay", "node": "node"}
        assert cfg["ssh_host"] == "127.0.0.1" and cfg["ssh_user"] == "n2sflab"
        assert not {k.lower() for k in _keys(cfg)} & {"password", "passwd", "secret", "token", "private_key"}  # 열쇠는 경로만
    assert real["control_url"] == "http://192.168.60.10:8087" and real["ui_port"] == 8090
    assert real["ssh_key"] == "%USERPROFILE%\\.ssh\\id_ed25519_n2sf" and real["vbox"]["node_memory_mb"] == 2048
    assert "compose_extra" not in real["vms"]["node"]  # 모의 전용 덮어쓰기는 실제 VM 에 쓰지 않는다
    assert sim["control_url"] == "http://127.0.0.1:18087" and sim["ui_port"] == 18090
    assert sim["vms"]["node"]["compose_extra"] == "deploy/vm/sim/rehearsal/node-threads.yml"
    for k in ("ssh_key", "known_hosts", "dist", "run_dir"):  # 모의 전용 열쇠·묶음은 .run 아래(커밋 안 함)
        assert sim[k].startswith(".run/vm_rehearsal/"), k


# 리허설 모의 compose 와 VM 덮어쓰기 ---------------------------------------------------------------------------------


def _compose_loader():
    class Loader(yaml.SafeLoader):
        pass

    def tagged(loader, node):
        if isinstance(node, yaml.SequenceNode):
            return loader.construct_sequence(node)
        if isinstance(node, yaml.MappingNode):
            return loader.construct_mapping(node)
        return loader.construct_scalar(node)

    for tag in ("!reset", "!override"):
        Loader.add_constructor(tag, tagged)
    return Loader


def test_rehearsal_hosts_publish_only_on_loopback_and_never_get_the_docker_socket():
    text = (REHEARSAL / "compose.yml").read_text(encoding="utf-8")
    assert "docker.sock" not in text
    c = yaml.safe_load(text)
    ports = sorted(p for s in c["services"].values() for p in s.get("ports", []))
    assert ports == sorted([f"127.0.0.1:{p}:22" for p in VM_PORTS.values()] + ["127.0.0.1:18087:8087"])
    # VirtualBox 내부 네트워크·host-only 자리: 실제 VM 과 같은 대역의 internal 망
    subnets = {n: c["networks"][n]["ipam"]["config"][0]["subnet"] for n in ("pub", "ext", "cloud", "mgmt")}
    assert subnets == {"pub": "10.10.1.0/24", "ext": "10.20.1.0/24", "cloud": "10.30.1.0/24", "mgmt": "192.168.60.0/24"}
    assert all(c["networks"][n]["internal"] is True for n in subnets)
    for kind in ("networks", "volumes"):
        for name, spec in c[kind].items():
            assert "n2sf.check.owner" in spec["labels"] and spec["name"].startswith("n2sf-rh-"), (kind, name)
    assert all(s["cpus"] == 1 for n, s in c["services"].items() if n != "mgmtpc")  # 실제 VM 다섯 대 모두 1 vCPU
    # node 메모리는 실제 VM 과 같다: 기본 2048m(GPT-2), Gemma 3 가중치가 있으면 실행기가 3072m 로 준다(n2sf.ps1 vm-prepare 와 같은 기준)
    assert c["services"]["node"]["mem_limit"] == "${N2SF_RH_NODE_MEM:-2048m}"
    runner = (ROOT / "scripts" / "vm_rehearsal.sh").read_text(encoding="utf-8")
    assert "export N2SF_RH_NODE_MEM=3072m; else export N2SF_RH_NODE_MEM=2048m" in runner
    assert runner.index("N2SF_RH_NODE_MEM") < runner.index("$RH up -d")
    assert {n: s["interface_name"] for n, s in c["services"]["gw"]["networks"].items()} == {
        "nat-gw": "enp0s3", "pub": "enp0s8", "ext": "enp0s9", "mgmt": "enp0s10"}
    mgmtpc = c["services"]["mgmtpc"]
    assert "privileged" not in mgmtpc and mgmtpc["cap_drop"] == ["ALL"] and mgmtpc["read_only"] is True
    # 특권 컨테이너는 리허설 모의에서만
    for path in [ROOT / "docker-compose.yml", ROOT / "deploy" / "compose.gpt2.yml", *ROOT.glob("deploy/vm/*/compose*.yml")]:
        assert "privileged" not in path.read_text(encoding="utf-8"), path
    host = (REHEARSAL / "Dockerfile.host").read_text(encoding="utf-8")
    assert "COPY deploy/vm/common/guard.nft /etc/n2sf/guard.nft" in host
    assert re.search(r"^FROM ubuntu:24\.04@sha256:[0-9a-f]{64}$", host, re.M)


def test_term_ui_override_is_a_unix_socket_in_the_terminal_namespace():
    c = yaml.load((ROOT / "deploy" / "vm" / "term" / "compose.ui.yml").read_text(encoding="utf-8"), Loader=_compose_loader())
    ui = c["services"]["terminal_ui"]
    assert ui["network_mode"] == "service:terminal" and ui["networks"] == {}  # 새 NIC 주소 없음
    assert "ports" not in ui and ui["profiles"] == []
    assert ui["command"][-2:] == ["--uds", "/run/n2sf-ui/termui.sock"]
    assert ui["group_add"] == ["${N2SF_UI_GID:?install-bundle.sh 가 .env 에 SSH 사용자 그룹을 쓴다}"]
    assert c["services"]["terminal_ui_gate"]["profiles"] == ["not-on-this-vm"]  # TCP 공개 중계는 VM 에 두지 않는다
    extra = yaml.safe_load((REHEARSAL / "node-threads.yml").read_text(encoding="utf-8"))
    assert extra == {"services": {"node": {"environment": {"OMP_NUM_THREADS": "1", "MKL_NUM_THREADS": "1"}}}}


# 묶음 도구(vm_bundle) -----------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def dist(tmp_path_factory):
    d = tmp_path_factory.mktemp("vmdist")
    images = d / "work" / "images"
    images.mkdir(parents=True)
    for role in vm_bundle.ROLES:
        (images / f"{role}.tar").write_bytes(f"fake image {role}".encode())
    assert vm_bundle.build(d, "mock", "test") == 0
    return d


def test_each_bundle_holds_only_its_own_keys_and_no_pc_only_key(dist):
    table = vm_state.secrets_by_vm()
    assert vm_bundle.check(dist) == 0
    for role in vm_bundle.ROLES:
        folder = dist / "vm-bundles" / role
        names = set(vm_bundle.state_names(folder / "state.tar.gz"))
        assert not {n.split("/")[0] for n in names} & set(vm_bundle.PC_KEEP), role  # 정책 서명·시험 발급자 열쇠 없음
        foreign = {rel for vm, rels in table.items() if vm != role for rel in rels}
        assert not names & foreign, role
        assert {r for r in table[role] if not r.startswith("iam/")} <= names, role
        manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
        assert manifest["role"] == role and manifest["images"] == vm_bundle.role_images("mock")[role]
        assert set(manifest["secrets"]) == names & set(table[role])
        assert sorted(p.name for p in folder.iterdir()) == sorted(
            ["SHA256SUMS", "code.tar.gz", "images.tar.gz", "install-bundle.sh", "manifest.json", "state.tar.gz"])
    for rel in table["pc"]:
        assert (dist / "pc-state" / rel).is_file(), rel


def test_terminal_login_passwords_stay_on_the_pc_and_only_for_terminal_accounts(dist):
    # FR-OPS-07: 단말 화면 계정 비밀번호는 관리 PC(n2sf.ps1 clip user|experimenter)에만. term 에는 대조값만, 관리자 비밀번호는 없다
    env = dist / "pc-state" / vm_bundle.TERMINAL_LOGIN_FILE
    lines = [line for line in env.read_text(encoding="utf-8").splitlines() if line]
    assert [line.split("=", 1)[0] for line in lines] == list(vm_bundle.TERMINAL_LOGIN_ENV)
    assert all(len(line.split("=", 1)[1]) >= 16 for line in lines)
    for role in vm_bundle.ROLES:
        members = set(vm_bundle.state_names(dist / "vm-bundles" / role / "state.tar.gz"))
        assert not any(n.endswith("terminal.env") or n.endswith("keycloak.env") and role != "gw" for n in members), role
    with tarfile.open(dist / "vm-bundles" / "term" / "state.tar.gz") as tar:
        accounts = json.loads(tar.extractfile("state/terminal/login/accounts.json").read())["accounts"]
    assert set(accounts) == {"lab-user", "lab-experimenter"}
    passwords = {line.split("=", 1)[1] for line in lines}
    for entry in accounts.values():
        assert entry["verifier"]["alg"] == "scrypt" and not passwords & {str(v) for v in entry["verifier"].values()}


def test_state_archive_modes_keep_secrets_from_the_ssh_user(dist):
    with tarfile.open(dist / "vm-bundles" / "gw" / "state.tar.gz") as tar:
        modes = {m.name: m.mode for m in tar.getmembers()}
    assert modes["state"] == 0o711  # SSH 사용자는 목록을 못 보고 자기 소유 policy_live 로만 지나간다
    public = ("state/policy_live", "state/terminal_policy_live")  # PC 가 서명한 공개 문서. 컨테이너(10001)가 읽는다(D5)
    secret = [n for n in modes if n.startswith("state/") and not n.startswith(public)]
    assert secret and all(modes[n] in (0o700, 0o600) for n in secret)
    assert modes["state/terminal_policy_live"] == 0o755 and modes["state/policy_live"] == 0o755


def test_code_archive_has_no_state_secrets_or_weights(dist):
    for role in vm_bundle.ROLES:
        with tarfile.open(dist / "vm-bundles" / role / "code.tar.gz") as tar:
            names = tar.getnames()
        assert "deploy/vm/common/install-bundle.sh" in names and "deploy/vm/common/n2sf-vm.sh" in names
        assert not [n for n in names if re.match(r"(state|secure|dist|\.run|run|lab/models/hf)/", n) or n.rsplit("/", 1)[-1] == ".env"]
        assert not [n for n in names if n.endswith((".safetensors", ".bin", ".pyc"))]
        assert any(n.startswith("frontend/dist/") for n in names) == (role == "gw" and (ROOT / "frontend" / "dist").is_dir())


def test_build_keeps_existing_bundles_unless_forced(dist, capsys):
    before = {p: p.stat().st_mtime_ns for p in (dist / "vm-bundles").rglob("*")}
    assert vm_bundle.build(dist, "mock") == 0
    assert "다시 만들려면 -Force" in capsys.readouterr().out
    assert {p: p.stat().st_mtime_ns for p in (dist / "vm-bundles").rglob("*")} == before


def test_sha256_list_catches_tampering_missing_and_extra_files(dist, tmp_path):
    folder = tmp_path / "relay"
    shutil.copytree(dist / "vm-bundles" / "relay", folder)
    assert vm_bundle.verify_sums(folder) == []
    with (folder / "state.tar.gz").open("r+b") as f:
        f.seek(20)
        b = f.read(1)
        f.seek(20)
        f.write(bytes([b[0] ^ 1]))
    (folder / "extra.bin").write_bytes(b"x")
    assert vm_bundle.verify_sums(folder) == ["extra.bin", "state.tar.gz"]
    assert vm_bundle.verify_sums(folder, hashes=False) == ["extra.bin"]
    (folder / "manifest.json").unlink()
    assert "manifest.json" in vm_bundle.verify_sums(folder)
    (folder / "SHA256SUMS").unlink()
    assert vm_bundle.verify_sums(folder) == ["SHA256SUMS"]


def test_check_flags_a_pc_only_key_slipped_into_a_bundle(dist, tmp_path, capsys):
    d = tmp_path / "dist"
    shutil.copytree(dist / "vm-bundles", d / "vm-bundles")
    shutil.copytree(dist / "pc-state", d / "pc-state")
    st = d / "vm-bundles" / "relay" / "state.tar.gz"
    with tarfile.open(st) as src:
        members = [(m, src.extractfile(m).read() if m.isfile() else None) for m in src.getmembers()]
    with tarfile.open(st, "w:gz") as dst:
        for m, data in members:
            dst.addfile(m, io.BytesIO(data) if data is not None else None)
        info = tarfile.TarInfo("state/issuer/issuer_private.json")
        info.size = 2
        dst.addfile(info, io.BytesIO(b"{}"))
    vm_bundle.write_sums(st.parent)
    capsys.readouterr()
    assert vm_bundle.check(d) == 1
    assert "들어 있으면 안 되는 것: issuer/issuer_private.json" in capsys.readouterr().out


def _claims(token: str) -> dict:
    p = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))


def _tool(*args: str, drop: tuple[str, ...] = ()) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k not in drop}
    return subprocess.run([sys.executable, "-m", "lab.tools.vm_bundle", *args], cwd=ROOT, capture_output=True, stdin=subprocess.DEVNULL,
                          encoding="utf-8", env={**env, "PYTHONIOENCODING": "utf-8"}, check=False, timeout=120)


def test_tokens_come_from_pc_state_and_admin_tokens_are_never_printed(dist, tmp_path):
    pc = tmp_path / "pc"
    shutil.copytree(dist / "pc-state", pc)
    r = _tool("token-env", "--pc-state", str(pc), "--ttl", "60")
    assert r.returncode == 0 and [line.split("=", 1)[0] for line in r.stdout.splitlines()] == ["N2SF_TOKEN", "N2SF_TOKEN_EXPERIMENTER"]
    r = _tool("admin-tokens", "--pc-state", str(pc), "--ttl", "120")
    assert r.returncode == 0 and "eyJ" not in r.stdout + r.stderr  # 값은 파일에만
    ca = _claims((pc / "tokens" / "admin-a.txt").read_text(encoding="utf-8"))
    cb = _claims((pc / "tokens" / "admin-b.txt").read_text(encoding="utf-8"))
    assert ca["sub"] != cb["sub"]  # 재개 요청(A)과 승인(B)은 다른 계정이어야 한다
    assert all(0 < c["exp"] - time.time() <= 120 for c in (ca, cb))
    r = _tool("token", "--pc-state", str(pc), "--kinds", "user,admin-root")
    assert r.returncode != 0 and "알 수 없는 토큰 종류" in r.stderr
    # term2(인증서 신원 TERM-LAB-002)에서 보내는 sdpn ask 는 그 단말에 결속된 토큰이어야 core 가 받는다(아니면 B-AUT)
    default = dict(line.split("=", 1) for line in _tool("token-env", "--pc-state", str(pc), "--ttl", "60").stdout.splitlines())
    assert _claims(default["N2SF_TOKEN"])["n2sf_tid"] == "TERM-LAB-001"
    r = _tool("token-env", "--pc-state", str(pc), "--ttl", "60", "--terminal-id", "TERM-LAB-002")
    bound = dict(line.split("=", 1) for line in r.stdout.splitlines())
    assert r.returncode == 0 and set(bound) == {"N2SF_TOKEN", "N2SF_TOKEN_EXPERIMENTER"}
    assert all(_claims(v)["n2sf_tid"] == "TERM-LAB-002" for v in bound.values())
    r = _tool("token-env", "--pc-state", str(pc), "--terminal-id", "TERM-LAB-002;rm")
    assert r.returncode != 0 and "단말 ID 형식" in r.stderr and "eyJ" not in r.stdout


def _gw_control(dist: Path, pc: Path, tmp_path: Path, monkeypatch):
    """gw 묶음의 state 를 풀어 그 위에 control 을 프로세스 안에서 띄운다(관리망 control 자리). 운영 중 정책 폴더는 PC 가 서명한 곳."""
    import tarfile

    from testkit.fixtures import in_process_control, policy_client

    root = tmp_path / "gw"
    with tarfile.open(dist / "vm-bundles" / "gw" / "state.tar.gz", "r:gz") as tar:
        tar.extractall(root, filter="data")
    client = in_process_control(monkeypatch, root / "state", pc / "policy_live", tmp_path / "gw-data")
    return policy_client(pc, client)


def _send_policy(pc: Path, ctl, variants: list[str], *, base: str | None = None) -> tuple[dict, str]:
    """n2sf.ps1 Send-Policy 와 같은 흐름: PC 초안 내용(망 없이) → control 초안(관리자 A) → 승인(관리자 B) → 승인 초안 받아 PC 서명."""
    args = ["policy-draft", "--pc-state", str(pc), *(["--base", base] if base else []), *variants]
    r = _tool(*args)
    assert r.returncode == 0, r.stdout + r.stderr
    body = json.loads((pc / vm_bundle.DRAFT_OUT).read_text(encoding="utf-8"))
    assert body["origin"] == "tool" and "issue" not in body["proposed"] and "sig" not in body["proposed"]
    draft = ctl.create_draft(body["proposed"], body["reason"])
    ctl.approve(draft["draft_id"])
    f = pc / "policy_drafts" / f"{draft['draft_id']}.json"
    f.write_text(json.dumps(ctl.detail(draft["draft_id"]), ensure_ascii=False), encoding="utf-8")
    r = _tool("policy-sign", "--pc-state", str(pc), "--draft-file", str(f), "--confirm", "self_approved_test")  # 시험 자동 승인(N2SF_LAB_ONLY=1)
    assert r.returncode == 0, r.stdout + r.stderr
    return json.loads((pc / "policy_live" / "policy_bundle.json").read_text(encoding="utf-8")), r.stdout


def test_policy_signing_on_the_pc_raises_the_issue_and_switches_path2(dist, tmp_path, monkeypatch):
    pc = tmp_path / "pc"
    shutil.copytree(dist / "pc-state", pc)
    ctl = _gw_control(dist, pc, tmp_path, monkeypatch)
    on, out = _send_policy(pc, ctl, ["ohttp_only"])
    assert f"초안 {on['approval']['draft_id']}" in out
    off, _ = _send_policy(pc, ctl, [])
    assert off["issue"] > on["issue"] and on["approval"]["author_ref"] != on["approval"]["approver_ref"]
    assert on["experiments"]["ohttp_only"] is True and off["experiments"]["ohttp_only"] is False
    live = json.loads((pc / "policy_live" / "policy_bundle.json").read_text(encoding="utf-8"))
    assert live["issue"] == off["issue"] and live["policy_version"] == off["policy_version"]
    # 승인되지 않은 초안(관리자 A 만)은 서명하지 않는다. 같은 승인서를 두 번 쓰지도 않는다
    r = _tool("policy-draft", "--pc-state", str(pc), "ohttp_only")
    body = json.loads((pc / vm_bundle.DRAFT_OUT).read_text(encoding="utf-8"))
    pending = ctl.create_draft(body["proposed"], body["reason"])
    f = pc / "policy_drafts" / "pending.json"
    f.write_text(json.dumps(ctl.detail(pending["draft_id"]), ensure_ascii=False), encoding="utf-8")
    r = _tool("policy-sign", "--pc-state", str(pc), "--draft-file", str(f))
    assert r.returncode != 0 and live == json.loads((pc / "policy_live" / "policy_bundle.json").read_text(encoding="utf-8"))
    r = _tool("policy-sign", "--pc-state", str(pc), "--draft-file", str(pc / "policy_drafts" / f"{off['approval']['draft_id']}.json"))
    assert r.returncode != 0
    # W4 A-H1·A-H2: n2sf.ps1 policy-sign 은 policy-diff(이 PC 가 계산한 차이)를 보이고 yes 를 받은 뒤에만 --confirm 으로 서명한다
    ctl.approve(pending["draft_id"])
    f.write_text(json.dumps(ctl.detail(pending["draft_id"]), ensure_ascii=False), encoding="utf-8")
    r = _tool("policy-diff", "--pc-state", str(pc), "--draft-file", str(f))
    assert r.returncode == 0 and "experiments.ohttp_only" in r.stdout and f"바탕 발행 번호 {off['issue']}" in r.stdout, r.stdout + r.stderr
    r = _tool("policy-sign", "--pc-state", str(pc), "--draft-file", str(f))  # 확인 방식이 없으면(컨테이너는 묻지 못한다) 서명하지 않는다
    assert r.returncode != 0 and "서명 전 확인이 없다" in r.stderr, r.stdout + r.stderr
    r = _tool("policy-sign", "--pc-state", str(pc), "--draft-file", str(f), "--confirm", "self_approved_test", drop=("N2SF_LAB_ONLY",))
    assert r.returncode != 0 and "N2SF_LAB_ONLY" in r.stderr, r.stdout + r.stderr  # 시험 자동 승인 표시는 시험 조립에서만
    assert live == json.loads((pc / "policy_live" / "policy_bundle.json").read_text(encoding="utf-8"))
    r = _tool("policy-sign", "--pc-state", str(pc), "--draft-file", str(f), "--confirm", "interactive")
    assert r.returncode == 0, r.stdout + r.stderr
    row = [json.loads(x) for x in (pc / "admin" / "audit" / "admin_audit.jsonl").read_text(encoding="utf-8").splitlines()][-1]
    assert row["kind"] == "policy_sign" and row["confirm"] == "interactive" and row["diff_base_issue"] == off["issue"] and row["diff_total"] >= 1


def _approved(bundle: dict) -> list[str]:
    return [m["model_id"] for d in bundle["destinations"] if d["dest_id"] == "ext-ai" for m in d["approved_models"]]


def test_policy_base_follows_the_node_model_without_new_keys(dist, tmp_path, monkeypatch):
    # model gpt2|mock: 열쇠는 그대로(같은 pc-state), 기본 판만 바꿔 초안 → 2인 승인 → 서명한다. 모의 모델은 어느 쪽에서도 승인돼 있고,
    # 승인 목록 밖의 모델(R01 바꿔치기의 distilgpt2·mock-llm-2)은 어느 쪽에서도 승인되지 않는다(D-DRF 그대로)
    pc = tmp_path / "pc"
    shutil.copytree(dist / "pc-state", pc)
    ctl = _gw_control(dist, pc, tmp_path, monkeypatch)
    skip = ("policy_live", "audit", "policy_drafts", "policy_archive")
    keys = {p.relative_to(pc): p.read_bytes() for p in pc.rglob("*") if p.is_file() and not set(skip) & set(p.parts) and p.name not in ("policy_base.json", "policy_issue.json")}
    gpt2, out = _send_policy(pc, ctl, [], base="gpt2")
    assert "ext-ai 승인 모델 mock-llm-1,gpt2" in out, out
    assert _approved(gpt2) == ["mock-llm-1", "gpt2"] and gpt2["policy_version"].endswith("-gpt2")
    model = next(m for d in gpt2["destinations"] if d["dest_id"] == "ext-ai" for m in d["approved_models"] if m["model_id"] == "gpt2")
    assert model["provenance"]["approved_in"] == gpt2["approval"]["draft_id"]  # 새로 승인한 모델의 근거(GOV-REF-01)
    assert model["provenance"]["registered_by"] == gpt2["approval"]["author_ref"] and model["provenance"]["approved_by"] == gpt2["approval"]["approver_ref"]
    path2, _ = _send_policy(pc, ctl, ["ohttp_only"])  # 뒤의 서명(경로 ②·회귀·reset)도 바뀐 기본 판 위에 선다
    assert _approved(path2) == ["mock-llm-1", "gpt2"] and path2["experiments"]["ohttp_only"] is True
    same = next(m for d in path2["destinations"] if d["dest_id"] == "ext-ai" for m in d["approved_models"] if m["model_id"] == "gpt2")
    assert same["provenance"] == model["provenance"]  # 그대로 둔 항목은 처음 승인한 근거를 이어 간다
    mock, out = _send_policy(pc, ctl, [], base="mock")
    assert "ext-ai 승인 모델 mock-llm-1)" in out
    assert _approved(mock) == ["mock-llm-1"] and not mock["policy_version"].endswith("-gpt2")
    assert mock["issue"] > path2["issue"] > gpt2["issue"]  # gw 는 낮은 발행 번호를 받지 않는다
    for b in (gpt2, path2, mock):
        assert not {"distilgpt2", "mock-llm-2"} & set(_approved(b))
    # gpt2 ↔ gemma3: 바꾸는 동안 두 공개 모델을 함께 승인하는 판을 거친다(n2sf.ps1 model). 승인 목록 밖은 그대로 D-DRF
    both, out = _send_policy(pc, ctl, [], base="gpt2,gemma3")
    assert "ext-ai 승인 모델 mock-llm-1,gpt2,gemma-3-270m-it" in out, out
    assert both["policy_version"].endswith("-gpt2-gemma3")
    gemma, out = _send_policy(pc, ctl, [], base="gemma3")
    assert "ext-ai 승인 모델 mock-llm-1,gemma-3-270m-it)" in out, out
    assert _approved(gemma) == ["mock-llm-1", "gemma-3-270m-it"] and gemma["policy_version"].endswith("-gemma3")
    sha = [m["file_sha256"] for d in gemma["destinations"] if d["dest_id"] == "ext-ai" for m in d["approved_models"] if m["model_id"] == "gemma-3-270m-it"]
    assert sha == [PINS["gemma3"].weights_sha256]
    assert gemma["issue"] > both["issue"] > mock["issue"]
    for b in (both, gemma):
        assert not {"distilgpt2", "mock-llm-2"} & set(_approved(b))
    assert keys == {p.relative_to(pc): p.read_bytes() for p in pc.rglob("*") if p.is_file() and not set(skip) & set(p.parts)
                    and p.name not in ("policy_base.json", "policy_issue.json")}
    signs = [json.loads(line) for line in (pc / "admin" / "audit" / "admin_audit.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [r["kind"] for r in signs].count("policy_sign") >= 5 and all(r["kid"] == "ADM-AUDIT-01" for r in signs)  # 정책 배포 기록(FR-LOG-08)
    assert all(r["draft_id"] and r["approver_ref"] != r["author_ref"] for r in signs if r["kind"] == "policy_sign")
    for bad in ("llama", "gpt2,llama"):
        assert _tool("policy-draft", "--pc-state", str(pc), "--base", bad).returncode != 0


def test_regress_plan_covers_the_22_rows_once_in_suite_order():
    plan = vm_bundle.regress_plan()
    rows = []
    for s in plan["steps"]:
        sub = s.get("sub", [])
        if sub[:1] == ["run"]:
            rows += [x for x in sub[1:] if not x.startswith("--")]
        if "row" in s:
            rows.append(s["row"])
    expected = ["A01", *[f"B{i:02d}" for i in range(1, 14)], "C01", "C02", "C03", "C06", "C04", "C05", "C07", "C08"]
    assert rows == expected and plan["expect"] == 22
    assert {"policy": []} in plan["finally"]  # 끝나면 기본 정책으로


# VM 안 스크립트(가짜 docker·sudo) -----------------------------------------------------------------------------------

FAKE_DOCKER = r"""#!/usr/bin/env bash
echo "docker $*" >> "$FAKE_LOG"
case "$1" in
  load) [ -z "${FAKE_LOAD_FAILURE:-}" ] || exit 7; echo "Loaded image: fake:local" ;;
  exec)
    [ -n "${N2SF_TOKEN:-}" ] && echo "env N2SF_TOKEN set" >> "$FAKE_LOG"
    [ -n "${N2SF_TOKEN_ADMIN:-}" ] && echo "env N2SF_TOKEN_ADMIN set" >> "$FAKE_LOG"
    echo "N2SF-RESULT {}"; echo "R01 결과 줄" ;;
  compose)
    shift
    case "$*" in
      *"config --services"*) printf 'svc-a\nsvc-b\n'; [ -z "${FAKE_TERMINAL_UI:-}" ] || echo terminal_ui ;;
      *"config --quiet"*) [ -z "${FAKE_CONFIG_FAIL:-}" ] || exit 5 ;;
      *"exec -T terminal_ui"*) [ -z "${FAKE_UI_STALE:-}" ] || exit 1 ;;
      *"ps -q"*) echo cid123 ;;
    esac ;;
esac
exit 0
"""
FAKE_SUDO = r"""#!/usr/bin/env bash
echo "sudo $*" >> "$FAKE_LOG"
if [ "$1" = -n ]; then
  shift
  if [ "$1" = true ]; then [ -z "${FAKE_SUDO_PASSWORD:-}" ]; exit $?; fi
  exit 1
fi
case "$1" in
  du|mv|rm) "$@"; exit $? ;;
  -v) exit 1 ;;
  test) shift; test "$@"; exit $? ;;
  tee) cat > /dev/null; exit 0 ;;
  install) shift; while [ $# -gt 0 ]; do case "$1" in -o|-g|-m) shift 2 ;; -d) shift ;; *) mkdir -p "$1"; shift ;; esac; done ;;
esac
exit 0
"""
FAKE_PYTHON = '#!/usr/bin/env bash\nexec "$PYEXE" "$@"\n'
# Windows 의 Git Bash install 은 NTFS 에서 권한을 바꾸지 못해 실패한다. Windows 에서만 폴더를 만들고 요청한 권한을 기록한다
FAKE_INSTALL = r"""#!/usr/bin/env bash
echo "install $*" >> "$FAKE_LOG"
while [ $# -gt 0 ]; do case "$1" in -o|-g|-m) shift 2 ;; -d) shift ;; *) mkdir -p "$1"; shift ;; esac; done
exit 0
"""
# Windows 경로를 Git Bash 경로로 바꿔 넘긴다(리눅스에서는 그대로). Git 의 bin/bash.exe 는 /usr/bin 을 PATH 앞에 넣으므로
# 가짜 명령 폴더를 다시 맨 앞에 둔다
WRAP = ('p() { if command -v cygpath >/dev/null 2>&1; then cygpath -u "$1"; else printf %s "$1"; fi; }; '
        'export PATH="$(p "$FAKE_BIN"):$PATH" N2SF_LAB_DIR="$(p "$N2SF_LAB_DIR")" FAKE_LOG="$(p "$FAKE_LOG")"; '
        's="$(p "$1")"; shift; exec bash "$s" "$@"')


@pytest.fixture()
def fakes(tmp_path):
    bin_dir = tmp_path / "fakebin"
    bin_dir.mkdir()
    fakes_ = [("docker", FAKE_DOCKER), ("sudo", FAKE_SUDO), ("python3", FAKE_PYTHON)]
    if os.name == "nt":
        fakes_.append(("install", FAKE_INSTALL))
        fakes_.append(("flock", "#!/usr/bin/env bash\nexit 0\n"))  # 실제 커널 잠금은 리눅스 VM 에서 사용한다
    for name, text in fakes_:
        (bin_dir / name).write_text(text, encoding="utf-8", newline="\n")
        (bin_dir / name).chmod(0o755)
    log = tmp_path / "calls.log"
    log.touch()
    env = {k: v for k, v in os.environ.items() if not k.startswith("N2SF_")}
    env.update(PATH=str(bin_dir) + os.pathsep + os.environ["PATH"], FAKE_BIN=str(bin_dir), FAKE_LOG=str(log), PYEXE=Path(sys.executable).as_posix(),
               PYTHONIOENCODING="utf-8", N2SF_LAB_DIR=str(tmp_path / "home" / "n2sf-lab"))
    return env, log


def _sh(script: Path, *args: str, env: dict, stdin: str = "") -> subprocess.CompletedProcess:
    return subprocess.run([_bash(), "-c", WRAP, "wrap", str(script), *args], env=env, input=stdin,
                          capture_output=True, encoding="utf-8", errors="replace", check=False, timeout=120)


def _tar_gz(path: Path, files: dict[str, str]) -> None:
    with tarfile.open(path, "w:gz") as tar:
        for name, text in files.items():
            data = text.encode("utf-8")
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o644
            tar.addfile(info, io.BytesIO(data))


def _bundle(folder: Path, role: str, *, ui: bool = True, model: str = "mock") -> Path:
    folder.mkdir(parents=True)
    compose = "services:\n  terminal:\n    image: n2sf-terminal:local\n" + ("  terminal_ui:\n    image: n2sf-terminal:local\n" if ui else "")
    code = {"docker-compose.yml": compose, f"deploy/vm/{role}/compose.override.yml": "services: {}\n",
            "deploy/vm/term/compose.ui.yml": "services: {}\n", "deploy/compose.gpt2.yml": "services: {}\n"}
    if role in ("term", "term2"):  # 단말 방화벽 적용기(호스트 서비스, D5)가 쓰는 파일
        code.update({"lab/agent/applier.py": "# applier\n", "config/terminal/profile.json": "{}\n", "config/terminal/isolate.json": "{}\n",
                     "deploy/vm/term/n2sf-term-fw.service": (ROOT / "deploy" / "vm" / "term" / "n2sf-term-fw.service").read_text(encoding="utf-8")})
    _tar_gz(folder / "code.tar.gz", code)
    state = {"state/core/key.json": "{}"}
    if role == "gw":
        state["state/policy_live/policy_bundle.json"] = json.dumps({"policy_version": "p-test", "issue": 1})
    _tar_gz(folder / "state.tar.gz", state)
    (folder / "images.tar.gz").write_bytes(gzip.compress(b"fake image"))
    (folder / "manifest.json").write_text(json.dumps({"format": 1, "role": role, "model": model, "images": vm_bundle.role_images(model)[role],
                                                      "secrets": ["core/key.json"]}), encoding="utf-8")
    shutil.copyfile(INSTALL, folder / "install-bundle.sh")
    vm_bundle.write_sums(folder)
    return folder / "install-bundle.sh"


def _old_lab(env: dict) -> Path:
    lab = Path(env["N2SF_LAB_DIR"])
    lab.mkdir(parents=True)
    (lab / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    (lab / "old.txt").write_text("old lab", encoding="utf-8")
    return lab


@pytest.mark.parametrize("script", ["deploy/vm/common/install-bundle.sh", "deploy/vm/common/n2sf-vm.sh", "scripts/vm_rehearsal.sh", "scripts/container_tests.sh",
                                    "deploy/vm/sim/rehearsal/host-entrypoint.sh", "deploy/vm/sim/rehearsal/make-oldlab.sh"])
def test_vm_side_scripts_parse(script):
    r = subprocess.run([_bash(), "-n", script], cwd=ROOT, capture_output=True, encoding="utf-8", errors="replace", check=False)
    assert r.returncode == 0, r.stderr


def test_install_archives_the_old_lab_and_writes_the_term_env(tmp_path, fakes):
    env, log = fakes
    lab = _old_lab(env)
    script = _bundle(tmp_path / "bundle", "term")
    r = _sh(script, "term", "--term-addr", "10.10.1.22", env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    old = [p for p in lab.parent.iterdir() if p.name.startswith("n2sf-lab.old-")]
    assert len(old) == 1 and (old[0] / "old.txt").read_text(encoding="utf-8") == "old lab"  # 지우지 않고 보관
    dotenv = (lab / ".env").read_text(encoding="utf-8")
    assert "N2SF_TERM_ADDR=10.10.1.22" in dotenv
    assert re.search(r"^COMPOSE_FILE=docker-compose.yml:deploy/vm/term/compose.override.yml:deploy/vm/term/compose.ui.yml$", dotenv, re.M)
    assert re.search(r"^N2SF_UI_GID=\d+$", dotenv, re.M) and "N2SF_UI_SOCK_DIR=./run/ui" in dotenv
    assert (lab / "run" / "ui").is_dir() and (lab / "state" / "core" / "key.json").is_file()
    assert json.loads((lab / ".n2sf-bundle.json").read_text(encoding="utf-8"))["role"] == "term"
    calls = log.read_text(encoding="utf-8")
    # 소켓 폴더는 SSH 사용자와 그 그룹만(run 0750, run/ui 2770: 새 소켓·토큰 파일이 폴더 그룹을 물려받는다)
    if os.name == "nt":
        assert re.search(r"^install -d -m 750 \S*/run$", calls, re.M) and re.search(r"^install -d -m 2770 \S*/run/ui$", calls, re.M)
    else:
        assert (lab / "run").stat().st_mode & 0o7777 == 0o750 and (lab / "run" / "ui").stat().st_mode & 0o7777 == 0o2770
    assert "docker compose down --remove-orphans" in calls and "docker load -i" in calls
    assert "sudo chown -R 10001:10001" in calls and "curl" not in calls and " pull" not in calls  # 인터넷 없이
    assert not (tmp_path / "bundle" / "images.tar.gz").exists() and (tmp_path / "bundle" / "manifest.json").is_file()


def test_install_without_the_ui_service_leaves_out_the_ui_override(tmp_path, fakes):
    env, _ = fakes
    r = _sh(_bundle(tmp_path / "bundle", "term", ui=False), "term", env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    dotenv = (Path(env["N2SF_LAB_DIR"]) / ".env").read_text(encoding="utf-8")
    assert "compose.ui.yml" not in dotenv and "N2SF_UI_GID" not in dotenv and "N2SF_TERM_ADDR=10.10.1.21" in dotenv


def test_install_gw_and_node_env(tmp_path, fakes):
    env, log = fakes
    r = _sh(_bundle(tmp_path / "gw", "gw"), "gw", env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    lab = Path(env["N2SF_LAB_DIR"])
    dotenv = (lab / ".env").read_text(encoding="utf-8")
    assert "S_STORE=./secure/sealed_audit" in dotenv and (lab / "secure" / "sealed_audit").is_dir()
    assert re.search(r"^COMPOSE_FILE=docker-compose.yml:deploy/vm/gw/compose.override.yml$", dotenv, re.M)
    # 운영 중 정책 폴더는 SSH 사용자 소유로 돌려놓는다(PC 가 서명한 공개 묶음을 바꿔 넣는 곳)
    assert re.search(r"^sudo chown -R \d+:\d+ \S*state/policy_live$", log.read_text(encoding="utf-8"), re.M)
    r = _sh(_bundle(tmp_path / "node", "node", model="gpt2"), "node", "--compose-extra", "deploy/vm/sim/rehearsal/node-threads.yml", env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    dotenv = (lab / ".env").read_text(encoding="utf-8")
    assert re.search(r"^COMPOSE_FILE=docker-compose.yml:deploy/vm/node/compose.override.yml:deploy/compose.gpt2.yml"
                     r":deploy/vm/sim/rehearsal/node-threads.yml$", dotenv, re.M)
    assert not list(lab.parent.glob("n2sf-lab.old-*"))
    assert (lab.with_name("n2sf-lab.previous") / ".n2sf-bundle.json").is_file()


def test_install_keeps_one_previous_deployment_and_shares_equal_weights(tmp_path, fakes):
    env, _ = fakes
    lab = _old_lab(env)
    script = _bundle(tmp_path / "bundle", "node", model="gpt2")
    weights = "lab/models/hf/gpt2/model.safetensors"
    data = b"fake weights"
    with tarfile.open(script.parent / "models.tar", "w") as tar:
        info = tarfile.TarInfo(weights)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    vm_bundle.write_sums(script.parent)
    for _ in range(3):
        r = _sh(script, "node", "--keep", env=env)
        assert r.returncode == 0, r.stdout + r.stderr

    old, = lab.parent.glob("n2sf-lab.old-*")
    assert (old / "old.txt").is_file() and not (lab / ".n2sf-installing").exists()
    previous = lab.with_name("n2sf-lab.previous")
    assert (lab / weights).read_bytes() == data
    assert (lab / weights).samefile(previous / weights)
    assert not lab.with_name("n2sf-lab.replacing").exists()


def test_install_reports_recovery_and_preserves_old_lab_if_image_load_fails(tmp_path, fakes):
    env, _ = fakes
    lab = _old_lab(env)
    script = _bundle(tmp_path / "bundle", "term")
    r = _sh(script, "term", env={**env, "FAKE_LOAD_FAILURE": "1"})
    assert r.returncode == 7 and "새 폴더 미완" in r.stderr and "폴더 복구: " in r.stderr
    old, = lab.parent.glob("n2sf-lab.old-*")
    assert old.name in r.stderr and (old / "old.txt").is_file()
    assert (lab / ".n2sf-installing").is_file() and not (lab / ".n2sf-bundle.json").exists()
    r = _sh(script, "term", env=env)
    assert r.returncode == 1 and "미완 설치가 남아 있다" in r.stderr
    lock = lab.with_name("n2sf-lab.install-lock")
    lock.mkdir()
    r = _sh(script, "--recover", env=env)
    assert r.returncode == 1 and "설치 잠금이 남아 있다" in r.stderr
    assert lock.is_dir() and (lab / ".n2sf-installing").is_file()
    r = _sh(script, "--recover", "--unlock", env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not lock.exists() and (lab / "old.txt").is_file()
    failed, = lab.parent.glob("n2sf-lab.failed-*")
    assert (failed / ".n2sf-installing").is_file() and not (failed / ".n2sf-installed").exists()
    r = _sh(script, "term", env=env)
    assert r.returncode == 0 and (lab / ".n2sf-installed").is_file(), r.stdout + r.stderr


def test_gw_rotation_keeps_sealed_records_and_the_last_successful_previous(tmp_path, fakes):
    env, _ = fakes
    lab = _old_lab(env)
    script = _bundle(tmp_path / "bundle", "gw")
    previous = lab.with_name("n2sf-lab.previous")
    sealed = Path("secure/sealed_audit")
    for _ in range(2):
        r = _sh(script, "gw", "--keep", env=env)
        assert r.returncode == 0 and (lab / ".n2sf-installed").is_file(), r.stdout + r.stderr
    (previous / sealed / "sample").write_bytes(b"sealed test record")
    r = _sh(script, "gw", "--keep", env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.index("삭제할 배포(폴더와 크기)") < r.stdout.index("봉인 판정 기록 보관")
    archive = lab.parent / "n2sf-audit-archive"
    old_record, = archive.glob("*/sealed_audit/sample")
    assert old_record.read_bytes() == b"sealed test record"
    assert not list(archive.glob("*/state")) and not (previous / sealed / "sample").exists()
    (previous / "known-good").touch()
    (lab / ".n2sf-installed").unlink()
    (lab / sealed / "sample").write_bytes(b"second record")
    r = _sh(script, "gw", "--keep", env=env)
    assert r.returncode == 0 and "마지막 정상 배포 유지" in r.stdout, r.stdout + r.stderr
    assert (previous / "known-good").is_file() and (lab / ".n2sf-installed").is_file()
    assert sorted(p.read_bytes() for p in archive.glob("*/sealed_audit/sample")) == [b"sealed test record", b"second record"]
    assert not lab.with_name("n2sf-lab.replacing").exists()


def test_install_refuses_a_damaged_or_foreign_bundle_without_touching_the_old_lab(tmp_path, fakes):
    env, log = fakes
    lab = _old_lab(env)
    script = _bundle(tmp_path / "bundle", "term")
    r = _sh(script, "relay", env=env)
    assert r.returncode == 3 and "용이다" in r.stderr
    with (tmp_path / "bundle" / "code.tar.gz").open("ab") as f:
        f.write(b"x")
    r = _sh(script, "term", env=env)
    assert r.returncode == 3 and "sha256" in r.stderr
    assert (lab / "old.txt").is_file() and not [p for p in lab.parent.iterdir() if ".old-" in p.name]
    assert "compose down" not in log.read_text(encoding="utf-8")


def test_install_explains_why_sudo_is_needed_and_stops_without_a_terminal(tmp_path, fakes):
    env, _ = fakes
    lab = _old_lab(env)
    r = _sh(_bundle(tmp_path / "bundle", "gw"), "gw", env={**env, "FAKE_SUDO_PASSWORD": "1"})
    assert r.returncode == 4
    assert "관리자 권한(sudo)이 필요하다" in r.stdout and "상태 폴더 소유자" in r.stdout and "gocryptfs" in r.stdout
    assert "터미널이 없다" in r.stderr and (lab / "old.txt").is_file()


def _deployed(env: dict, role: str) -> Path:
    lab = Path(env["N2SF_LAB_DIR"])
    (lab / "run" / "ui").mkdir(parents=True)
    (lab / ".env").write_text("COMPOSE_FILE=docker-compose.yml\n", encoding="utf-8")
    (lab / ".n2sf-bundle.json").write_text(json.dumps({"role": role}), encoding="utf-8")
    return lab


def _jwt(exp: float) -> str:
    def enc(d: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{enc({'alg': 'EdDSA'})}.{enc({'exp': int(exp)})}.c2ln"


@pytest.mark.parametrize("prefix", ["", "\ufeff"], ids=["UTF-8", "UTF-8-BOM"])
def test_vm_token_put_keeps_only_terminal_tokens_and_never_prints_them(fakes, prefix):
    env, _ = fakes
    lab = _deployed(env, "term")
    tok = _jwt(time.time() + 3600)
    r = _sh(VMSH, "token-put", env=env, stdin=prefix + json.dumps({"user": tok, "experimenter": tok}))
    assert r.returncode == 0, r.stdout + r.stderr
    assert tok not in r.stdout + r.stderr and "만료" in r.stdout
    assert json.loads((lab / "run" / "ui" / "token.json").read_text(encoding="utf-8"))["user"] == tok
    if os.name != "nt":
        assert (lab / "run" / "ui" / "token.json").stat().st_mode & 0o777 == 0o640
    r = _sh(VMSH, "token-put", env=env, stdin=json.dumps({"admin": tok}))
    assert r.returncode == 1 and not (lab / "run" / "ui" / "token.json").exists()  # 관리자 토큰은 단말에 두지 않는다
    missing = _sh(VMSH, "token-put", env={**env, "N2SF_LAB_DIR": str(lab.parent / "other")}, stdin="{}")
    assert missing.returncode == 3 and "push" in missing.stderr


@pytest.mark.parametrize("prefix", ["", "\ufeff"], ids=["UTF-8", "UTF-8-BOM"])
def test_vm_attack_send_passes_token_names_only_and_hides_result_lines(fakes, prefix):
    env, log = fakes
    _deployed(env, "term")
    r = _sh(VMSH, "attack-send", "R01", env=env, stdin=prefix + "N2SF_TOKEN=secret-user\nN2SF_TOKEN_ADMIN=secret-admin\n")
    assert r.returncode == 0, r.stdout + r.stderr
    calls = log.read_text(encoding="utf-8")
    assert "docker exec -e N2SF_TOKEN -e N2SF_ATTACK_RESULTS=- cid123 python3 -m lab.terminal.attack send R01" in calls
    assert "secret" not in calls and "env N2SF_TOKEN set" in calls and "N2SF_TOKEN_ADMIN" not in calls
    assert "R01 결과 줄" in r.stdout and "N2SF-RESULT" not in r.stdout
    r = _sh(VMSH, "run", "A01", env=env)
    assert r.returncode == 2 and "토큰을 받지 못했다" in r.stderr


def test_vm_policy_put_is_gw_only_and_atomic(fakes):
    env, _ = fakes
    lab = _deployed(env, "term")
    incoming = lab / "incoming.json"
    incoming.write_text(json.dumps({"policy_version": "p-x", "issue": 7}), encoding="utf-8")
    r = _sh(VMSH, "policy-put", "incoming.json", env=env)
    assert r.returncode == 2 and "gw 에만" in r.stderr
    (lab / ".n2sf-bundle.json").write_text(json.dumps({"role": "gw"}), encoding="utf-8")
    r = _sh(VMSH, "policy-put", "incoming.json", env=env)
    assert r.returncode == 0 and "p-x 발행 7" in r.stdout, r.stdout + r.stderr
    assert json.loads((lab / "state" / "policy_live" / "policy_bundle.json").read_text(encoding="utf-8"))["issue"] == 7
    assert not incoming.exists() and not list((lab / "state" / "policy_live").glob(".put-*"))


def _node_env(lab: Path, *extra: str) -> None:
    files = ["docker-compose.yml", "deploy/vm/node/compose.override.yml", "deploy/compose.gpt2.yml", *extra]
    (lab / ".env").write_text("# install-bundle.sh 가 썼다\nCOMPOSE_FILE=" + ":".join(files) + "\n", encoding="utf-8", newline="\n")
    (lab / ".n2sf-bundle.json").write_text(json.dumps({"role": "node"}), encoding="utf-8")
    (lab / "deploy" / "vm" / "node").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / "deploy" / "vm" / "node" / "compose.mock.yml", lab / "deploy" / "vm" / "node" / "compose.mock.yml")


def _compose_file(lab: Path) -> str:
    return [x for x in (lab / ".env").read_text(encoding="utf-8").splitlines() if x.startswith("COMPOSE_FILE=")][-1]


def test_vm_model_switch_only_toggles_the_mock_override_and_restarts_node(fakes):
    env, log = fakes
    lab = Path(env["N2SF_LAB_DIR"])
    lab.mkdir(parents=True)
    _node_env(lab, "deploy/vm/sim/rehearsal/node-threads.yml")
    (lab / "lab" / "models" / "hf" / "gpt2").mkdir(parents=True)
    (lab / "lab" / "models" / "hf" / "gpt2" / "model.safetensors").write_bytes(b"w")
    before = _compose_file(lab)
    r = _sh(VMSH, "model", "mock", "--check", env=env)
    assert r.returncode == 0 and _compose_file(lab) == before and "compose" not in log.read_text(encoding="utf-8")
    r = _sh(VMSH, "model", "mock", env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert _compose_file(lab) == before + ":deploy/vm/node/compose.mock.yml"  # 덮어쓰기 묶음·모의 전용 파일은 그대로, 맨 끝에만 붙인다
    calls = log.read_text(encoding="utf-8")
    assert re.search(r"docker compose --env-file \.env\.models\.\w+ config --quiet", calls)
    assert re.search(r"docker compose up -d --wait .* node$", calls, re.M)
    assert "모의 모델로 바꿔 둠" in r.stdout
    assert _sh(VMSH, "model", "mock", env=env).returncode == 0 and _compose_file(lab).count("compose.mock.yml") == 1  # 두 번 해도 하나
    r = _sh(VMSH, "model", "gpt2", env=env)
    assert r.returncode == 0 and _compose_file(lab) == before, r.stdout + r.stderr
    assert not list(lab.glob(".env.*"))
    # gemma3: 가중치·메모리(3072MB VM ≈ 2.9GB)를 확인하고 맨 끝 덮어쓰기만 compose.gemma3.yml 로 바꾼다
    r = _sh(VMSH, "model", "gemma3", env=env)
    assert r.returncode == 3 and "compose.gemma3.yml 이 없다" in r.stderr, r.stdout + r.stderr
    (lab / "deploy").mkdir(exist_ok=True)
    shutil.copyfile(ROOT / "deploy" / "compose.gemma3.yml", lab / "deploy" / "compose.gemma3.yml")
    r = _sh(VMSH, "model", "gemma3", env=env)
    assert r.returncode == 3 and "Gemma 3 가중치가 없다" in r.stderr and "토큰" in r.stderr
    (lab / "lab" / "models" / "hf" / "gemma-3-270m-it").mkdir(parents=True)
    (lab / "lab" / "models" / "hf" / "gemma-3-270m-it" / "model.safetensors").write_bytes(b"w")
    r = _sh(VMSH, "model", "gemma3", "--check", env={**env, "N2SF_NODE_MEM_MB": "1990"})
    assert r.returncode == 3 and "3072MB" in r.stderr and _compose_file(lab) == before
    r = _sh(VMSH, "model", "gemma3", env={**env, "N2SF_NODE_MEM_MB": "2930"})
    assert r.returncode == 0 and _compose_file(lab) == before + ":deploy/compose.gemma3.yml", r.stdout + r.stderr
    r = _sh(VMSH, "model", "mock", env=env)  # gemma3 → mock: Gemma 덮어쓰기를 떼고 모의 덮어쓰기만
    assert r.returncode == 0 and _compose_file(lab) == before + ":deploy/vm/node/compose.mock.yml"
    r = _sh(VMSH, "model", "gemma3", env={**env, "N2SF_NODE_MEM_MB": "3072"})
    assert r.returncode == 0 and _compose_file(lab) == before + ":deploy/compose.gemma3.yml"
    r = _sh(VMSH, "model", "both", "--check", env={**env, "N2SF_NODE_MEM_MB": "1990"})
    assert r.returncode == 3 and "3072MB" in r.stderr
    r = _sh(VMSH, "model", "both", env={**env, "N2SF_NODE_MEM_MB": "3072"})
    assert r.returncode == 0 and _compose_file(lab) == before, r.stdout + r.stderr
    assert "N2SF_EXTERNAL_MODELS=gpt2,gemma3" in (lab / ".env").read_text(encoding="utf-8")
    assert "loaded_models" in log.read_text(encoding="utf-8")
    r = _sh(VMSH, "model", "gpt2", env=env)
    assert r.returncode == 0 and _compose_file(lab) == before
    assert "N2SF_EXTERNAL_MODELS=" not in (lab / ".env").read_text(encoding="utf-8")
    assert _sh(VMSH, "model", "llama", env=env).returncode == 2
    (lab / "lab" / "models" / "hf" / "gpt2" / "model.safetensors").unlink()
    r = _sh(VMSH, "model", "gpt2", env=env)
    assert r.returncode == 3 and "가중치가 없다" in r.stderr
    _node_env(lab)  # 모의 모델 묶음(compose.gpt2.yml 없음)
    (lab / ".env").write_text("COMPOSE_FILE=docker-compose.yml:deploy/vm/node/compose.override.yml\n", encoding="utf-8")
    r = _sh(VMSH, "model", "mock", env=env)
    assert r.returncode == 3 and "GPT-2·Gemma 3 묶음이 아니다" in r.stderr
    (lab / ".n2sf-bundle.json").write_text(json.dumps({"role": "gw"}), encoding="utf-8")
    assert _sh(VMSH, "model", "mock", env=env).returncode == 2


def test_terminal_model_picker_only_reloads_the_ui_and_preserves_other_settings(fakes):
    env, log = fakes
    lab = _deployed(env, "term")
    dotenv = lab / ".env"
    existing = "COMPOSE_FILE=docker-compose.yml:deploy/vm/term/compose.ui.yml:local.yml\nN2SF_TRANSFER_WATCH=1"
    dotenv.write_text(existing, encoding="utf-8", newline="\n")
    assert _sh(VMSH, "terminal-models", "both", "--check", env=env).returncode == 3
    env = {**env, "FAKE_TERMINAL_UI": "1"}
    assert _sh(VMSH, "terminal-models", "both", "--check", env=env).returncode == 0
    assert _sh(VMSH, "terminal-models", "both", env={**env, "FAKE_CONFIG_FAIL": "1"}).returncode != 0
    assert dotenv.read_text(encoding="utf-8") == existing
    assert _sh(VMSH, "terminal-models", "both", env=env).returncode == 0
    assert dotenv.read_text(encoding="utf-8") == existing + "\nN2SF_EXTERNAL_MODELS=gpt2,gemma3\n"
    calls = log.read_text(encoding="utf-8")
    assert re.search(r"compose up -d --no-deps --wait --wait-timeout \d+ terminal_ui", calls)
    # An unsuccessful restart may leave the file correct and the running UI on the old settings.
    assert _sh(VMSH, "terminal-models", "single", env={**env, "FAKE_UI_STALE": "1"}).returncode == 1
    assert _sh(VMSH, "terminal-models", "single", env={**env, "FAKE_UI_STALE": "1"}).returncode == 1
    assert log.read_text(encoding="utf-8").count("compose up -d --no-deps") == 3
    assert _sh(VMSH, "terminal-models", "single", env=env).returncode == 0
    assert log.read_text(encoding="utf-8").count("compose up -d --no-deps") == 3
    assert dotenv.read_text(encoding="utf-8").rstrip() == existing
    (lab / ".n2sf-bundle.json").write_text(json.dumps({"role": "term2"}), encoding="utf-8")
    assert _sh(VMSH, "terminal-models", "both", env=env).returncode == 2


def test_pc_model_switch_keeps_both_models_approved_in_between():
    # gpt2·gemma3 로는 정책(두 공개 모델 승인) 먼저 → node → 정책(새 모델만), mock 으로는 node 먼저 → 정책.
    # 바뀌는 동안에도 돌고 있는 모델(gpt2·gemma3·mock 어느 것이든)은 늘 승인돼 있다
    text = PS1.read_text(encoding="utf-8-sig")
    body = text[text.index("function Cmd-Model"):text.index("function Cmd-Clip")]
    assert '@("status", "test", "gpt2", "gemma3", "both", "mock")' in body
    head = body.index('if ($what -ne "mock")')
    branch = body.index('if ($what -eq "both")', head)
    assert body.index('model $what"', head) < branch < body.index("Send-Policy @() $what", branch)
    assert 'Invoke-Vm "term1" "$VmSh terminal-models $choice"' in body
    hf = body[head:body.index('model mock"', branch)]
    assert hf.index('Send-Policy @() "gpt2,gemma3"') < hf.index('model $what"') < hf.index("Send-Policy @() $what")
    mock = body[body.index("} else {", head):]
    assert mock.index('model mock"') < mock.index('Send-Policy @() "mock"')
    assert "--check" in body and "build" not in body.replace("build -Force 없이", "")  # 열쇠를 새로 만들지 않는다
    clip = text[text.index("function Cmd-Clip"):text.index("# ---------------------------------------------------------------- 실행")]
    assert "Write-Host $" not in clip and "Say (Get-Content" not in clip  # 토큰 값은 찍지 않는다


# 리허설 실행기(scripts/vm_rehearsal.sh) -----------------------------------------------------------------------------


def test_rehearsal_script_drives_the_same_pc_tool_and_cleans_only_its_own():
    text = (ROOT / "scripts" / "vm_rehearsal.sh").read_text(encoding="utf-8")
    assert "bash scripts/vm_rehearsal.sh --down 으로 정리한다" in text and '"--down"' in text
    assert "check_owner_init || exit 1" in text and "check_cleanup_owned " in text and "source scripts/check_cleanup.sh" in text
    assert """trap 'finish_check "$?" vm_rehearsal' EXIT""" in text and "trap cleanup EXIT" not in text
    assert "docker.sock" not in text and "prune" not in text
    assert 'deploy/virtualbox/n2sf.ps1 -Config "$CFG"' in text
    order = ["doctor", "build", "push", "up", "status", "check", "regress", "model mock", "send OK", "model gpt2", "model gemma3", "token",
             "attack R01", "send R01", "attack off", "wait suspended", "send APV", "resume", "send OK", "observe relay", "attack off",
             "model gpt2", "send OK", "down"]
    pos = []
    for step in order:
        m = re.search(r'^\s*pc "[^"]*" ' + re.escape(step) + r'(\s|$)', text[pos[-1] if pos else 0:], re.M)
        assert m, step
        pos.append((pos[-1] if pos else 0) + m.end())
    # --hosts: 모의 호스트만 띄우고 남긴다(가이드 8장). PC 도구를 부르기 전에 끝난다
    hosts = text.index('if [ "$HOSTS_ONLY" = 1 ]; then')
    assert "--hosts) KEEP=1; HOSTS_ONLY=1" in text and hosts < text.index('pc "doctor" doctor')
    assert "N2SF_CONFIG" in text[hosts:text.index("fi", hosts)]


def test_rehearsal_down_removes_only_owned_volumes_and_is_idempotent(tmp_path):
    bash = _bash()
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    for name in ("vm_rehearsal.sh", "check_cleanup.sh"):
        shutil.copyfile(ROOT / "scripts" / name, scripts / name)
    work = tmp_path / ".run" / "vm_rehearsal"
    harness = """
docker() {
  case "$1 $2" in
    'ps -aq'|'network ls') return 0 ;;
    'volume ls')
      case " $* " in *" --filter label=n2sf.check.owner="*) printf '%s\\n' $OWNED ;; *) printf '%s\\n' $OWNED $FOREIGN ;; esac ;;
    'volume rm') shift 2; echo "$*" >> volume-rm.log; OWNED="" ;;
    *) touch unexpected-docker-call; return 99 ;;
  esac
}
source "$0" --down
"""

    def down(owned: str = "", foreign: str = "") -> subprocess.CompletedProcess:
        r = subprocess.run([bash, "-c", harness, "scripts/vm_rehearsal.sh"], cwd=tmp_path, capture_output=True, encoding="utf-8",
                           errors="replace", env={**os.environ, "OWNED": owned, "FOREIGN": foreign}, check=False)
        assert not (tmp_path / "unexpected-docker-call").exists(), r.stdout + r.stderr
        return r

    for _ in range(2):
        r = down()
        assert r.returncode == 0 and "정리할 것 없음" in r.stdout
    assert down(foreign="n2sf-rh-gw-docker").returncode == 1  # 소유 표식 없이 남은 볼륨은 지우지 않는다
    work.mkdir(parents=True)
    (work / "owner").write_text("b" * 32 + "\n", encoding="utf-8", newline="\n")
    r = down(owned="n2sf-rh-gw-docker", foreign="n2sf-rh-other")
    assert r.returncode == 1 and "다른 자원" in r.stderr and (work / "owner").is_file()
    assert not (tmp_path / "volume-rm.log").exists()
    r = down(owned="n2sf-rh-gw-docker n2sf-rh-node-docker")
    assert r.returncode == 0 and not work.exists(), r.stdout + r.stderr
    assert (tmp_path / "volume-rm.log").read_text(encoding="utf-8").split() == ["n2sf-rh-gw-docker", "n2sf-rh-node-docker"]
    assert down().returncode == 0
