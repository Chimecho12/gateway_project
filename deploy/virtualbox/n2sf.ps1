<#
N2SF 게이트웨이를 실제 VM 5대(VirtualBox) 또는 리허설 모의에 올리고 시연을 조작하는 PC 도구.
Windows PowerShell 5.1 에서 돈다(PowerShell 7 전용 문법을 쓰지 않는다). 논리는 얇게 두고
  - 묶음·정책 초안 내용·정책 서명·토큰 발급: 이미지 컨테이너의 파이썬 도구(lab/tools/vm_bundle.py, 망 없이)
  - 정책 초안·2인 승인: 관리망 control(/admin/policy/drafts). 서명은 승인된 초안만 PC 에서(결정 4)
  - VM 안 설치·조작: deploy/vm/common/install-bundle.sh, deploy/vm/common/n2sf-vm.sh
가 한다. 접속 정보는 설정 파일 하나(JSON)에서 읽는다(기본 deploy\virtualbox\n2sf.config.json).

사용: powershell -ExecutionPolicy Bypass -File deploy\virtualbox\n2sf.ps1 <명령> [인자] [-Config <파일>]
  (-Config 를 주지 않으면 환경 변수 N2SF_CONFIG, 그것도 없으면 deploy\virtualbox\n2sf.config.json)
  doctor            준비물 점검(무엇이 빠졌는지 알려 줌)
  vm-prepare        실제 VM 만: VM 메모리 시작값(gw 5120·term1 1536·term2 768·relay 768·node 2048MB, gemma3 면 node 3072MB),
                    gw 관리망(host-only) 어댑터, 다섯 VM 켜기(headless)
  build [-Force]    이미지·가중치·VM 별 묶음(dist\vm-bundles\<역할>\)과 관리 PC 폴더(dist\pc-state\)
  push [VM ...]     묶음을 VM 으로 복사하고 VM 안에서 설치(옛 실습 보존, 이전 배포 한 세대 보관)
  recover <VM> [-Unlock]   미완 설치 폴더 복구(-Unlock: 다른 push 가 끝났음을 확인한 뒤 남은 잠금 해제)
  backups           다섯 VM 의 배포 보관 폴더 크기 확인
  up | down         켜기(gw → relay → node → term1 → term2) | 끄기(반대 순서)
  status            VM 별 컨테이너 상태·건강, 모델, 운영 중 정책
  logs <VM> [서비스] [-Tail N]
  check             건강·관리망 접속·단말→core 도달·격리 빠른 확인(단말 간 차단 E04 포함)
  regress           22건 회귀(합계: 22 일치, 0 불일치)
  token [-Hours N] [-Clip]   단말 화면 토큰을 term1 에, 관리자 A·B 토큰을 파일로(-Clip: 클립보드에 하나씩)
  ui [-Stop] [-NoBrowser] [-Hidden]   단말 화면 전달(SSH 유닉스 소켓 전달)과 브라우저
  attack <R01|R02|R03|R04|C03|C04|C05|C07|off|status>
  send <R01|...|OK|APV|NET>   화면 없이 term1 에서 시험 요청 한 건(기대 판정 확인. 화면이 기본, 이것은 예비)
  observe <relay|relay_b|node> [clear]   relay 는 릴레이 A, relay_b 는 릴레이 B
  relay <status|stop|start|switch> [a|b]   릴레이 A·B(FR-LAB-08·FR-PTH-08): status 관제의 릴레이 상태·PC05 전환 제안,
                    stop·start 는 relay VM 실험자 콘솔로 그 릴레이 멈춤(drop)·되돌림, switch 는 PC05 전환 제안을 관리자 A 초안 →
                    관리자 B 승인(시험용 자동) → PC 서명 → gw 로(자동 전환 없음, GOV-POL-03)
  path2 <on|off>    경로 ② 실험(OHTTP 단독 정책 + node 확인서 없는 요청 처리)
  policy-draft [판 ...]    관리자 A 로 정책 초안만 만든다(기본 판 + 주어진 판). 승인은 관리 대시보드에서 관리자 B 가 한다
  policy-sign <초안 번호> [-Yes]   두 관리자가 작성·승인한 정책 초안(D0001 등)을 PC 에서 승인서 확인 → 이 PC 가 계산한 차이를 모두
                    보이고 yes 입력을 받은 뒤 서명해 gw 로 보낸다(-Yes: 입력 없이, 조작 기록에 yes_flag 로 남는다)
  terminal <isolate|release|end_session|refresh_list|notice|revoke_cert|allow> <term1|term2> [공지 문구]
                    단말 제어(격리·해제 등): 관리자 A 초안 → 관리자 B 승인(시험용 자동) → PC 서명 → gw → 단말 에이전트가 받아 적용
  terminal wait <term1|term2> <base|isolate> | terminal status   단말 방화벽 적용 확인
  terminal probe <term1|term2> <base|isolate>   그 단말에서 core·에이전트 수신·다른 단말에 닿는지(프로필별 기대값)
  terminal-draft <동작> <term1|term2> [공지]  관리자 A 로 단말 초안만(승인은 대시보드 단말 화면에서 관리자 B)
  terminal-sign <초안 번호>   두 관리자가 작성·승인한 단말 초안(T0001 등)을 PC 에서 확인·서명해 gw 로 보낸다
  wait <suspended|active> [목적지]   목적지 상태가 바뀔 때까지 기다림(최대 60초)
  resume [목적지]   자동 정지된 목적지를 관리자 A 요청 → 관리자 B 승인으로 재개(화면이 기본, 이것은 예비)
  reset             공격 끄기, 경로 ② 끄기, 정지 상태면 안내
  model <status|test|gpt2|gemma3|both|mock>   노드 모델 확인·전환. both를 선택하면 업무 단말에서 질문별로 모델을 고릅니다.
  clip <A|B|user|experimenter|clear>  관리자 A·B 토큰, 또는 업무 단말 화면 계정(lab-user·lab-experimenter) 비밀번호를
                    클립보드에 하나씩(값은 찍지 않음), clear 는 비우기
  hf-token <status|save|check>   Gemma 3 를 받을 Hugging Face Read 토큰: 있는지, 클립보드에서 저장, 받을 수 있는지(HTTP 상태만)
  open <term|live|flow|risk|conditions|admin|policy|terminals|dp-audit|sdpn> [-NoBrowser]   시연 화면을 브라우저 새 탭으로(단말, 관제 실시간, 관제 흐름도(릴레이 A·B),
                    관제 위험·통제, 비식별 조건판, 관리 대시보드, 정책·초안 승인, 단말 상태·단말 초안, 사후 감사, SDPN 하이브리드 관제)
  sdpn <on|off|state|status|reset|ask <O|S|INJ|INJ2|Q> [term1|term2]>   SDPN 하이브리드 배정: gw core 에서 켜기·끄기(regress·send 는 off 기준),
                    관제 요약, 시연 초기화, 단말 VM 에서 정해 둔 질문 한 건(O 일반, S 민감 자료, INJ·INJ2 지시 주입, Q 짧은 질문). attack R05 는 응답 위협
  audit <kit|ring|register|pull|push|status|force on|off> [-Force]   사후 표본 감사 묶음·결과 옮기기(팀 PC 는 매체로 오간다):
                    kit 팀 PC 꾸러미를 dp-xfer\to-teampc\kit 에, ring 묶음 서명 공개키를 dp-xfer\to-teampc 에, register 팀 PC 공개 자료를 gw 에, pull gw outbox → dp-xfer\to-teampc,
                    push dp-xfer\from-teampc → gw inbox, status 건수, force 표본 강제 모드(기준선 수집 때만)
  zone-check [live]   영역별 열쇠 배치(VM 묶음, live 는 켜진 VM 상태 폴더의 파일 이름까지)
  memory            VM 별 메모리 실측(전체·사용 가능·컨테이너별)을 보이고 기록 파일로
  snapshot <take|list|restore> [이름]   실제 VirtualBox VM 다섯 대 스냅숏(restore 는 VM 을 끈 뒤)
정책 판은 모두 control 초안 → 2인 승인(작성자 ≠ 승인자) → PC 서명을 거친다. 시험·실험 판(regress·path2·reset·model)과
relay switch·terminal·resume 는 관리자 A(작성자)·B(승인자) 시험 토큰으로 자동 승인하므로 시험 조립을 명시했을 때만 돈다
(PowerShell 에서 $env:N2SF_LAB_ONLY = '1'). 없으면 policy-draft·terminal-draft 로 초안만 만들고 다른 관리자가 대시보드에서 승인한다.
토큰·열쇠·비밀번호 값은 화면·기록에 찍지 않는다.
#>
param(
  [Parameter(Position = 0)][string]$Command = "help",
  [Parameter(Position = 1, ValueFromRemainingArguments = $true)][string[]]$Rest = @(),
  [string]$Config = "",
  [switch]$Force,
  [switch]$Unlock,
  [switch]$Stop,
  [switch]$NoBrowser,
  [switch]$Hidden,
  [switch]$Clip,
  [switch]$Yes,
  [int]$Hours = 0,
  [int]$Tail = 80
)

$ErrorActionPreference = "Continue"
Set-StrictMode -Version 1
if ($env:N2SF_NO_BROWSER -eq "1") { $NoBrowser = [switch]$true }  # 자동 점검(가이드 따라 하기 기록)에서 브라우저를 띄우지 않는다
# 콘솔 입출력을 BOM 없는 UTF-8 로 맞춘다(ssh 로 넘기는 토큰 줄 앞에 BOM 이 붙지 않게). 5.1 은 첫 출력 때 쓰기 인코딩을
# 정하므로 어떤 출력보다 먼저 바꾼다. 같은 창의 다른 도구를 위해 끝날 때(Die 포함) 원래 값으로 되돌린다.
$Utf8 = New-Object System.Text.UTF8Encoding $false
$priorOutputEncoding = $OutputEncoding
$priorConsoleInput = $null
$priorConsoleOutput = $null
try {
  $priorConsoleInput = [Console]::InputEncoding
  [Console]::InputEncoding = $Utf8
} catch { }
try {
  $priorConsoleOutput = [Console]::OutputEncoding
  [Console]::OutputEncoding = $Utf8
} catch { }
$OutputEncoding = $Utf8
function Restore-Console {
  $script:OutputEncoding = $priorOutputEncoding
  if ($null -ne $priorConsoleInput) { try { [Console]::InputEncoding = $priorConsoleInput } catch { } }
  if ($null -ne $priorConsoleOutput) { try { [Console]::OutputEncoding = $priorConsoleOutput } catch { } }
}
$Root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..\..")).Path
$VmOrder = @("gw", "relay", "node", "term1", "term2")
$VmSh = "bash n2sf-lab/deploy/vm/common/n2sf-vm.sh"
$Interactive = $false
try { $Interactive = (-not [Console]::IsInputRedirected) -and (-not [Console]::IsOutputRedirected) } catch { }
$script:Problems = 0
$script:LastRc = 0
if ($null -eq $Rest) { $Rest = @() }

$Attacks = [ordered]@{
  "R01" = @("node", "model_swap", "미승인 모델로 처리(모델 바꿔치기)", "BLOCK(D-DRF), 목적지 ext-ai 자동 정지. 다시 쓰려면 resume(두 관리자)")
  "R02" = @("node", "stale_replay", "앞선 교환의 응답·nonce 재사용", "두 번째 요청부터 BLOCK(D-RPL)")
  "R03" = @("node", "foreign_key", "미승인 노드 키로 증거 서명", "BLOCK(D-FNO), 목적지 자동 정지. 다시 쓰려면 resume")
  "R04" = @("node", "skip_precheck", "사전 확인을 건너뛰고 바뀐 요청 처리", "BLOCK(D-SWP)")
  "R05" = @("node", "poison_response", "응답 끝에 위협 문구(지시 무시·원격 스크립트·비밀번호 요구)를 덧붙임. 증거 서명은 정상", "BLOCK(R-THR), 같은 단말 신뢰도 하락(SDPN 켬일 때)")
  "C03" = @("relay", "tamper_request", "중계자가 요청 캡슐을 바꿈", "BLOCK(B-TRN, T-REQ)")
  "C04" = @("relay", "tamper_response", "중계자가 응답 캡슐을 바꿈", "BLOCK(B-TRN, T-RES)")
  "C05" = @("relay", "replay", "중계자가 같은 요청을 다시 보냄", "BLOCK(B-TRN, N-RPL)")
  "C07" = @("node", "swap_response", "노드가 서명한 것과 다른 응답", "BLOCK(D-EVI)")
}

# ---------------------------------------------------------------- 출력
function Say([string]$m) { Write-Host $m }
function Ok([string]$m) { Write-Host "[정상] $m" -ForegroundColor Green }
function Warn([string]$m) { Write-Host "[주의] $m" -ForegroundColor Yellow }
function Bad([string]$m) { Write-Host "[문제] $m" -ForegroundColor Red; $script:Problems++ }
function Die([string]$m, [int]$code = 1) { Write-Host "실패: $m" -ForegroundColor Red; Restore-Console; exit $code }
function Step([string]$m) { Write-Host ""; Write-Host "== $m" -ForegroundColor Cyan }

# ---------------------------------------------------------------- 설정
function Get-Opt($obj, [string]$name, $default) {
  if ($null -ne $obj -and ($obj.PSObject.Properties.Name -contains $name) -and $null -ne $obj.$name) { return $obj.$name }
  return $default
}
function Resolve-Local([string]$p) {
  $p = [Environment]::ExpandEnvironmentVariables($p)
  if ([IO.Path]::IsPathRooted($p)) { return $p }
  return (Join-Path $Root $p)
}
function To-Posix([string]$p) {
  # 저장소 안 경로를 도구 컨테이너(/work) 경로로
  $full = [IO.Path]::GetFullPath($p)
  if (-not $full.StartsWith($Root, [StringComparison]::OrdinalIgnoreCase)) { Die "dist 폴더는 저장소 안에 있어야 한다: $full" }
  return "/work/" + $full.Substring($Root.Length).TrimStart("\").Replace("\", "/")
}
function Find-Exe([string]$name) {
  $sys = Join-Path $env:SystemRoot "System32\OpenSSH\$name.exe"
  if (Test-Path -LiteralPath $sys) { return $sys }
  $c = Get-Command $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($c) { return $c.Path }
  return $null
}

if ($Command -ne "help") {
  $FromEnv = $false
  if (-not $Config -and $env:N2SF_CONFIG) { $Config = $env:N2SF_CONFIG; $FromEnv = $true }
  if (-not $Config) { $Config = Join-Path $PSScriptRoot "n2sf.config.json" }
  elseif (-not [IO.Path]::IsPathRooted($Config)) {
    if (Test-Path -LiteralPath $Config) { $Config = (Resolve-Path -LiteralPath $Config).Path } else { $Config = Join-Path $Root $Config }
  }
  if (-not (Test-Path -LiteralPath $Config)) { Die "설정 파일이 없다: $Config (deploy\virtualbox\n2sf.config.json 을 고쳐 쓴다)" 2 }
  try { $Cfg = Get-Content -LiteralPath $Config -Raw -Encoding UTF8 | ConvertFrom-Json } catch { Die "설정 파일 JSON 오류: $Config ($($_.Exception.Message))" 2 }
  $Kind = Get-Opt $Cfg "kind" "virtualbox"
  $SshHost = Get-Opt $Cfg "ssh_host" "127.0.0.1"
  $User = Get-Opt $Cfg "ssh_user" "n2sflab"
  $Key = Resolve-Local (Get-Opt $Cfg "ssh_key" "%USERPROFILE%\.ssh\id_ed25519_n2sf")
  $KnownHosts = Resolve-Local (Get-Opt $Cfg "known_hosts" "%USERPROFILE%\.ssh\known_hosts")
  $ControlUrl = (Get-Opt $Cfg "control_url" "http://192.168.60.10:8087").TrimEnd("/")
  $UiPort = [int](Get-Opt $Cfg "ui_port" 8090)
  $Model = ([string](Get-Opt $Cfg "model" "gpt2")).ToLower()
  if (@("gpt2", "gemma3", "mock") -notcontains $Model) { Die "설정의 model 은 gpt2 | gemma3 | mock 가운데 하나다: $Model" 2 }
  $Dist = Resolve-Local (Get-Opt $Cfg "dist" "dist")
  $PcState = Join-Path $Dist "pc-state"
  $Bundles = Join-Path $Dist "vm-bundles"
  $RunDir = Resolve-Local (Get-Opt $Cfg "run_dir" ".run\n2sf-pc")
  $Xfer = Resolve-Local (Get-Opt $Cfg "dp_xfer" "%USERPROFILE%\dp-xfer")  # 팀 PC 와 매체로 오가는 감사 묶음·결과 폴더
  $UiSocket = Get-Opt $Cfg "ui_socket" "/home/$User/n2sf-lab/run/ui/termui.sock"
  $TokenHours = [int](Get-Opt $Cfg "token_hours" 3)
  $Ssh = Find-Exe "ssh"
  $Scp = Find-Exe "scp"
  if ($FromEnv) { Write-Host "(설정: 환경 변수 N2SF_CONFIG → $([IO.Path]::GetFileName($Config)), 종류 $Kind)" -ForegroundColor DarkGray }
}

# ---------------------------------------------------------------- 외부 명령
function Join-Args([string[]]$list) {
  # Start-Process 에 넘길 명령줄(공백·따옴표가 든 인자를 Windows 규칙으로 감싼다)
  $out = @()
  foreach ($a in $list) {
    if ($a -match '[\s"]') { $out += '"' + ($a -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1') + '"' } else { $out += $a }
  }
  return ($out -join " ")
}
function Vm-Port([string]$vm) {
  $v = Get-Opt $Cfg.vms $vm $null
  if ($null -eq $v) { Die "설정에 VM '$vm' 이 없다(gw, term1, term2, relay, node)" 2 }
  return [string]$v.port
}
function Ssh-Opts([string]$vm, [switch]$Batch) {
  # -Batch: 열쇠 암호·호스트 확인을 묻지 않는다(창 없이 도는 복사, doctor 의 확인)
  $a = @("-i", $Key, "-p", (Vm-Port $vm), "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15",
         "-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=$KnownHosts", "-o", "LogLevel=ERROR")
  if ($Batch -or -not $Interactive) { $a += @("-o", "BatchMode=yes") }
  return $a
}
function Assert-RemoteCommand([string]$remote) {
  # PowerShell 5.1 의 네이티브 인자 변환에서 큰따옴표가 손실될 수 있다.
  if ($remote.Contains([char]34)) { throw "SSH 원격 명령에 큰따옴표를 쓸 수 없다" }
}
function Ssh-Args([string]$vm, [string]$remote, [switch]$WithInput, [switch]$Batch) {
  # 입력을 넘기지 않는 호출은 -n(표준 입력을 넘기지 않음)을 붙인다. 앞선 ssh -t(push 의 설치) 뒤에 콘솔 입력을
  # 물려받으면 원격 명령이 끝나도 Windows OpenSSH 의 ssh.exe 가 연결을 닫지 않고 멈춘다(실제 콘솔에서 확인).
  Assert-RemoteCommand $remote
  $a = Ssh-Opts $vm -Batch:$Batch
  if (-not $WithInput) { $a += "-n" }
  return ($a + @("$User@$SshHost", $remote))
}
function Invoke-Vm([string]$vm, [string]$remote, $InputLines = $null, [switch]$Quiet) {
  # VM 에서 명령을 돌리고 출력을 들여 써서 보인다. 반환값: 종료 코드
  $a = Ssh-Args $vm $remote -WithInput:($null -ne $InputLines)
  if ($null -ne $InputLines) { $InputLines | & $Ssh @a 2>&1 | ForEach-Object { if (-not $Quiet) { Write-Host "  $_" } } }
  else { & $Ssh @a 2>&1 | ForEach-Object { if (-not $Quiet) { Write-Host "  $_" } } }
  return $LASTEXITCODE
}
function Get-VmOutput([string]$vm, [string]$remote, $InputLines = $null) {
  $a = Ssh-Args $vm $remote -WithInput:($null -ne $InputLines)
  if ($null -ne $InputLines) { $out = $InputLines | & $Ssh @a 2>&1 } else { $out = & $Ssh @a 2>&1 }
  $script:LastRc = $LASTEXITCODE
  return @($out | ForEach-Object { "$_" })
}
function Invoke-VmTty([string]$vm, [string]$remote) {
  # sudo 비밀번호를 그 자리에서 받을 수 있게 터미널을 붙여 실행(대화형 창일 때만)
  if (-not $Interactive) { return (Invoke-Vm $vm $remote) }
  Assert-RemoteCommand $remote
  $a = (Ssh-Opts $vm) + @("-t", "$User@$SshHost", $remote)
  $p = Start-Process -FilePath $Ssh -ArgumentList (Join-Args $a) -NoNewWindow -Wait -PassThru
  return $p.ExitCode
}
function Scp-Args([string]$vm, [string[]]$files, [string]$dest, [switch]$Batch) {
  $a = @("-q", "-i", $Key, "-P", (Vm-Port $vm), "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new",
         "-o", "UserKnownHostsFile=$KnownHosts", "-o", "LogLevel=ERROR")
  if ($Batch -or -not $Interactive) { $a += @("-o", "BatchMode=yes") }
  return ($a + $files + @("$User@${SshHost}:$dest"))
}
function Copy-ToVm([string]$vm, [string[]]$files, [string]$dest) {
  $a = Scp-Args $vm $files $dest
  & $Scp @a 2>&1 | ForEach-Object { Write-Host "  $_" }
  return $LASTEXITCODE
}
function Start-Copy([string]$vm, [string[]]$files, [string]$dest, [string]$errFile) {
  # 창 없이 백그라운드로 복사한다(여러 VM 에 동시에). 열쇠 암호를 물을 수 없으므로 BatchMode(암호 없는 열쇠 또는 ssh-agent)
  $p = Start-Process -FilePath $Scp -ArgumentList (Join-Args (Scp-Args $vm $files $dest -Batch)) -NoNewWindow -PassThru -RedirectStandardError $errFile
  $null = $p.Handle  # Windows PowerShell 5.1: 핸들을 잡아 두어야 끝난 뒤 ExitCode 를 읽을 수 있다
  return $p
}
function Need-Docker {
  if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Die "docker 명령이 없다(Docker Desktop 을 설치한다)" 3 }
  & docker info --format "{{.ServerVersion}}" 2>$null | Out-Null
  if ($LASTEXITCODE -ne 0) { Die "Docker Desktop 이 켜져 있지 않다(시작 메뉴에서 Docker Desktop 을 켜고 1분 뒤 다시)" 3 }
}
function Tool-Args([string]$image) {
  # N2SF_LAB_ONLY 는 이름만 넘긴다(이 셸에 값이 있을 때만 컨테이너에 들어간다. 도구도 시험 자동 승인 표시를 이 값으로 다시 본다)
  return @("run", "--rm", "--network", "none", "-v", "${Root}:/work", "-w", "/work", "-e", "PYTHONIOENCODING=utf-8", "-e", "PYTHONDONTWRITEBYTECODE=1",
    "-e", "N2SF_LAB_ONLY", $image)
}
function Invoke-Tool([string[]]$ToolArgs) {
  # 이미지 컨테이너에서 파이썬 도구(출력은 보이기만). 반환값: 종료 코드
  $a = (Tool-Args "n2sf-lab:local") + @("python", "-m") + $ToolArgs
  & docker @a 2>&1 | ForEach-Object { Write-Host "  $_" }
  return $LASTEXITCODE
}
function Get-ToolOutput([string[]]$ToolArgs) {
  # 표준 출력만 받는다(토큰처럼 화면에 찍으면 안 되는 값). 표준 오류는 버린다
  $a = (Tool-Args "n2sf-lab:local") + @("python", "-m") + $ToolArgs
  $out = & docker @a 2>$null
  $script:LastRc = $LASTEXITCODE
  return @($out | ForEach-Object { "$_" })
}
function Need-PcState {
  if (-not (Test-Path -LiteralPath (Join-Path $PcState "issuer"))) { Die "관리 PC 폴더가 없다: $PcState (build 를 먼저 한다)" 3 }
}
function Get-Tokens([string]$kinds, [int]$ttl) {
  Need-PcState
  $out = @(Get-ToolOutput @("lab.tools.vm_bundle", "token", "--pc-state", (To-Posix $PcState), "--kinds", $kinds, "--ttl", "$ttl"))
  if ($script:LastRc -ne 0 -or $out.Count -lt 1) { Die "토큰 발급 실패(n2sf-lab:local 이미지와 $PcState 를 확인)" 3 }
  return ($out[-1] | ConvertFrom-Json)
}
function Need-LabOnly([string]$what) {
  # 시험용 자동 2인 승인(이 PC 가 관리자 A·B 토큰을 모두 만들어 스스로 승인)은 시험 조립을 명시했을 때만(W4 A-H2, GOV-POL-01)
  if ($env:N2SF_LAB_ONLY -eq "1") { return $true }
  Bad "${what}: 시험용 자동 2인 승인은 N2SF_LAB_ONLY=1 일 때만 연다(PowerShell: `$env:N2SF_LAB_ONLY = '1'). 운영은 policy-draft·terminal-draft 로 초안만 만들고 다른 관리자가 대시보드에서 승인한 뒤 policy-sign·terminal-sign"
  return $false
}
function Restrict-File([string]$path) {
  $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
  $acl = New-Object System.Security.AccessControl.FileSecurity
  $acl.SetAccessRuleProtection($true, $false)
  $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, "FullControl", "Allow")
  $acl.SetAccessRule($rule)
  Set-Acl -LiteralPath $path -AclObject $acl -ErrorAction Stop
}

# ---------------------------------------------------------------- HTTP(관리망 control, 단말 화면)
function Invoke-Api([string]$Method, [string]$Path, [string]$Token = "", $Body = $null, [string]$Base = "") {
  if (-not $Base) { $Base = $ControlUrl }
  $req = [System.Net.HttpWebRequest]::Create($Base + $Path)
  $req.Method = $Method
  $req.Timeout = 15000
  $req.ReadWriteTimeout = 120000
  $req.Proxy = $null
  if ($Token) { $req.Headers.Add("Authorization", "Bearer $Token") }
  try {
    if ($null -ne $Body) {
      # 바이트 배열이면 그대로(정책 초안 본문: PowerShell 이 JSON 을 다시 쓰지 않게), 아니면 JSON 으로
      if ($Body -is [byte[]]) { $bytes = $Body } else { $bytes = $Utf8.GetBytes(($Body | ConvertTo-Json -Compress)) }
      $req.ContentType = "application/json"
      $req.ContentLength = $bytes.Length
      $s = $req.GetRequestStream(); $s.Write($bytes, 0, $bytes.Length); $s.Close()
    } elseif ($Method -eq "POST") { $req.ContentLength = 0 }
    $resp = $req.GetResponse()
  } catch {
    $ex = $_.Exception
    while ($null -ne $ex -and -not ($ex -is [System.Net.WebException])) { $ex = $ex.InnerException }
    if ($null -eq $ex -or $null -eq $ex.Response) { return @{ status = 0; data = $null; text = "$($_.Exception.Message)" } }
    $resp = $ex.Response
  }
  $code = [int]$resp.StatusCode
  $sr = New-Object System.IO.StreamReader($resp.GetResponseStream(), $Utf8)
  $text = $sr.ReadToEnd(); $sr.Close(); $resp.Close()
  $data = $null
  try { $data = $text | ConvertFrom-Json } catch { }
  return @{ status = $code; data = $data; text = $text }
}
function Get-DestStatus([string]$adminToken, [string]$dest) {
  $r = Invoke-Api "GET" "/v1/policy" $adminToken
  if ($r.status -ne 200) { return $null }
  foreach ($d in $r.data.destinations) { if ($d.dest_id -eq $dest) { return @{ status = $d.status; policy = $r.data.policy_version } } }
  return $null
}
function Test-Port([int]$port) {
  $c = New-Object System.Net.Sockets.TcpClient
  try {
    $iar = $c.BeginConnect("127.0.0.1", $port, $null, $null)
    return ($iar.AsyncWaitHandle.WaitOne(800) -and $c.Connected)
  } catch { return $false } finally { $c.Close() }
}

# ---------------------------------------------------------------- 정책·훅 조작
function Send-Policy([string[]]$variants, [string]$base = "") {
  # 정책 판 바꾸기(결정 4): PC 에서 초안 내용(망 없이) → control 에 초안(관리자 A) → 승인(관리자 B, 시험용 자동 2인 승인)
  # → 승인된 초안을 받아 PC 에서 승인서 확인·서명(정책 서명 열쇠는 PC 에만) → 서명된 공개 묶음만 gw 의 운영 중 정책 폴더로
  # $base: gpt2|gemma3|mock|gpt2,gemma3 이면 기본 판(승인 모델)을 그 모델에 맞춘다(model). 비우면 지금 기본 판 그대로
  if (-not (Need-LabOnly "정책 판 바꾸기")) { return 3 }
  $id = Submit-PolicyDraft $variants $base
  if (-not $id) { return 3 }
  $t = Get-Tokens "admin" 300
  $r = Invoke-Api "POST" "/admin/policy/drafts/$id/approve" $t.admin
  $t = $null
  if ($r.status -ne 200) { Bad "정책 초안 $id 승인 실패: $($r.status) $($r.text)"; return 3 }
  Say "  정책 초안 ${id}: 관리자 A 작성 → 관리자 B 승인(작성자와 다른 계정)"
  return (Send-ApprovedPolicy $id "self_approved_test")
}
function Submit-PolicyDraft([string[]]$variants, [string]$base = "") {
  # PC 에서 초안 내용(망 없이, 정책 서명 열쇠는 쓰지 않음) → control 에 관리자 A 로 초안. 초안 번호를 돌려준다(실패면 빈 문자열)
  Need-PcState
  $a = @("lab.tools.vm_bundle", "policy-draft", "--pc-state", (To-Posix $PcState))
  if ($base) { $a += @("--base", $base) }
  $rc = Invoke-Tool ($a + $variants)
  if ($rc -ne 0) { return "" }
  $t = Get-Tokens "admin-author" 300
  $body = [System.IO.File]::ReadAllBytes((Join-Path $PcState "policy_drafts\outgoing.json"))
  $r = Invoke-Api "POST" "/admin/policy/drafts" $t.'admin-author' $body
  $t = $null
  if ($r.status -ne 201) { Bad "control 이 정책 초안을 받지 않았다: $($r.status) $($r.text)"; return "" }
  return "$($r.data.draft.draft_id)"
}
function Send-ApprovedPolicy([string]$id, [string]$confirm = "") {
  # 승인된 초안을 control 에서 받아(관리자 B 토큰) PC 에서 승인서 확인 뒤 서명 → gw 로
  # $confirm: self_approved_test(시험 자동 승인, Send-Policy) 또는 비움(사람 확인: 이 PC 가 계산한 차이를 보이고 yes 입력, -Yes 면 yes_flag)
  if ($id -notmatch '^D[0-9]{4,8}$') { Bad "초안 번호 형식이 아니다: $id"; return 2 }
  $t = Get-Tokens "admin" 300
  $r = Invoke-Api "GET" "/admin/policy/drafts/$id" $t.admin
  $t = $null
  if ($r.status -ne 200) { Bad "control 에서 초안 $id 을 받지 못했다: $($r.status) $($r.text)"; return 3 }
  $draftFile = Join-Path $PcState "policy_drafts\$id.json"
  [System.IO.File]::WriteAllText($draftFile, $r.text, $Utf8)
  if (-not $confirm) {
    # W4 A-H1: control 이 준 차이가 아니라 이 PC 가 자기 판과 직접 비교한 차이를 모두 보인 뒤에만 서명한다
    $rc = Invoke-Tool @("lab.tools.vm_bundle", "policy-diff", "--pc-state", (To-Posix $PcState), "--draft-file", (To-Posix $draftFile))
    if ($rc -ne 0) { return $rc }
    if ($Yes) {
      $confirm = "yes_flag"
    } else {
      $ans = Read-Host "  위 차이를 서명해 gw 로 보내려면 yes 를 입력"
      if ("$ans".Trim() -ne "yes") { Bad "정책 초안 $id 을 서명하지 않았다(확인 입력이 yes 가 아니다)"; return 3 }
      $confirm = "interactive"
    }
  }
  $rc = Invoke-Tool @("lab.tools.vm_bundle", "policy-sign", "--pc-state", (To-Posix $PcState), "--draft-file", (To-Posix $draftFile), "--confirm", $confirm)
  if ($rc -ne 0) { return $rc }
  $file = Join-Path $PcState "policy_live\policy_bundle.json"
  $rc = Copy-ToVm "gw" @($file) "n2sf-policy-incoming.json"
  if ($rc -ne 0) { return $rc }
  return (Invoke-Vm "gw" "$VmSh policy-put ~/n2sf-policy-incoming.json")
}
# ---------------------------------------------------------------- 단말 제어(FR-OPS-05, FR-ICN-04): 초안 → 2인 승인 → PC 서명 → gw
# 단말 정책도 정책 묶음과 같은 길이다(결정 4): control 에 초안(관리자 A) → 승인(관리자 B, 승인서 서명) → PC 가 승인서 확인 뒤
# 정책 서명 열쇠(pc-state 에만)로 서명 → gw 의 운영 중 단말 정책 폴더. 단말 에이전트가 pull 해 서명·발행 번호를 확인한 뒤
# 그 VM 의 단말 방화벽 적용기(n2sf-term-fw)가 격리·기준 프로필을 건다. control 에는 단말 ID 원값이 아닌 참조값만 간다
$TermIds = @{ "term1" = "TERM-LAB-001"; "term2" = "TERM-LAB-002" }
$TermActions = @("isolate", "release", "allow", "end_session", "refresh_list", "notice", "revoke_cert")
function Submit-TerminalDraft([string]$action, [string]$vm, [string]$notice) {
  Need-PcState
  $ref = @(Get-ToolOutput @("lab.tools.vm_bundle", "terminal-ref", "--pc-state", (To-Posix $PcState), "--terminal", $TermIds[$vm]))
  if ($script:LastRc -ne 0 -or $ref.Count -lt 1) { Bad "단말 참조값을 찾지 못했다($vm, build 를 다시 한다)"; return "" }
  $body = @{ action = $action; reason = "n2sf.ps1 terminal $action $vm"; origin = "tool" }
  if ($notice) { $body.notice = $notice }
  $t = Get-Tokens "admin-author" 300
  $r = Invoke-Api "POST" "/admin/terminals/$($ref[-1])/actions" $t.'admin-author' $body
  $t = $null
  if ($r.status -ne 201) { Bad "control 이 단말 초안을 받지 않았다: $($r.status) $($r.text)"; return "" }
  return "$($r.data.draft.draft_id)"
}
function Send-ApprovedTerminal([string]$id, [bool]$selfApproved = $false) {
  # 승인된 단말 초안을 control 에서 받아(관리자 B 토큰) PC 에서 승인서 확인 뒤 서명 → gw
  # $selfApproved: 시험 자동 승인(Cmd-Terminal)으로 온 초안이면 조작 기록에 그렇게 남긴다
  if ($id -notmatch '^T[0-9]{4,8}$') { Bad "단말 초안 번호 형식이 아니다: $id"; return 2 }
  $t = Get-Tokens "admin" 300
  $r = Invoke-Api "GET" "/admin/terminal-drafts/$id" $t.admin
  $t = $null
  if ($r.status -ne 200) { Bad "control 에서 단말 초안 $id 을 받지 못했다: $($r.status) $($r.text)"; return 3 }
  $dir = Join-Path $PcState "terminal_drafts"
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  $draftFile = Join-Path $dir "$id.json"
  [System.IO.File]::WriteAllText($draftFile, $r.text, $Utf8)
  $ta = @("lab.tools.vm_bundle", "terminal-sign", "--pc-state", (To-Posix $PcState), "--draft-file", (To-Posix $draftFile))
  if ($selfApproved) { $ta += @("--self-approved-test") }
  $rc = Invoke-Tool $ta
  if ($rc -ne 0) { return $rc }
  $file = Join-Path $PcState "terminal_policy_live\terminal_policy.json"
  $rc = Copy-ToVm "gw" @($file) "n2sf-terminal-policy-incoming.json"
  if ($rc -ne 0) { return $rc }
  return (Invoke-Vm "gw" "$VmSh terminal-policy-put ~/n2sf-terminal-policy-incoming.json")
}
function Cmd-Terminal {
  # terminal <동작> <term1|term2> [공지 문구]   시험용 자동 2인 승인(관리자 A 작성 → 관리자 B 승인) → PC 서명 → gw
  # terminal wait <term1|term2> <base|isolate>  그 단말이 서명 단말 정책을 받아 그 프로필을 걸고 보고할 때까지(최대 90초)
  # terminal status                             두 단말의 적용기·에이전트 상태
  # terminal probe <term1|term2> <base|isolate>  그 단말 컨테이너에서 core·에이전트 수신·다른 단말에 닿는지(프로필별 기대값과 비교)
  $use = "사용: terminal <isolate|release|allow|end_session|refresh_list|notice|revoke_cert> <term1|term2> [공지 문구] | terminal wait <term1|term2> <base|isolate> | terminal probe <term1|term2> <base|isolate> | terminal status"
  if ($Rest.Count -ge 1 -and $Rest[0] -eq "probe") {
    if ($Rest.Count -lt 3 -or -not $TermIds.ContainsKey($Rest[1]) -or $Rest[2] -notin @("base", "isolate")) { Die $use 2 }
    $vm = $Rest[1]
    $other = "10.10.1.22"; $otherName = "term2"
    if ($vm -eq "term2") { $other = "10.10.1.21"; $otherName = "term1" }
    $core = ($Rest[2] -eq "base")
    $what = "기준 프로필: core·에이전트 수신만 닿고 다른 단말은 막힘"
    if (-not $core) { $what = "격리 프로필: 에이전트 수신(관리 보고)만 닿고 core 도 막힘" }
    Step "$vm 단말 컨테이너에서 연결 시험($what)"
    $script:Problems = 0
    Check-Probe $vm "terminal" ([ordered]@{ "10.10.1.10:8088" = @("게이트웨이 core 단말 수신(단말 인증서)", $core);
      "10.10.1.12:8089" = @("업무망 에이전트 수신(단말 상태 보고)", $true); $other = @("$otherName 직접 연결(단말 간 차단, E04)", $false) })
    if ($script:Problems -eq 0) { return 0 }
    return 1
  }
  if ($Rest.Count -ge 1 -and $Rest[0] -eq "status") {
    $bad = 0
    foreach ($vm in @("term1", "term2")) {
      Step "$vm($($TermIds[$vm])) 단말 방화벽 적용기·에이전트"
      $rc = Invoke-Vm $vm "$VmSh fw"
      if ($rc -ne 0) { Bad "$vm 의 적용기 상태가 없거나 오류다(logs $vm, VM 안 journalctl -u n2sf-term-fw)"; $bad++ }
    }
    if ($bad -gt 0) { return 1 }
    return 0
  }
  if ($Rest.Count -ge 1 -and $Rest[0] -eq "wait") {
    if ($Rest.Count -lt 3 -or -not $TermIds.ContainsKey($Rest[1]) -or $Rest[2] -notin @("base", "isolate")) { Die $use 2 }
    Step "$($Rest[1]) 이 $($Rest[2]) 프로필을 걸 때까지 기다림"
    $rc = Invoke-Vm $Rest[1] "$VmSh fw-wait $($Rest[2])"
    if ($rc -ne 0) { Bad "$($Rest[1]) 이 90초 안에 $($Rest[2]) 프로필을 보고하지 않았다(terminal status 로 본다)"; return 1 }
    Ok "$($Rest[1]): $($Rest[2]) 프로필 적용·보고"
    return 0
  }
  if ($Rest.Count -lt 2 -or $Rest[0] -notin $TermActions -or -not $TermIds.ContainsKey($Rest[1])) { Die $use 2 }
  Need-Docker
  $action = $Rest[0]; $vm = $Rest[1]
  $notice = ""
  if ($Rest.Count -ge 3) { $notice = (@($Rest[2..($Rest.Count - 1)]) -join " ") }
  if ($action -eq "notice" -and -not $notice) { Die "notice 에는 공지 문구가 필요하다" 2 }
  Step "단말 제어 $action → $vm($($TermIds[$vm])): 초안(관리자 A) → 승인(관리자 B) → PC 서명 → gw"
  if (-not (Need-LabOnly "terminal $action")) { return 3 }
  $id = Submit-TerminalDraft $action $vm $notice
  if (-not $id) { return 3 }
  $t = Get-Tokens "admin" 300
  $r = Invoke-Api "POST" "/admin/terminal-drafts/$id/approve" $t.admin
  $t = $null
  if ($r.status -ne 200) { Bad "단말 초안 $id 승인 실패: $($r.status) $($r.text)"; return 3 }
  Say "  단말 초안 ${id}: 관리자 A 작성 → 관리자 B 승인(작성자와 다른 계정)"
  $rc = Send-ApprovedTerminal $id $true
  if ($rc -ne 0) { return $rc }
  Ok "단말 초안 $id 을 서명해 gw 로 보냈다. $vm 의 에이전트가 다음 보고 주기에 받아 적용한다(terminal wait $vm, terminal status)"
  return 0
}
function Cmd-TerminalDraft {
  # 관리자 A 로 단말 초안만(승인 대기). 관리자 B 가 관리 대시보드(단말)에서 승인한 뒤 terminal-sign 으로 서명·배포한다
  if ($Rest.Count -lt 2 -or $Rest[0] -notin $TermActions -or -not $TermIds.ContainsKey($Rest[1])) {
    Die "사용: terminal-draft <isolate|release|allow|end_session|refresh_list|notice|revoke_cert> <term1|term2> [공지 문구]" 2
  }
  Need-Docker
  $notice = ""
  if ($Rest.Count -ge 3) { $notice = (@($Rest[2..($Rest.Count - 1)]) -join " ") }
  Step "단말 초안 만들기(관리자 A): $($Rest[0]) → $($Rest[1])"
  $id = Submit-TerminalDraft $Rest[0] $Rest[1] $notice
  if (-not $id) { return 3 }
  Ok "단말 초안 $id 을 만들었다(승인 대기). 관리자 B 가 대시보드(단말)에서 승인한 뒤: terminal-sign $id"
  return 0
}
function Cmd-TerminalSign {
  if ($Rest.Count -lt 1) { Die "사용: terminal-sign <단말 초안 번호, 예: T0002>" 2 }
  Need-Docker
  Step "단말 초안 $($Rest[0]) 확인·서명(PC) → gw"
  $rc = Send-ApprovedTerminal $Rest[0]
  if ($rc -ne 0) { return $rc }
  Ok "단말 초안 $($Rest[0]) 을 서명해 gw 로 보냈다(대시보드 단말 화면에서 '배포됨' 확인)"
  return 0
}
function Set-Mode([string]$target, [string]$mode, [switch]$Quiet) {
  return (Invoke-Vm $target "$VmSh ctl $target mode $mode" -Quiet:$Quiet)
}

# ---------------------------------------------------------------- 모델별 준비물
function Node-MemoryNeed {
  # node VM 메모리(MB): Gemma 3 270M-it 는 float32 로 읽어 3072MB, GPT-2·모의 모델은 2048MB. 설정 vbox.node_memory_mb 가 더 크면 그 값
  $byModel = 2048; if ($Model -eq "gemma3") { $byModel = 3072 }
  $cfgMb = [int](Get-Opt $Cfg.vbox "node_memory_mb" 0)
  return [Math]::Max($byModel, $cfgMb)
}
function Vm-MemoryNeed([string]$vm) {
  # VM 메모리 시작값(MB, NFR-ENV-08: 16GB 호스트 합계 10240MB). 설정 vbox.memory_mb 의 값, node 는 모델 기준(Node-MemoryNeed)보다 작지 않게
  $base = @{ "gw" = 5120; "term1" = 1536; "term2" = 768; "relay" = 768; "node" = 2048 }
  $mb = [int](Get-Opt $Cfg.vbox.memory_mb $vm $base[$vm])
  if ($vm -eq "node") { $mb = [Math]::Max($mb, (Node-MemoryNeed)) }
  return $mb
}
function Find-HfToken {
  # Hugging Face 토큰이 어디 있는지만 돌려준다(값은 읽지 않는다): "env" | 파일 경로 | ""
  if ($env:HF_TOKEN) { return "env" }
  $f = Join-Path $env:USERPROFILE ".cache\huggingface\token"
  if ((Test-Path -LiteralPath $f -PathType Leaf) -and (Get-Item -LiteralPath $f).Length -gt 0) { return $f }
  return ""
}
function Hide-Token([string]$line) {
  # 내려받기 출력에 토큰 모양 문자열이 섞여도 화면에 남기지 않는다
  return ($line -replace 'hf_[A-Za-z0-9]{8,}', 'hf_***')
}

# ================================================================ 명령
function Cmd-Help {
  $lines = @(Get-Content -LiteralPath $PSCommandPath -Encoding UTF8 -TotalCount 90)
  $end = [array]::IndexOf($lines, "#>")
  if ($end -lt 2) { $end = $lines.Count }
  $lines[1..($end - 1)] | ForEach-Object { Write-Host $_ }
  return 0
}

function Cmd-Doctor {
  Step "PC 준비물"
  if ($Ssh -and $Scp) { Ok "ssh·scp: $Ssh" } else { Bad "ssh·scp 가 없다(설정 → 앱 → 선택적 기능 → OpenSSH 클라이언트 추가)" }
  if (Get-Command docker -ErrorAction SilentlyContinue) {
    $v = & docker info --format "{{.ServerVersion}}" 2>$null
    if ($LASTEXITCODE -eq 0) { Ok "Docker Desktop: 엔진 $v" } else { Bad "Docker Desktop 이 켜져 있지 않다(켜고 1분 뒤 다시)" }
  } else { Bad "docker 명령이 없다(Docker Desktop 설치)" }
  Ok "설정 파일: $Config (종류 $Kind)"
  if (Test-Path -LiteralPath $Key) { Ok "SSH 열쇠: $Key" } else { Bad "SSH 열쇠가 없다: $Key (시연 전용 SSH 열쇠를 만든 뒤 ssh-agent 에 올리고 공개키를 다섯 VM 에 등록한다)" }
  $drive = [IO.Path]::GetPathRoot($Dist)
  try {
    $free = [math]::Floor((New-Object System.IO.DriveInfo($drive)).AvailableFreeSpace / 1GB)
    if ($free -ge 8) { Ok "PC 디스크 여유: ${free}GB ($drive)" } else { Bad "PC 디스크 여유가 모자란다: ${free}GB (묶음에 약 8GB 필요)" }
  } catch { Warn "PC 디스크 여유를 읽지 못했다: $drive" }
  if (Test-Path -LiteralPath (Join-Path $Root "frontend\dist\admin\index.html")) { Ok "화면 자산(frontend\dist)" } else { Warn "화면 자산(frontend\dist)이 없다. build 가 컨테이너로 만든다" }
  if ($Model -ne "mock") {
    if (Test-Path -LiteralPath (Join-Path $Root "lab\models\hf\gpt2\model.safetensors")) { Ok "GPT-2 가중치: 있음(build 가 해시를 확인)" } else { Warn "GPT-2 가중치가 없다. build 가 받는다(인터넷 필요)" }
  }
  if ($Model -eq "gemma3") {
    if (Test-Path -LiteralPath (Join-Path $Root "lab\models\hf\gemma-3-270m-it\model.safetensors")) { Ok "Gemma 3 가중치: 있음(build 가 해시를 확인)" }
    else {
      $tk = Find-HfToken
      if ($tk) { Ok "Gemma 3 가중치가 아직 없다. build 가 받는다(Hugging Face 토큰: 있음. 값은 읽지 않는다)" }
      else { Bad "Gemma 3 가중치도 Hugging Face 토큰도 없다: 모델 페이지(huggingface.co/google/gemma-3-270m-it)에서 약관에 동의하고 Read 토큰을 %USERPROFILE%\.cache\huggingface\token 에 저장하세요" }
    }
  }
  Say "  node 모델 $Model → node 메모리 $(Node-MemoryNeed)MB 기준"
  if (Test-Path -LiteralPath (Join-Path $Bundles "gw\SHA256SUMS")) { Ok "배포 묶음: 있음($Bundles)" } else { Warn "배포 묶음이 아직 없다(build)" }

  if ($Kind -eq "virtualbox") {
    Step "VirtualBox"
    $vbm = Get-Opt $Cfg.vbox "manage" "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
    if (-not (Test-Path -LiteralPath $vbm)) { Bad "VBoxManage 가 없다: $vbm" }
    else {
      $all = & $vbm list vms 2>$null | Out-String
      $run = & $vbm list runningvms 2>$null | Out-String
      foreach ($vm in $VmOrder) {
        $name = $Cfg.vms.$vm.vbox
        if ($all -notmatch ('"' + [regex]::Escape($name) + '"')) { Bad "VM 이 없다: $name"; continue }
        if ($run -match ('"' + [regex]::Escape($name) + '"')) { Ok "VM 켜짐: $name" } else { Bad "VM 이 꺼져 있다: $name (vm-prepare 또는 VirtualBox 에서 켠다)" }
        $snapshots = & $vbm snapshot $name list --machinereadable 2>$null | Out-String
        if ($LASTEXITCODE -ne 0) { Warn "${name}: 스냅샷 목록 확인 실패. push 전에 가이드 2-15 에서 확인한다" }
        elseif ($snapshots -notmatch '(?m)^SnapshotUUID(?:-\d+)*=') { Warn "${name}: 스냅샷이 없다. push 전에 가이드 2-16 에 따라 만든다" }
        else { Ok "${name}: 스냅샷 있음" }
      }
      $need = Node-MemoryNeed
      $info = & $vbm showvminfo $Cfg.vms.node.vbox --machinereadable 2>$null | Out-String
      if ($info -match '(?m)^memory=(\d+)') {
        $mem = [int]$Matches[1]
        if ($mem -ge $need) { Ok "node 메모리 ${mem}MB (모델 $Model)" } else { Bad "node 메모리 ${mem}MB (모델 $Model 은 ${need}MB 필요. vm-prepare)" }
      }
      foreach ($vm in @("gw", "term1", "term2", "relay")) {
        $info = & $vbm showvminfo $Cfg.vms.$vm.vbox --machinereadable 2>$null | Out-String
        $want = Vm-MemoryNeed $vm
        if ($info -match '(?m)^memory=(\d+)' -and [int]$Matches[1] -ne $want) { Warn "$vm 메모리 $($Matches[1])MB(시작값 ${want}MB 와 다름. vm-prepare 가 맞춘다)" }
      }
      $info = & $vbm showvminfo $Cfg.vms.gw.vbox --machinereadable 2>$null | Out-String
      if ($info -match '(?m)^nic4="hostonly"') { Ok "gw 관리망 어댑터(host-only, 4번)" } else { Bad "gw 에 관리망 어댑터가 없다(vm-prepare)" }
    }
  } else {
    Step "리허설 모의"
    Ok "VirtualBox 대신 모의 호스트 5대(scripts/vm_rehearsal.sh 가 띄운다). VBoxManage 단계는 건너뛴다"
  }

  Step "VM 접속(SSH $SshHost)"
  $probe = @(
    'echo host=$(hostname)',
    'echo free_mb=$(df -Pk ~ | awk ''NR==2{print int($4/1024)}'')',
    'docker info >/dev/null 2>&1 && echo docker=ok || echo docker=no',
    'echo compose=$(docker compose version --short 2>/dev/null)',
    'ip link show enp0s10 >/dev/null 2>&1 && echo mgmt=yes || echo mgmt=no',
    'test -f ~/n2sf-lab/.n2sf-bundle.json && echo deployed=yes || echo deployed=no',
    'test -d ~/n2sf-lab && echo oldlab=yes || echo oldlab=no',
    # 큰따옴표를 쓰지 않는다: Windows PowerShell 5.1 은 ssh.exe 인자 안의 큰따옴표를 망가뜨린다
    'm=$(awk ''/^MemTotal:/{print int($2/1024)}'' /proc/meminfo); l=$(cat /sys/fs/cgroup/memory.max 2>/dev/null); case x$l in x|xmax|x*[!0-9]*) ;; *) l=$((l/1048576)); [ $l -lt $m ] && m=$l ;; esac; echo mem_mb=$m',
    'sudo -n true 2>/dev/null && echo sudo=nopass || echo sudo=password',
    'grep -hiEqs ''^\s*(AllowStreamLocalForwarding\s+(no|remote)|DisableForwarding\s+yes)'' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf && echo streamlocal=blocked || echo streamlocal=ok'
  ) -join "; "
  foreach ($vm in $VmOrder) {
    $out = @(Get-VmOutput $vm $probe)
    if (-not ($out -match '^host=')) { Bad "${vm}(포트 $(Vm-Port $vm)) SSH 접속 실패: $(($out | Select-Object -First 2) -join ' / ')"; continue }
    if ($Interactive -and $vm -eq $VmOrder[0]) {
      $null = & $Ssh @(Ssh-Args $vm "true" -Batch) 2>&1
      if ($LASTEXITCODE -ne 0) { Bad "SSH 열쇠를 묻지 않고 쓸 수 없다(열쇠 암호). push 의 동시 복사가 실패한다: ssh-agent 를 켜고 ssh-add 로 열쇠를 넣는다" }
    }
    $kv = @{}
    foreach ($l in $out) { if ($l -match '^(\w+)=(.*)$') { $kv[$Matches[1]] = $Matches[2].Trim() } }
    $sudo = "비밀번호 필요(push 때 물음)"; if ($kv['sudo'] -eq "nopass") { $sudo = "비밀번호 없음" }
    if ($kv['docker'] -ne "ok") { Bad "${vm}: docker 에 닿지 않는다(사용자가 docker 그룹인지 확인)" }
    else { Ok "${vm}($($kv['host'])) SSH 정상, compose $($kv['compose']), 여유 $($kv['free_mb'])MB, sudo $sudo" }
    $needMb = 3000; if ($vm -eq "node") { $needMb = 6000; if ($Model -eq "gemma3") { $needMb = 7000 } }
    if ($vm -eq "node" -and $kv['mem_mb']) {
      # 커널이 보는 총량은 할당량보다 조금 작다(3072MB VM ≈ 2.9GB). 모델과 메모리가 맞지 않으면 알린다
      $memMb = [int]("0" + $kv['mem_mb']); $memNeed = Node-MemoryNeed
      if ($memMb -lt ($memNeed - 300)) { Bad "node: 메모리 ${memMb}MB 가 모델 $Model 에 모자란다(${memNeed}MB 필요. 실제 VM 은 vm-prepare)" }
      else { Ok "node: 메모리 ${memMb}MB (모델 $Model 기준 ${memNeed}MB)" }
    }
    if ([int]("0" + $kv['free_mb']) -lt $needMb) { Bad "${vm}: 디스크 여유가 모자란다($($kv['free_mb'])MB, ${needMb}MB 이상 필요)" }
    if ($vm -eq "gw" -and $kv['mgmt'] -ne "yes") { Bad "gw: 관리망 NIC(enp0s10)가 보이지 않는다(vm-prepare 뒤 gw 를 다시 켠다)" }
    if ($vm -eq "term1" -and $kv['streamlocal'] -ne "ok") { Bad "term1: sshd 가 유닉스 소켓 전달을 막는다(단말 화면 ui 불가. deploy/virtualbox/README.md)" }
    if ($kv['deployed'] -eq "yes") { Say "  (${vm} 에 새 게이트웨이가 배포돼 있다)" } elseif ($kv['oldlab'] -eq "yes") { Say "  (${vm} 에 옛 실습 폴더가 있다. push 가 날짜 붙여 보관한다)" }
  }
  Step "관리망(control)"
  $r = Invoke-Api "GET" "/healthz"
  if ($r.status -eq 200) { Ok "control $ControlUrl 정책 $($r.data.policy_version)" } else { Warn "control $ControlUrl 에 아직 닿지 않는다(up 전이면 정상)" }
  Say ""
  if ($script:Problems -eq 0) { Say "doctor: 문제 없음"; return 0 }
  Say "doctor: 문제 $($script:Problems)건(위 [문제] 줄의 안내대로 고친 뒤 다시)"
  return 1
}

function Cmd-VmPrepare {
  if ($Kind -ne "virtualbox") { Say "vm-prepare 는 실제 VirtualBox VM 에서만 한다(모의는 건너뜀)"; return 0 }
  $vbm = Get-Opt $Cfg.vbox "manage" "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
  if (-not (Test-Path -LiteralPath $vbm)) { Die "VBoxManage 가 없다: $vbm" 3 }
  $need = Node-MemoryNeed
  $hip = Get-Opt $Cfg.vbox "hostonly_ip" "192.168.60.1"
  $hmask = Get-Opt $Cfg.vbox "hostonly_mask" "255.255.255.0"
  function Is-Running([string]$name) { return ((& $vbm list runningvms 2>$null | Out-String) -match ('"' + [regex]::Escape($name) + '"')) }
  function Power-Off([string]$name) {
    if (-not (Is-Running $name)) { return $true }
    Say "  $name 을 끈다(ACPI 종료, 최대 120초)"
    & $vbm controlvm $name acpipowerbutton 2>&1 | Out-Null
    for ($i = 0; $i -lt 60; $i++) { Start-Sleep -Seconds 2; if (-not (Is-Running $name)) { return $true } }
    Say "  $name 이 꺼지지 않았다. VM 안에서 sudo poweroff 뒤 다시 실행한다"
    return $false
  }
  Step "VM 메모리 시작값(NFR-ENV-08, 첫 기동 뒤 실측해 설정 vbox.memory_mb 로 조정. node 는 모델 $Model 기준 ${need}MB 이상)"
  foreach ($vm in $VmOrder) {
    $name = $Cfg.vms.$vm.vbox
    $want = Vm-MemoryNeed $vm
    $info = & $vbm showvminfo $name --machinereadable 2>$null | Out-String
    if ($info -match '(?m)^memory=(\d+)' -and [int]$Matches[1] -eq $want) { Ok "$name 메모리 $($Matches[1])MB(건너뜀)"; continue }
    if (-not (Power-Off $name)) { return 1 }
    & $vbm modifyvm $name "--memory=$want" 2>&1 | Out-Host
    if ($LASTEXITCODE -ne 0) { Die "$name 메모리를 바꾸지 못했다" }
    Ok "$name 메모리 ${want}MB"
  }
  Step "gw 관리망 어댑터(host-only $hip)"
  $gw = $Cfg.vms.gw.vbox
  $info = & $vbm showvminfo $gw --machinereadable 2>$null | Out-String
  if ($info -match '(?m)^nic4="hostonly"') { Ok "$gw 4번 어댑터 host-only(건너뜀)" }
  else {
    # create-vms.ps1 과 같은 방식. 주소가 $hip 인 host-only 어댑터가 있으면 그대로 쓰고, 없으면 만든다(Windows 가 권한을 물을 수 있다)
    $hif = ""; $name = ""
    foreach ($l in (& $vbm list hostonlyifs 2>$null)) {
      if ($l -match '^Name:\s+(.+)$') { $name = $Matches[1].Trim() }
      if ($l -match '^IPAddress:\s+(.+)$' -and $Matches[1].Trim() -eq $hip) { $hif = $name }
    }
    if (-not $hif) {
      Say "  host-only 어댑터를 만든다(Windows 가 권한을 물으면 허용)"
      & $vbm hostonlyif create 2>&1 | Out-Host
      $hif = ((& $vbm list hostonlyifs | Select-String '^Name:' | Select-Object -Last 1).ToString().Split(":", 2)[1]).Trim()
      & $vbm hostonlyif ipconfig $hif "--ip=$hip" "--netmask=$hmask" 2>&1 | Out-Host
    }
    if (-not (Power-Off $gw)) { return 1 }
    & $vbm modifyvm $gw --nic4=hostonly "--host-only-adapter4=$hif" --nic-promisc4=allow-all 2>&1 | Out-Host
    if ($LASTEXITCODE -ne 0) { Die "$gw 에 관리망 어댑터를 붙이지 못했다" }
    Ok "$gw 4번 어댑터: $hif ($hip)"
  }
  Step "VM 켜기(headless)"
  foreach ($vm in $VmOrder) {
    $name = $Cfg.vms.$vm.vbox
    if (Is-Running $name) { Ok "$name 켜짐(건너뜀)"; continue }
    & $vbm startvm $name --type headless 2>&1 | Out-Null
    if ($LASTEXITCODE -eq 0) { Ok "$name 켰다" } else { Bad "$name 을 켜지 못했다" }
  }
  Say "VM 이 다 켜지면(1~2분) doctor 로 다시 확인한다"
  if ($script:Problems -gt 0) { return 1 }
  return 0
}

function Cmd-Build {
  if ((Test-Path -LiteralPath (Join-Path $Bundles "gw\SHA256SUMS")) -and -not $Force) {
    Say "묶음이 이미 있다: $Bundles (다시 만들려면 build -Force)"
    return 0
  }
  Need-Docker
  $t0 = Get-Date
  if (-not (Test-Path -LiteralPath (Join-Path $Root "frontend\dist\admin\index.html"))) {
    Step "화면 자산(frontend\dist) 만들기(node 컨테이너. PC 의 node_modules 는 건드리지 않는다)"
    & docker run --rm -v "${Root}\frontend:/src" -v /src/node_modules -w /src node:22-slim sh -c "npm ci --no-audit --no-fund && npm run build" 2>&1 | Select-Object -Last 5 | ForEach-Object { Write-Host "  $_" }
    if ($LASTEXITCODE -ne 0) { Die "화면 자산을 만들지 못했다" }
  }
  Step "이미지 만들기(PC Docker)"
  $builds = @(@("n2sf-lab:local", "Dockerfile", "runtime"), @("n2sf-terminal:local", "Dockerfile", "terminal"), @("n2sf-relay-test:local", "Dockerfile", "relay-test"))
  if ($Model -ne "mock") { $builds += ,@("n2sf-node:local", "Dockerfile.node", "") }
  foreach ($b in $builds) {
    $a = @("build", "-q", "-t", $b[0], "-f", (Join-Path $Root $b[1]))
    if ($b[2]) { $a += @("--target", $b[2]) }
    $a += $Root
    $id = & docker @a 2>&1
    if ($LASTEXITCODE -ne 0) { $id | Select-Object -Last 15 | ForEach-Object { Write-Host "  $_" }; Die "이미지를 만들지 못했다: $($b[0])" }
    Ok "$($b[0])"
  }
  if ($Model -ne "mock") {
    Step "모델 가중치(고정 리비전, 해시 확인)"
    $ws = (Get-ToolOutput @("lab.tools.vm_bundle", "weights")) -join "" | ConvertFrom-Json
    # GPT-2(기준선)와 distilgpt2(R01 바꿔치기)는 공개 저장소라 토큰 없이 받는다. Gemma 3 는 약관 동의 계정의 토큰이 있어야 한다
    $names = @("gpt2", "distilgpt2")
    if ($Model -eq "gemma3" -or $ws.gemma3.present) { $names += "gemma3" }
    foreach ($name in $names) {
      $dir = $ws.$name.folder; if (-not $dir) { $dir = $name }
      if ($ws.$name.ok) { Ok "$name 해시 일치"; continue }
      $a = @("run", "--rm", "-v", "${Root}:/work", "-w", "/work", "-e", "PYTHONIOENCODING=utf-8", "-e", "HF_HUB_OFFLINE=0", "-e", "TRANSFORMERS_OFFLINE=0",
             "-e", "HF_HOME=/tmp/hf")
      if ($name -eq "gemma3") {
        # 토큰은 이미지 층·묶음·로그에 남기지 않는다: 환경 변수 이름만 넘기거나(값은 docker 가 이 창의 환경에서 읽는다) 파일을 읽기 전용으로 붙인다
        $tk = Find-HfToken
        if (-not $tk) {
          Warn "Gemma 3 를 받지 못했다: Hugging Face 토큰이 없다. 모델 페이지(huggingface.co/google/gemma-3-270m-it)에서 약관에 동의하고 Read 토큰을 %USERPROFILE%\.cache\huggingface\token 에 저장하세요(node 는 모의 모델로 물러난다. 다른 모델 묶음은 그대로 만든다)"
          continue
        }
        if ($tk -eq "env") { $a += @("-e", "HF_TOKEN") } else { $a += @("-v", "${tk}:/run/secrets/hf_token:ro", "-e", "HF_TOKEN_PATH=/run/secrets/hf_token") }
        Say "  $name 받기(인터넷 필요, 고정 리비전, 약 540MB. 토큰: 있음)"
      } else { Say "  $name 받기(인터넷 필요, 고정 리비전)" }
      $a += @("n2sf-node:local", "python", "-m", "backend.node.serving.fetch", $name, "--out", "lab/models/hf/$dir")
      & docker @a 2>&1 | Select-Object -Last 3 | ForEach-Object { Write-Host "  $(Hide-Token ([string]$_))" }
      $code = $LASTEXITCODE
      if ($code -eq 0) { Ok "$name 받음(해시 일치)" }
      elseif ($name -eq "gemma3") { Warn "Gemma 3 를 받지 못했다(위 안내. 401·403 이면 약관 동의와 Read 토큰을 확인. node 는 모의 모델로 물러난다)" }
      elseif ($name -eq "gpt2") { Warn "gpt2 를 받지 못했다(node 는 모의 모델로 물러나고 status 에 보인다)" }
      else { Warn "distilgpt2 를 받지 못했다(R01 바꿔치기 모델이 없다)" }
    }
  }
  Step "이미지 저장(docker save, VM 마다 필요한 것만)"
  $work = Join-Path $Dist "work\images"
  New-Item -ItemType Directory -Force -Path $work | Out-Null
  $imgs = (Get-ToolOutput @("lab.tools.vm_bundle", "images", "--model", $Model)) -join "" | ConvertFrom-Json
  foreach ($role in @("gw", "term", "relay", "node")) {
    $out = Join-Path $work "$role.tar"
    $list = @($imgs.$role)
    & docker save -o $out @list 2>&1 | Out-Host
    if ($LASTEXITCODE -ne 0) { Die "docker save 실패: $($list -join ', ')" }
    Ok "${role}: $($list -join ', ') ($([math]::Round((Get-Item -LiteralPath $out).Length / 1MB))MB)"
  }
  Step "묶음 만들기(provision → VM 별 상태 나누기 → 묶음·sha256)"
  $rev = ""
  try {
    $rev = "$(& git -C $Root rev-parse --short HEAD 2>$null)"
    if (@(& git -C $Root status --porcelain 2>$null).Count -gt 0) { $rev = "$rev-dirty" }
  } catch { }
  $rc = Invoke-Tool @("lab.tools.vm_bundle", "build", "--dist", (To-Posix $Dist), "--model", $Model, "--rev", "$rev", "--force")
  if ($rc -ne 0) { Die "묶음 만들기 실패" }
  Say "build 끝: $([int]((Get-Date) - $t0).TotalSeconds)초. 다음: push"
  return 0
}

function Cmd-Push {
  if (-not (Test-Path -LiteralPath (Join-Path $Bundles "gw\SHA256SUMS"))) { Die "묶음이 없다: $Bundles (build 를 먼저 한다)" 3 }
  $targets = $VmOrder
  if ($Rest.Count -gt 0) { $targets = $Rest }
  $fail = 0
  $upload = "n2sf-bundle.$([Guid]::NewGuid().ToString('N'))"
  New-Item -ItemType Directory -Force -Path $RunDir | Out-Null
  # 1) 복사는 VM 마다 동시에 시작한다(node 묶음이 가장 크다). 2) 설치는 순서대로(sudo 비밀번호를 이 창에서 받는다)
  Step "묶음 복사 시작(VM 마다 동시에)"
  $copies = @{}
  foreach ($vm in $targets) {
    $role = $Cfg.vms.$vm.role
    $src = Join-Path $Bundles $role
    $rc = Invoke-Vm $vm "umask 077 && mkdir -- $upload"
    if ($rc -ne 0) { Bad "$vm 에 접속하지 못했다"; continue }
    $files = @(Get-ChildItem -LiteralPath $src -File | ForEach-Object { $_.FullName })
    $mb = [math]::Round(((Get-ChildItem -LiteralPath $src -File | Measure-Object -Property Length -Sum).Sum) / 1MB)
    $err = Join-Path $RunDir "push-$vm-$upload.err"
    $copies[$vm] = @{ p = (Start-Copy $vm $files "$upload/" $err); err = $err }
    Say "  $vm ← 묶음 $role (${mb}MB)"
  }
  foreach ($vm in $targets) {
    $role = $Cfg.vms.$vm.role
    Step "$vm 설치(묶음 $role)"
    if (-not $copies.ContainsKey($vm)) { $fail++; continue }
    $t0 = Get-Date
    $c = $copies[$vm]
    $c.p.WaitForExit()
    $msg = ""; if (Test-Path -LiteralPath $c.err) { $msg = ((Get-Content -LiteralPath $c.err -Encoding UTF8) -join " / ").Trim(); Remove-Item -LiteralPath $c.err -Force }
    if ($c.p.ExitCode -ne 0) {
      Bad "$vm 복사 실패(종료 코드 $($c.p.ExitCode)) $msg (열쇠에 암호가 있으면 ssh-agent 에 넣는다)"
      [void](Invoke-Vm $vm "rm -rf -- $upload")
      $fail++
      continue
    }
    $remote = "bash $upload/install-bundle.sh $role"
    $addr = Get-Opt $Cfg.vms.$vm "term_addr" ""
    if ($addr) { $remote += " --term-addr $addr" }
    $extra = Get-Opt $Cfg.vms.$vm "compose_extra" ""
    if ($extra) { $remote += " --compose-extra $extra" }
    $rc = Invoke-VmTty $vm $remote
    if ((Invoke-Vm $vm "rm -rf -- $upload") -ne 0) { Warn "$vm 에 전송 폴더가 남았다: ~/$upload" }
    if ($rc -ne 0) { Bad "$vm 설치 실패(종료 코드 $rc)"; $fail++; continue }
    Ok "$vm 설치 끝($([int]((Get-Date) - $t0).TotalSeconds)초)"
  }
  if ($fail -gt 0) { Say "push: 실패 $fail 대(미완 설치 또는 잠금이면 가이드 3-3 에 따라 먼저 recover, 그 뒤 push <VM>)"; return 1 }
  Say "push 끝. 다음: up"
  return 0
}

function Cmd-Recover {
  if ($Rest.Count -ne 1 -or $Rest[0] -notin $VmOrder) { Die "사용: recover <gw|relay|node|term1|term2> [-Unlock]" 2 }
  # 복사 실패나 예전 묶음의 잔재가 있어도 PC 에 있는 복구 코드를 사용한다.
  $scriptPath = Join-Path $Root "deploy\vm\common\install-bundle.sh"
  $encoded = [Convert]::ToBase64String([IO.File]::ReadAllBytes($scriptPath))
  $remote = "base64 -di | bash -s -- --recover"
  if ($Unlock) { $remote += " --unlock" }
  return (Invoke-Vm $Rest[0] $remote $encoded)
}

function Cmd-Backups {
  $remote = 'find -P ~ -maxdepth 1 -type d \( -name ''n2sf-lab.old-*'' -o -name ''n2sf-lab.previous'' -o -name ''n2sf-lab.replacing'' -o -name ''n2sf-lab.failed-*'' -o -name ''n2sf-audit-archive'' \) -exec sudo du -shl -- {} +'
  $failed = 0
  foreach ($vm in $VmOrder) {
    Step "$vm 보관 폴더 크기(폴더가 없으면 출력 없음)"
    if ((Invoke-VmTty $vm $remote) -ne 0) { $failed = 1 }
  }
  return $failed
}

function Cmd-Up {
  $fail = 0
  foreach ($vm in $VmOrder) {
    Step "$vm 켜기"
    $t0 = Get-Date
    $rc = Invoke-Vm $vm "$VmSh up"
    if ($rc -ne 0) { Bad "$vm 이 건강해지지 않았다(logs $vm 로 본다)"; $fail++ } else { Ok "$vm 건강($([int]((Get-Date) - $t0).TotalSeconds)초)" }
  }
  if ($fail -gt 0) { return 1 }
  Say "up 끝. 다음: check"
  return 0
}

function Cmd-Down {
  $order = @($VmOrder); [array]::Reverse($order)
  $fail = 0
  foreach ($vm in $order) {
    Step "$vm 끄기"
    $rc = Invoke-Vm $vm "$VmSh down"
    if ($rc -ne 0) { Bad "$vm 서비스를 끄지 못했다(종료 코드 $rc. VM 이 꺼져 있거나 SSH 가 안 되면 그대로 두어도 된다)"; $fail++ } else { Ok "$vm 서비스 꺼짐" }
  }
  if ($fail -gt 0) { return 1 }
  Say "down 끝: 다섯 VM 의 서비스를 껐다(VM 은 켜져 있다). 다시 켜기: up"
  return 0
}

function Cmd-Status {
  $bad = 0
  foreach ($vm in $VmOrder) {
    Step "$vm"
    $rc = Invoke-Vm $vm "$VmSh status"
    if ($rc -ne 0) { $bad++ }
  }
  Step "관리망·단말 화면"
  $r = Invoke-Api "GET" "/healthz"
  if ($r.status -eq 200) { Ok "control $ControlUrl 정책 $($r.data.policy_version)" } else { Bad "control $ControlUrl 에 닿지 않는다"; $bad++ }
  if (Test-Port $UiPort) { Ok "단말 화면 전달 열림: http://127.0.0.1:$UiPort/" } else { Say "  단말 화면 전달: 닫힘(ui 로 연다)" }
  if ($bad -gt 0) { return 1 }
  return 0
}

function Cmd-Logs {
  if ($Rest.Count -lt 1) { Die "사용: logs <gw|term1|term2|relay|node> [서비스] [-Tail N]" 2 }
  $svc = ""; if ($Rest.Count -gt 1) { $svc = $Rest[1] }
  return (Invoke-Vm $Rest[0] "$VmSh logs '$svc' $Tail")
}

function Check-Probe([string]$vm, [string]$svc, $targets) {
  # $targets: 주소 → @(이름, 닿아야 하면 $true). 그 VM 의 서비스 컨테이너에서 probe.py 로 시도한다
  $out = @(Get-VmOutput $vm "$VmSh probe @$svc $(@($targets.Keys) -join ' ')")
  foreach ($k in $targets.Keys) {
    $line = $out | Where-Object { $_ -match ('^' + [regex]::Escape($k) + '\s') } | Select-Object -First 1
    $want = $targets[$k][1]
    if (-not $line) { Bad "$($targets[$k][0]) ($k): 결과 없음 $(($out | Select-Object -First 1))"; continue }
    $reach = $line -match '닿음'
    $got = "막힘"; if ($reach) { $got = "닿음" }
    $exp = "막힘"; if ($want) { $exp = "닿음" }
    if ($reach -eq $want) { Ok "$($targets[$k][0]) ($k): $got(기대대로)" } else { Bad "$($targets[$k][0]) ($k): $got(기대: $exp)" }
  }
}

function Cmd-Check {
  Step "VM 서비스 건강"
  foreach ($vm in $VmOrder) {
    $rc = Invoke-Vm $vm "$VmSh health" -Quiet
    if ($rc -eq 0) { Ok "$vm 서비스 모두 건강" } else { Bad "$vm 에 건강하지 않은 서비스가 있다(status 로 본다)" }
  }
  Step "PC → control(관리망)"
  $r = Invoke-Api "GET" "/healthz"
  if ($r.status -eq 200) { Ok "$ControlUrl/healthz 정책 $($r.data.policy_version)" } else { Bad "$ControlUrl 에 닿지 않는다($($r.text))" }
  Step "term1 → core 단말 수신·에이전트 수신, 격리 빠른 확인(term1 의 단말 컨테이너에서)"
  Check-Probe "term1" "terminal" ([ordered]@{ "10.10.1.10:8088" = @("게이트웨이 core 단말 수신(단말 인증서)", $true);
    "10.10.1.12:8089" = @("업무망 에이전트 수신(단말 상태 보고)", $true); "10.20.1.10" = @("게이트웨이 송신부", $false);
    "10.20.1.20" = @("릴레이 A", $false); "10.20.1.21" = @("릴레이 B", $false); "10.30.1.30" = @("외부 AI 노드", $false); "192.168.60.10:8087" = @("관리망 control", $false);
    "10.10.1.22" = @("term2 직접 연결(단말 간 차단, E04)", $false) })
  Step "term2 → core 단말 수신·에이전트 수신, 단말 간 차단(term2 의 단말 컨테이너에서)"
  Check-Probe "term2" "terminal" ([ordered]@{ "10.10.1.10:8088" = @("게이트웨이 core 단말 수신(단말 인증서)", $true);
    "10.10.1.12:8089" = @("업무망 에이전트 수신(단말 상태 보고)", $true); "10.10.1.21" = @("term1 직접 연결(단말 간 차단, E04)", $false) })
  Step "VM 사이 경로(게이트웨이 송신부 → 릴레이 A·B → 외부 AI 노드)"
  Check-Probe "gw" "gateway_egress" ([ordered]@{ "10.20.1.20:8082" = @("gw 송신부 → 릴레이 A", $true); "10.20.1.21:8082" = @("gw 송신부 → 릴레이 B", $true) })
  Check-Probe "relay" "relay" ([ordered]@{ "10.30.1.30:8083" = @("릴레이 A → 외부 AI 노드", $true) })
  Check-Probe "relay" "relay_b" ([ordered]@{ "10.30.1.30:8083" = @("릴레이 B → 외부 AI 노드", $true) })
  Say ""
  if ($script:Problems -eq 0) { Say "check: 정상"; return 0 }
  Say "check: 문제 $($script:Problems)건"
  return 1
}

function Save-RunArchive([string]$script, [int]$pass, [int]$fail) {
  # 회차 기록(FR-TST-09): VM 시각 비교, 이미지 ID, 정책 판, 자료 해시, 가상화 방식을 run 폴더 archive 에 남긴다. 실패해도 결과는 그대로
  try {
    $dir = Join-Path $RunDir "archive"
    if (-not ([IO.Path]::GetFullPath($dir)).StartsWith($Root, [StringComparison]::OrdinalIgnoreCase)) { Warn "회차 기록은 run_dir 이 저장소 안일 때만 남긴다"; return }
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $clk = New-Object System.Collections.ArrayList
    foreach ($vm in $VmOrder) {
      $asked = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0
      $o = @(Get-VmOutput $vm "$VmSh clock")
      $back = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0
      $v = ($o | Where-Object { $_ -match '^\d+(\.\d+)?$' } | Select-Object -First 1)
      if ($script:LastRc -eq 0 -and $v) {
        $mid = ($asked + $back) / 2
        [void]$clk.Add(("{0} {1} {2}" -f $vm, $v, $mid.ToString([Globalization.CultureInfo]::InvariantCulture)))
      }
    }
    $clkFile = Join-Path $dir "clocks.txt"
    [IO.File]::WriteAllLines($clkFile, [string[]]$clk, $Utf8)
    $img = @{}
    foreach ($ref in @("n2sf-lab:local", "n2sf-terminal:local", "n2sf-relay-test:local", "n2sf-node:local")) {
      $id = (& docker image inspect --format "{{.Id}}" $ref 2>$null | Select-Object -First 1)
      if ($LASTEXITCODE -eq 0 -and $id) { $img[$ref] = "$id" }
    }
    $imgFile = Join-Path $dir "images.json"
    [IO.File]::WriteAllText($imgFile, ($img | ConvertTo-Json -Compress), $Utf8)
    $rc = Invoke-Tool @("lab.tools.run_archive", "record", "--script", $script, "--mode", $Kind, "--pass", "$pass", "--fail", "$fail",
      "--virt", $Kind, "--clocks", (To-Posix $clkFile), "--images-json", (To-Posix $imgFile), "--state", (To-Posix $PcState), "--out", (To-Posix $dir))
    if ($rc -ne 0) { Warn "회차 기록을 남기지 못했다(결과에는 영향 없음)" } else { Say "VM 시각 비교 $($clk.Count)대 기록(run 폴더 archive)" }
  } catch { Warn "회차 기록을 남기지 못했다: $($_.Exception.Message)" }
}
function Cmd-Regress {
  Need-Docker; Need-PcState
  if (-not (Need-LabOnly "regress")) { return 3 }  # 정책 판 단계가 시험용 자동 2인 승인이라 시작 전에 멈춘다(W4 A-H2)
  $plan = (Get-ToolOutput @("lab.tools.vm_bundle", "regress-plan")) -join "" | ConvertFrom-Json
  $tok = @(Get-ToolOutput @("lab.tools.vm_bundle", "token-env", "--pc-state", (To-Posix $PcState), "--ttl", "1800"))
  if ($script:LastRc -ne 0 -or $tok.Count -lt 2) { Die "토큰 발급 실패" 3 }
  $rows = New-Object System.Collections.ArrayList
  $t0 = Get-Date
  function Do-Step($s) {
    if ($s.PSObject.Properties.Name -contains "policy") {
      $rc = Send-Policy @($s.policy)
      if ($rc -ne 0) { Bad "정책 판 바꾸기 실패: $(@($s.policy) -join ',')" }
      return
    }
    $sub = @($s.sub)
    if ($sub[0] -eq "ctl") { Invoke-Vm $s.vm "$VmSh $($sub -join ' ')" -Quiet | Out-Null; return }
    if ($sub[0] -eq "bypass") {
      $rc = Invoke-Vm $s.vm "$VmSh bypass" -Quiet
      [void]$rows.Add(@($s.row, ($rc -eq 0)))
      return
    }
    $ids = @($sub[1..($sub.Count - 1)] | Where-Object { $_ -notlike "--*" })
    $out = @(Get-VmOutput $s.vm "$VmSh $($sub -join ' ')" $tok)
    $rc = $script:LastRc
    if ($ids.Count -eq 1) { [void]$rows.Add(@($ids[0], ($rc -eq 0))); return }
    foreach ($id in $ids) {
      $line = $out | Where-Object { $_ -match ('^\s*' + $id + '\s+(일치|불일치)') } | Select-Object -First 1
      [void]$rows.Add(@($id, ($null -ne $line -and $line -match '\s일치')))
    }
  }
  Say "22건 회귀(scripts/suite.sh 와 같은 순서. 정책 판은 PC 에서 서명해 gw 로 보낸다)"
  try { foreach ($s in $plan.steps) { Do-Step $s } }
  finally { foreach ($s in $plan.finally) { Do-Step $s } }
  $tok = $null
  $pass = 0; $fail = 0
  Say "시나리오  결과"
  foreach ($r in $rows) { if ($r[1]) { $pass++; Say "$($r[0])  일치" } else { $fail++; Say "$($r[0])  불일치" } }
  Say "합계: $pass 일치, $fail 불일치"
  Say "($([int]((Get-Date) - $t0).TotalSeconds)초)"
  Save-RunArchive "regress" $pass $fail
  if ($fail -eq 0 -and $pass -eq [int]$plan.expect) { return 0 }
  return 1
}

function Cmd-Token {
  Need-Docker; Need-PcState
  $h = $TokenHours; if ($Hours -gt 0) { $h = $Hours }
  $ttl = $h * 3600
  Step "단말 화면 토큰(사용자·실험자, ${h}시간) → term1"
  $out = @(Get-ToolOutput @("lab.tools.vm_bundle", "token", "--pc-state", (To-Posix $PcState), "--kinds", "user,experimenter", "--ttl", "$ttl"))
  if ($script:LastRc -ne 0 -or $out.Count -lt 1) { Die "토큰 발급 실패" 3 }
  $rc = Invoke-Vm "term1" "$VmSh token-put" @($out[-1])
  $out = $null
  if ($rc -ne 0) { Warn "term1 에 단말 화면 토큰을 넣지 못했다(단말 화면이 없는 배포이거나 push 전)" }
  Step "관리자 토큰(A=작성자, B=승인자, ${h}시간) → 관리 PC 파일"
  $rc = Invoke-Tool @("lab.tools.vm_bundle", "admin-tokens", "--pc-state", (To-Posix $PcState), "--ttl", "$ttl")
  if ($rc -ne 0) { Die "관리자 토큰 발급 실패" 3 }
  $fa = Join-Path $PcState "tokens\admin-a.txt"; $fb = Join-Path $PcState "tokens\admin-b.txt"
  try { Restrict-File $fa; Restrict-File $fb }
  catch {
    Remove-Item -LiteralPath $fa, $fb -Force -ErrorAction SilentlyContinue
    Bad "관리자 토큰 파일 권한을 제한하지 못했다"
    return 1
  }
  Say "  파일: $fa , $fb (현재 사용자만 읽기. 값은 화면에 찍지 않는다)"
  if ($Clip) {
    if (-not $Interactive) { Warn "-Clip 은 대화형 창에서만 쓴다(건너뜀)"; return 0 }
    Set-Clipboard -Value ((Get-Content -LiteralPath $fa -Raw).Trim())
    Read-Host "관리자 A 토큰을 클립보드에 넣었다. 관제 화면(관리자 A 창)의 토큰 칸에 붙여 넣은 뒤 Enter" | Out-Null
    Set-Clipboard -Value ((Get-Content -LiteralPath $fb -Raw).Trim())
    Read-Host "관리자 B 토큰을 클립보드에 넣었다. 관리자 B 창에 붙여 넣은 뒤 Enter" | Out-Null
    Add-Type -AssemblyName System.Windows.Forms
    [System.Windows.Forms.Clipboard]::Clear()
    Say "  클립보드를 비웠다"
  } else { Say "  관리자 토큰을 클립보드로 넣으려면: token -Clip (하나 넣고 Enter 뒤 다음 것)" }
  return 0
}

function Cmd-Ui {
  New-Item -ItemType Directory -Force -Path $RunDir | Out-Null
  $pidFile = Join-Path $RunDir "ui-$UiPort.pid"
  if ($Stop) {
    if (Test-Path -LiteralPath $pidFile) {
      $id = [int]((Get-Content -LiteralPath $pidFile -Raw).Trim())
      $p = Get-Process -Id $id -ErrorAction SilentlyContinue
      if ($p -and $p.ProcessName -eq "ssh") { Stop-Process -Id $id -Force; Ok "단말 화면 전달을 닫았다(프로세스 $id)" } else { Say "전달 프로세스가 이미 없다" }
      Remove-Item -LiteralPath $pidFile -Force
    } else { Say "열어 둔 전달이 없다" }
    for ($i = 0; $i -lt 10 -and (Test-Port $UiPort); $i++) { Start-Sleep -Milliseconds 300 }
    if (Test-Port $UiPort) { Warn "127.0.0.1:$UiPort 에 아직 무언가 듣고 있다(이 도구가 연 것이 아니다)"; return 1 }
    return 0
  }
  if (Test-Port $UiPort) {
    if (Test-Path -LiteralPath $pidFile) { Say "이미 열려 있다: http://127.0.0.1:$UiPort/" } else { Die "127.0.0.1:$UiPort 를 다른 프로그램이 쓰고 있다(설정의 ui_port 를 바꾼다)" 3 }
  } else {
    $rc = Invoke-Vm "term1" "$VmSh ui-check"
    if ($rc -ne 0) { Die "term1 의 단말 화면 소켓을 열 수 없다(status, logs term1 terminal_ui 로 본다)" 3 }
    $a = (Ssh-Opts "term1") + @("-N", "-o", "ExitOnForwardFailure=yes", "-L", "127.0.0.1:${UiPort}:$UiSocket", "$User@$SshHost")
    $style = "Minimized"; if ($Hidden) { $style = "Hidden" }
    $p = Start-Process -FilePath $Ssh -ArgumentList (Join-Args $a) -WindowStyle $style -PassThru
    Set-Content -LiteralPath $pidFile -Value $p.Id -Encoding ASCII
    $up = $false
    for ($i = 0; $i -lt 30; $i++) { Start-Sleep -Milliseconds 500; if (Test-Port $UiPort) { $up = $true; break }; if ($p.HasExited) { break } }
    if (-not $up) {
      Remove-Item -LiteralPath $pidFile -Force -ErrorAction SilentlyContinue
      if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
      Die "전달을 열지 못했다(term1 SSH 와 sshd 의 유닉스 소켓 전달 허용을 본다)"
    }
    Ok "단말 화면 전달: 127.0.0.1:$UiPort → term1:$UiSocket (ui -Stop 으로 끈다)"
  }
  $h = Invoke-Api "GET" "/api/info" "" $null "http://127.0.0.1:$UiPort"
  if ($h.status -eq 200) { Ok "단말 화면 응답(토큰 상태: $($h.data.token.state))" } else { Warn "단말 화면이 아직 응답하지 않는다($($h.status))" }
  if (-not $NoBrowser) {
    Start-Process "http://127.0.0.1:$UiPort/"
    Start-Process "$ControlUrl/ui/pathctl/#/live"
    Say "  브라우저: 단말 화면 http://127.0.0.1:$UiPort/ , 관제 실시간 $ControlUrl/ui/pathctl/#/live"
  }
  return 0
}

function Cmd-Attack {
  if ($Rest.Count -lt 1) { Die "사용: attack <$(@($Attacks.Keys) -join '|')|off|status>" 2 }
  $what = $Rest[0].ToUpper()
  if ($what -eq "STATUS") {
    foreach ($t in @("relay", "node")) {
      $out = @(Get-VmOutput $t "$VmSh ctl $t state")
      try { $st = ($out -join "`n") | ConvertFrom-Json } catch { Bad "$t 상태를 읽지 못했다"; continue }
      $name = "평상"
      foreach ($k in $Attacks.Keys) { if ($Attacks[$k][0] -eq $t -and $Attacks[$k][1] -eq $st.mode) { $name = "$k $($Attacks[$k][2])" } }
      $extra = ""
      foreach ($p in $st.PSObject.Properties) { if ($p.Name -match 'uncert') { $extra = ", 확인서 없는 요청 처리(경로 ②) $($p.Value)" } }
      Say "  $t 모드: $($st.mode) ($name)$extra"
    }
    return 0
  }
  if ($what -eq "OFF") {
    $a = Set-Mode "relay" "normal"; $b = Set-Mode "node" "normal"
    Invoke-Vm "relay" "$VmSh ctl relay_b mode normal" -Quiet | Out-Null
    Say "공격 훅을 모두 껐다(relay·relay_b·node normal)"
    if ($a -ne 0 -or $b -ne 0) { return 1 }
    return 0
  }
  if (-not $Attacks.Contains($what)) { Die "모르는 공격: $what ($(@($Attacks.Keys) -join ', '), off, status)" 2 }
  $x = $Attacks[$what]
  $other = "relay"; if ($x[0] -eq "relay") { $other = "node" }
  Set-Mode $other "normal" -Quiet | Out-Null
  $rc = Set-Mode $x[0] $x[1]
  if ($rc -ne 0) { Die "$($x[0]) 의 훅을 바꾸지 못했다" }
  Say "공격 $what 켜짐: $($x[2]) ($($x[0]) 컨테이너의 lab.tools.ctl, 훅 $($x[1]))"
  Say "  다음 요청의 기대 결과: $($x[3])"
  Say "  끄기: attack off"
  return 0
}

function Show-Sdpn {
  # 관리망 control 의 SDPN 관제 요약(값은 영문·숫자만 찍는다)
  $r = Invoke-Api "GET" "/sdpn/api/snapshot?since=999999999"
  if ($r.status -ne 200 -or $null -eq $r.data) { Bad "SDPN 관제 API 에 닿지 않는다: $ControlUrl/sdpn/api/snapshot ($($r.status) $($r.text))"; return 1 }
  $d = $r.data
  if (-not $d.enabled) { Warn "SDPN: 꺼짐(gw core). 켜기: sdpn on"; return 0 }
  $k = $d.kpis
  Say "  SDPN 요약: 요청 $($k.total) · 외부 $($k.ext) · 내부 $($k.int) · Restrict $($k.restrict) · 차단 $($k.block) · 격리 $($k.quarantine) · 응답 위협 $($k.threat)"
  foreach ($t in @($d.terminals)) {
    if ($null -eq $t) { continue }
    $q = ""; if ($t.quarantined) { $q = " · 격리 중" }
    Say ("  단말 {0}: 신뢰도 {1:N2}{2}" -f $t.terminal, [double]$t.trust, $q)
  }
  $last = @($d.decisions) | Where-Object { $null -ne $_ } | Select-Object -Last 1
  if ($null -ne $last) { Say "  마지막 결정: $($last.action) · $(@($last.codes) -join ' ') · 목적지 $($last.route)" }
  return 0
}

function Cmd-Sdpn {
  # SDPN 하이브리드 배정(N2SF 등급 + 단말 신뢰도 → 외부·내부·Restrict·격리) 시연·확인. 화면: open sdpn
  $sub = ""; if ($Rest.Count -ge 1) { $sub = $Rest[0].ToLower() }
  switch ($sub) {
    { @("on", "off", "state") -contains $_ } { return (Invoke-Vm "gw" "$VmSh sdpn $sub") }
    "status" { return (Show-Sdpn) }
    "reset" {
      # control 의 /sdpn/api/gov 는 OIDC 관리자 JWT(n2sf-admin)를 검증한다(토큰 없이 보내면 401). 초기화는 한 관리자 조치라 관리자 B 토큰 하나로 한다
      Need-Docker; Need-PcState
      $t = Get-Tokens "admin" 300
      $r = Invoke-Api "POST" "/sdpn/api/gov" $t.admin @{ action = "reset" }
      $t = $null
      if ($r.status -ne 200) { Bad "SDPN 초기화 실패($($r.status) $($r.text))"; return 1 }
      Ok "SDPN 시연 상태를 초기화했다(단말 신뢰도·격리·SDPN 외부 보류. 경로 감시의 자동 정지는 재개 화면으로)"
      return 0
    }
    "ask" {
      $ids = @("O", "S", "INJ", "INJ2", "Q")
      if ($Rest.Count -lt 2 -or $ids -notcontains $Rest[1].ToUpper()) { Die "사용: sdpn ask <$($ids -join '|')> [term1|term2]" 2 }
      $vm = "term1"; if ($Rest.Count -ge 3) { $vm = $Rest[2].ToLower() }
      if (@("term1", "term2") -notcontains $vm) { Die "단말 VM 은 term1 또는 term2" 2 }
      Need-Docker; Need-PcState
      # 사용자 토큰의 단말 결속(n2sf_tid)은 그 단말 인증서 신원과 같아야 한다(term2 = TERM-LAB-002. 다르면 core 가 B-AUT)
      $tok = @(Get-ToolOutput @("lab.tools.vm_bundle", "token-env", "--pc-state", (To-Posix $PcState), "--ttl", "600", "--terminal-id", $TermIds[$vm]))
      if ($script:LastRc -ne 0 -or $tok.Count -lt 2) { Die "토큰 발급 실패" 3 }
      Say "$vm 에서 질문 $($Rest[1].ToUpper())"
      $rc = Invoke-Vm $vm "$VmSh sdpn-ask $($Rest[1].ToUpper())" $tok
      $tok = $null
      Show-Sdpn | Out-Null
      return $rc
    }
    default { Die "사용: sdpn <on|off|state|status|reset|ask <O|S|INJ|INJ2|Q> [term1|term2]>" 2 }
  }
}

function Cmd-Send {
  # 화면 없이 term1 의 단말 컨테이너에서 시험 요청 한 건(lab.terminal.attack send). 기대 판정과 같으면 종료 코드 0
  $ids = @("R01", "R02", "R03", "R04", "C06", "C07", "APV", "OK", "NET")
  if ($Rest.Count -lt 1 -or $ids -notcontains $Rest[0].ToUpper()) { Die "사용: send <$($ids -join '|')> (OK=정상 요청 PASS 기대, APV=정지된 목적지로 정상 요청 BLOCK 기대, NET=주 릴레이가 멈춘 동안 T-NET 기대)" 2 }
  Need-Docker; Need-PcState
  $tok = @(Get-ToolOutput @("lab.tools.vm_bundle", "token-env", "--pc-state", (To-Posix $PcState), "--ttl", "600"))
  if ($script:LastRc -ne 0 -or $tok.Count -lt 2) { Die "토큰 발급 실패" 3 }
  $rc = Invoke-Vm "term1" "$VmSh attack-send $($Rest[0].ToUpper())" $tok
  $tok = $null
  if ($rc -eq 0) { Ok "send $($Rest[0].ToUpper()): 기대한 판정" } else { Bad "send $($Rest[0].ToUpper()): 기대와 다른 판정(종료 코드 $rc)" }
  return $rc
}

function Cmd-Observe {
  if ($Rest.Count -lt 1 -or @("relay", "relay_b", "node") -notcontains $Rest[0]) { Die "사용: observe <relay|relay_b|node> [clear]" 2 }
  $vm = $Rest[0]; if ($vm -eq "relay_b") { $vm = "relay" }  # 릴레이 B 도 relay VM 에 있다
  if ($Rest.Count -gt 1 -and $Rest[1] -eq "clear") {
    $rc = Invoke-Vm $vm "$VmSh ctl $($Rest[0]) clear"
    return $rc
  }
  $out = @(Get-VmOutput $vm "$VmSh observe $($Rest[0]) 20")
  $rc = $script:LastRc
  foreach ($l in $out) { if ($l -notlike "N2SF-OBSERVE *") { Say "  $l" } }
  return $rc
}

function Cmd-Path2 {
  if ($Rest.Count -lt 1 -or @("on", "off") -notcontains $Rest[0]) { Die "사용: path2 <on|off>" 2 }
  Need-Docker
  if (-not (Need-LabOnly "path2 $($Rest[0])")) { return 3 }  # off 는 node 를 먼저 바꾸므로 바꾸기 전에 멈춘다(W4 A-H2)
  if ($Rest[0] -eq "on") {
    Step "경로 ② 실험 켜기: 정책 ohttp_only(PC 서명 → gw), node 확인서 없는 요청 처리 on"
    $rc = Send-Policy @("ohttp_only"); if ($rc -ne 0) { Die "정책을 보내지 못했다" }
    $rc = Invoke-Vm "node" "$VmSh ctl node uncertified on"; if ($rc -ne 0) { Die "node 를 바꾸지 못했다" }
    Say "끄기: path2 off (실험이 끝나면 꼭 끈다)"
    return 0
  }
  Step "경로 ② 실험 끄기: node 확인서 없는 요청 처리 off, 기본 정책(PC 서명 → gw)"
  $a = Invoke-Vm "node" "$VmSh ctl node uncertified off"
  $b = Send-Policy @()
  if ($a -ne 0 -or $b -ne 0) { return 1 }
  return 0
}

function Cmd-Relay {
  # 릴레이 A·B(FR-LAB-08·FR-PTH-08, GOV-POL-03). 주 릴레이를 바꾸는 것은 여는 방향이라 경로 관제는 제안만 만들고, 바꾸려면
  # 관리자 A 가 그 제안을 control 초안으로 불러오고 관리자 B 가 승인한 뒤 PC 가 승인서 확인·서명해 gw 로 보낸다(자동 전환 없음)
  $usage = "사용: relay <status|stop|start|switch> [a|b]  (stop·start: relay VM 의 그 릴레이 멈춤(drop)·되돌림, switch: PC05 전환 제안 → 2인 승인 → PC 서명)"
  if ($Rest.Count -lt 1 -or @("status", "stop", "start", "switch") -notcontains $Rest[0].ToLower()) { Die $usage 2 }
  $what = $Rest[0].ToLower()
  $which = "a"; if ($Rest.Count -gt 1) { $which = $Rest[1].ToLower() }
  if (@("a", "b") -notcontains $which) { Die $usage 2 }
  $svc = "relay"; if ($which -eq "b") { $svc = "relay_b" }
  $rid = "relay-$which"
  if ($what -eq "stop" -or $what -eq "start") {
    $mode = "drop"; if ($what -eq "start") { $mode = "normal" }
    $rc = Invoke-Vm "relay" "$VmSh ctl $svc mode $mode"
    if ($rc -ne 0) { Bad "릴레이 $($which.ToUpper())($svc) 를 바꾸지 못했다"; return $rc }
    if ($mode -eq "drop") { Ok "릴레이 $($which.ToUpper()) 멈춤(drop). 주 릴레이면 다음 요청은 T-NET(예비로 스스로 바꾸지 않는다)" }
    else { Ok "릴레이 $($which.ToUpper()) 되돌림(normal)" }
    return 0
  }
  Need-Docker
  if ($what -eq "status") {
    $t = Get-Tokens "admin" 300
    $flow = Invoke-Api "GET" "/admin/pathmon/flow" $t.admin
    $acts = Invoke-Api "GET" "/admin/pathmon/actions" $t.admin
    $t = $null
    if ($flow.status -ne 200 -or $acts.status -ne 200) { Bad "control 에서 경로 관제를 읽지 못했다: $($flow.status) $($acts.status)"; return 3 }
    Say "운영 중 정책 $($flow.data.policy_version): 주 릴레이 $($flow.data.primary_relay)"
    foreach ($r in $flow.data.relays) {
      $w = $r.window
      Say ("  {0} 역할 {1} 운영 주체 {2} PC05 {3} (최근 {4}초 표본 {5}, 오류 {6}, p95 {7}ms, 비캡슐 {8})" -f $r.relay_id, $r.role, $r.operator, $r.pc05, $w.window_s, $w.samples, $w.errors, $w.p95_ms, $w.unencapsulated)
    }
    $props = @($acts.data.proposals | Where-Object { $_.kind -eq "switch_relay" })
    if ($props.Count -eq 0) { Say "  릴레이 전환 제안: 없음" }
    foreach ($p in $props) {
      $state = "대기"; if ($p.applied) { $state = "반영됨($($p.applied_in))" }
      Say "  전환 제안 #$($p.proposal_id) $($p.rule_id): $($p.detail.from_relay) → $($p.detail.to_relay)(운영 주체 $($p.detail.to_operator)) $state"
    }
    return 0
  }
  # switch: 경로 관제의 전환 제안(대기) → control 초안(관리자 A) → 승인(관리자 B) → PC 확인·서명 → gw
  if (-not (Need-LabOnly "relay switch")) { return 3 }
  $t = Get-Tokens "admin-author,admin" 600
  $ta = $t.'admin-author'; $tb = $t.admin
  $t = $null
  $acts = Invoke-Api "GET" "/admin/pathmon/actions" $tb
  if ($acts.status -ne 200) { Bad "control 에서 경로 관제 제안을 읽지 못했다: $($acts.status)"; return 3 }
  $props = @($acts.data.proposals | Where-Object { $_.kind -eq "switch_relay" -and -not $_.applied -and $_.detail.to_relay -eq $rid })
  if ($props.Count -eq 0) { Bad "$rid 로 바꾸자는 PC05 전환 제안이 없다(주 릴레이 이상이 먼저 관제에 잡혀야 한다. relay status)"; return 3 }
  $propId = [int](@($props | Sort-Object { [int]$_.proposal_id })[-1].proposal_id)
  Step "PC05 전환 제안 #$propId → 정책 초안(관리자 A)"
  $r = Invoke-Api "POST" "/admin/policy/drafts" $ta @{ from_proposal = $propId; reason = "PC05 릴레이 전환(n2sf.ps1 relay switch)" }
  $ta = $null
  if ($r.status -ne 201) { Bad "control 이 전환 초안을 받지 않았다: $($r.status) $($r.text)"; return 3 }
  $id = "$($r.data.draft.draft_id)"
  Say "  정책 초안 ${id}: $($r.data.draft.policy_version)"
  $r = Invoke-Api "POST" "/admin/policy/drafts/$id/approve" $tb
  $tb = $null
  if ($r.status -ne 200) { Bad "정책 초안 $id 승인 실패: $($r.status) $($r.text)"; return 3 }
  Say "  정책 초안 ${id}: 관리자 A 작성 → 관리자 B 승인(작성자와 다른 계정)"
  $rc = Send-ApprovedPolicy $id "self_approved_test"
  if ($rc -ne 0) { return $rc }
  Ok "주 릴레이 $rid 판을 서명해 gw 로 보냈다(다음 요청부터 $rid 경유)"
  return 0
}

function Cmd-PolicyDraft {
  # 관리자 A 로 초안만(승인 대기). 관리자 B 가 관리 대시보드(정책 → 초안)에서 차이를 보고 승인한 뒤 policy-sign 으로 서명·배포한다
  Need-Docker
  Step "정책 초안 만들기(관리자 A): 기본 판 + $(@($Rest) -join ',')"
  $id = Submit-PolicyDraft @($Rest)
  if (-not $id) { return 3 }
  Ok "정책 초안 $id 을 만들었다(승인 대기). 관리자 B 가 대시보드에서 승인한 뒤: policy-sign $id"
  return 0
}

function Cmd-PolicySign {
  # 대시보드(관리 화면 정책)에서 관리자 A 가 만들고 관리자 B 가 승인한 초안을 PC 에서 확인·서명해 gw 로 보낸다
  if ($Rest.Count -lt 1) { Die "사용: policy-sign <초안 번호, 예: D0003>" 2 }
  Need-Docker
  Step "정책 초안 $($Rest[0]) 확인·서명(PC) → gw"
  $rc = Send-ApprovedPolicy $Rest[0]
  if ($rc -ne 0) { return $rc }
  Ok "정책 초안 $($Rest[0]) 을 서명해 gw 로 보냈다(control 정책 화면에서 '배포됨' 확인)"
  return 0
}

function Cmd-Resume {
  Need-Docker
  if (-not (Need-LabOnly "resume")) { return 3 }
  $dest = "ext-ai"; if ($Rest.Count -gt 0) { $dest = $Rest[0] }
  $t = Get-Tokens "admin-author,admin" 900
  $ta = $t.'admin-author'; $tb = $t.admin
  $t = $null
  $st = Get-DestStatus $tb $dest
  if ($null -eq $st) { Die "control 에서 목적지 상태를 읽지 못했다($ControlUrl)" 3 }
  Say "목적지 $dest 상태: $($st.status) (정책 $($st.policy))"
  if ($st.status -ne "suspended") { Say "정지 상태가 아니다. 할 일 없음"; return 0 }
  $r = Invoke-Api "POST" "/v1/destinations/$dest/resume" $ta @{ reason = "시연 재개(n2sf.ps1 resume)" }
  if ($r.status -ne 202) { Die "관리자 A 재개 요청 실패: $($r.status) $($r.text)" }
  $id = $r.data.proposal_id
  Ok "관리자 A 재개 요청: 요청 번호 $id"
  $r = Invoke-Api "POST" "/v1/approvals/$id/approve" $tb
  if ($r.status -ne 200) { Die "관리자 B 승인 실패: $($r.status) $($r.text)" }
  Ok "관리자 B 승인(작성자와 다른 계정)"
  for ($i = 0; $i -lt 20; $i++) {
    $st = Get-DestStatus $tb $dest
    if ($null -ne $st -and $st.status -ne "suspended") { break }
    Start-Sleep -Milliseconds 500
  }
  Say "목적지 $dest 상태: $($st.status)"
  if ($st.status -eq "suspended") { return 1 }
  return 0
}

function Cmd-Wait {
  # 목적지 상태가 바뀔 때까지(최대 60초) control 에서 읽는다. 예: wait suspended (R01 뒤 자동 정지 확인)
  if ($Rest.Count -lt 1 -or @("suspended", "active") -notcontains $Rest[0]) { Die "사용: wait <suspended|active> [목적지]" 2 }
  Need-Docker
  $want = $Rest[0]
  $dest = "ext-ai"; if ($Rest.Count -gt 1) { $dest = $Rest[1] }
  $t = Get-Tokens "admin" 300
  $st = $null
  for ($i = 0; $i -lt 60; $i++) {
    $st = Get-DestStatus $t.admin $dest
    if ($null -ne $st -and $st.status -eq $want) { break }
    Start-Sleep -Seconds 1
  }
  $t = $null
  if ($null -eq $st) { Die "control 에서 목적지 상태를 읽지 못했다($ControlUrl)" 3 }
  Say "목적지 $dest 상태: $($st.status) (정책 $($st.policy))"
  if ($st.status -eq $want) { return 0 }
  return 1
}

function Cmd-Reset {
  Need-Docker
  if (-not (Need-LabOnly "reset")) { return 3 }  # 기본 정책 되돌리기가 시험용 자동 2인 승인이라 아무것도 바꾸기 전에 멈춘다(W4 A-H2)
  Step "공격 끄기(릴레이 A·B, node)"
  Set-Mode "relay" "normal" | Out-Null; Set-Mode "node" "normal" | Out-Null
  Invoke-Vm "relay" "$VmSh ctl relay_b mode normal" -Quiet | Out-Null
  Step "경로 ② 끄기, 기본 정책(주 릴레이 relay-a)"
  Invoke-Vm "node" "$VmSh ctl node uncertified off" | Out-Null
  Send-Policy @() | Out-Null
  Step "정지 상태 확인"
  $t = Get-Tokens "admin" 300
  $st = Get-DestStatus $t.admin "ext-ai"
  $t = $null
  if ($null -eq $st) { Warn "control 에 닿지 않아 정지 상태를 보지 못했다" }
  elseif ($st.status -eq "suspended") { Warn "목적지 ext-ai 가 정지 상태다. 정지 해제는 두 관리자 절차로만 한다: 관제 화면(관리자 A 요청 → 관리자 B 승인) 또는 resume" }
  else { Ok "목적지 ext-ai: $($st.status)" }
  return 0
}

function Show-ModelState {
  $node = @(Get-VmOutput "node" "$VmSh model status")
  $node | ForEach-Object { Say "  $_" }
  $line = @(Get-VmOutput "gw" "$VmSh status") | Where-Object { $_ -match '운영 중 정책' } | Select-Object -First 1
  if ($line) { Say "  gw $($line.Trim())" } else { Warn "gw 의 운영 중 정책을 읽지 못했다" }
  foreach ($value in $node) {
    if ($value -match '^\s*모델: (\S+) [0-9a-f]{12} ') { return $Matches[1] }
  }
  return ""
}

function Cmd-HfToken {
  # Gemma 3(게이트 저장소)를 받을 Hugging Face Read 토큰. 값은 화면·기록에 찍지 않는다
  #   status: 어디 있는지만 / save: 클립보드의 토큰을 %USERPROFILE%\.cache\huggingface\token 에 / check: 받을 수 있는지 HTTP 상태만
  $what = "status"; if ($Rest.Count -gt 0) { $what = $Rest[0].ToLower() }
  $file = Join-Path $env:USERPROFILE ".cache\huggingface\token"
  $shown = "%USERPROFILE%\.cache\huggingface\token"
  $page = "huggingface.co/google/gemma-3-270m-it"
  Say "토큰과 Gemma 3 가중치 묶음은 팀 밖으로 넘기지 않는다."
  if ($what -eq "status") {
    $tk = Find-HfToken
    if ($tk -eq "env") { Ok "Hugging Face 토큰: 있음(환경 변수 HF_TOKEN. 값은 읽지 않는다)"; return 0 }
    if ($tk) { Ok "Hugging Face 토큰: 있음($shown. 값은 읽지 않는다)"; return 0 }
    Warn "Hugging Face 토큰: 없음. 모델 페이지($page)에서 약관에 동의하고 Read 토큰을 만든 뒤 hf-token save"
    return 1
  }
  if ($what -eq "save") {
    # 블록을 붙여 넣으면 클립보드가 블록으로 바뀌므로, 이 명령이 기다렸다가 토큰을 클립보드에서 읽는다
    Add-Type -AssemblyName System.Windows.Forms
    Read-Host "브라우저의 토큰 화면에서 Copy 를 누른 뒤 이 창을 누르고 Enter(토큰을 이 창에 붙여 넣지 않는다)" | Out-Null
    $t = ([System.Windows.Forms.Clipboard]::GetText() + "").Trim()
    $looks = $t -match '^hf_[A-Za-z0-9]{20,}$'
    if (-not $looks) { $t = $null }
    if (-not $looks) { Bad "클립보드에 hf_ 로 시작하는 토큰이 없다. 토큰 화면에서 Copy 를 다시 누른 뒤 hf-token save"; return 1 }
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $file) | Out-Null
    try {
      if (-not (Test-Path -LiteralPath $file)) {
        [System.IO.File]::Open($file, [System.IO.FileMode]::CreateNew).Dispose()
      }
      Restrict-File $file
      [System.IO.File]::WriteAllText($file, $t)
    } catch {
      Bad "토큰 파일의 권한을 제한하거나 저장하지 못했다"
      return 1
    } finally {
      $t = $null
      [System.Windows.Forms.Clipboard]::Clear()
    }
    Ok "토큰을 $shown 에 저장했다(값은 찍지 않는다). 클립보드를 비웠다. 다음: hf-token check"
    return 0
  }
  if ($what -eq "check") {
    $tk = Find-HfToken
    if (-not $tk) { Bad "Hugging Face 토큰이 없다. 모델 페이지($page)에서 약관에 동의하고 Read 토큰을 저장하세요(hf-token save)"; return 1 }
    if ($tk -eq "env") { $t = "$env:HF_TOKEN".Trim() } else { $t = ([System.IO.File]::ReadAllText($tk)).Trim() }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    # 내려받기와 같은 주소에 HEAD 한 번(토큰은 이 요청의 Authorization 머리에만 쓴다)
    $req = [System.Net.HttpWebRequest]::Create("https://$page/resolve/main/config.json")
    $req.Method = "HEAD"; $req.Timeout = 20000
    $req.Headers.Add("Authorization", "Bearer $t")
    $t = $null
    $code = 0
    try { $resp = $req.GetResponse(); $code = [int]$resp.StatusCode; $resp.Close() }
    catch [System.Net.WebException] {
      if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
      else { Bad "huggingface.co 에 닿지 않는다(인터넷 연결 확인: $($_.Exception.Status))"; return 1 }
    }
    if ($code -eq 200) { Ok "Gemma 3 를 받을 수 있다(HTTP 200, 토큰: 있음). 다음: build"; return 0 }
    if ($code -eq 401) { Bad "Hugging Face 가 토큰을 받지 않았다(HTTP 401: 토큰이 틀렸거나 만료·삭제됨). 모델 페이지($page)에서 약관에 동의하고 Read 토큰을 저장하세요(hf-token save)"; return 1 }
    if ($code -eq 403) { Bad "이 계정은 아직 이 모델을 받을 수 없다(HTTP 403: 약관 미동의 또는 승인 대기). 모델 페이지($page)에서 약관에 동의하고 Read 토큰을 저장하세요"; return 1 }
    Bad "확인 실패(HTTP $code)"
    return 1
  }
  Die "사용: hf-token <status|save|check>" 2
}
function Cmd-Model {
  # node 모델 보기·시간 재기·바꾸기. 바꾸기는 열쇠·이미지를 그대로 두고(build -Force 없이) 정책 기본 판과 node 의 .env 만 바꾼다.
  # 순서는 언제나 '지금 모델과 새 모델이 둘 다 승인된 상태'를 거친다:
  #   gpt2·gemma3 로는 정책 먼저(두 공개 모델 해시를 함께 승인) → node → 정책(새 모델만), mock 으로는 node 먼저 → 정책.
  # 판정 의미는 같다. 승인 목록에 없는 모델(R01 바꿔치기)은 어느 쪽이든 D-DRF 다
  $what = "status"; if ($Rest.Count -gt 0) { $what = $Rest[0].ToLower() }
  if (@("status", "test", "gpt2", "gemma3", "both", "mock") -notcontains $what) { Die "사용: model <status|test|gpt2|gemma3|both|mock>" 2 }
  if ($what -eq "status") { Show-ModelState | Out-Null; return 0 }
  if ($what -eq "test") {
    # 문서 유무별 단말 요청의 왕복 시간을 PC 에서 잰다. SSH·컨테이너 실행 시간도 포함한다.
    Need-Docker; Need-PcState
    $modelId = Show-ModelState
    $limits = @{ "mock-llm-1" = 10; "gpt2" = 15; "gemma-3-270m-it" = 18 }
    if (-not $limits.ContainsKey($modelId)) { Bad "현재 모델을 확인하지 못했다. model status 로 확인한다"; return 1 }
    $limit = $limits[$modelId]
    $tok = @(Get-ToolOutput @("lab.tools.vm_bundle", "token-env", "--pc-state", (To-Posix $PcState), "--ttl", "600"))
    if ($script:LastRc -ne 0 -or $tok.Count -lt 2) { Die "토큰 발급 실패" 3 }
    $times = @(); $bad = 0
    $requests = [ordered]@{ "short" = "문서 없는 짧은 질문"; "doc" = "문서 첨부 요청" }
    for ($i = 1; $i -le 3; $i++) {
      foreach ($kind in $requests.Keys) {
        $timer = [System.Diagnostics.Stopwatch]::StartNew()
        $null = Get-VmOutput "term1" "$VmSh model-test $kind" $tok
        $sec = [math]::Round($timer.Elapsed.TotalSeconds, 1)
        $times += $sec
        $label = $requests[$kind]
        if ($script:LastRc -eq 0) { Say "  $label ${i}: PASS  ${sec}초" }
        else { $bad++; Say "  $label ${i}: 기대와 다름  ${sec}초" }
      }
    }
    $tok = $null
    $max = ($times | Measure-Object -Maximum).Maximum
    Say "가장 느린 응답: ${max}초 (단말 시간 제한 20초, $modelId 시연 기준 ${limit}초 미만)"
    if ($bad -gt 0) { Bad "정상 요청 $bad 건이 PASS 가 아니었다(시간 초과일 수 있다). model mock 으로 바꾸고 다시 model test"; return 1 }
    if ($max -ge $limit) { Warn "시연 기준 ${limit}초 이상 걸렸다. model mock 으로 바꾸고 다시 model test"; return 1 }
    Ok "${limit}초 미만: 지금 모델로 시연해도 된다"
    return 0
  }
  if ($what -in @("gemma3", "both")) { Say "Gemma 3 가중치 묶음은 팀 밖으로 넘기지 않는다." }
  Need-Docker; Need-PcState
  if (-not (Need-LabOnly "model $what")) { return 3 }  # mock 은 node 를 먼저 바꾸므로 바꾸기 전에 멈춘다(W4 A-H2)
  if ($what -eq "both") {
    $rc = Invoke-Vm "term1" "$VmSh terminal-models both --check"
    if ($rc -ne 0) { Die "term1의 업무 단말 화면과 배포 버전을 확인하세요." 3 }
  }
  $rc = Invoke-Vm "node" "$VmSh model $what --check"
  if ($rc -ne 0) { Die "node 모델을 $what 로 바꿀 수 없다(위 안내)" 3 }
  $label = @{ "gpt2" = "GPT-2 124M"; "gemma3" = "Gemma 3 270M-it"; "both" = "GPT-2 및 Gemma 3"; "mock" = "모의 모델" }[$what]
  if ($what -ne "mock") {
    Step "1/3 정책: GPT-2·Gemma 3 해시를 함께 승인 모델에 두고 PC 에서 서명 → gw(바꾸는 동안 지금 모델도 승인)"
    $rc = Send-Policy @() "gpt2,gemma3"; if ($rc -ne 0) { Die "정책을 보내지 못했다(node 는 그대로다)" }
    Step "2/3 node 를 $label 로 다시 띄운다(1~2분. Gemma 3 는 읽는 데 더 걸린다)"
    $rc = Invoke-Vm "node" "$VmSh model $what"
    if ($rc -ne 0) {
      Warn "정책이 두 모델 승인 상태다. model status 로 확인하고 model $what 을 다시 실행한다"
      Die "node 를 바꾸지 못했다(logs node 로 본다)"
    }
    if ($what -eq "both") {
      Step "3/3 두 모델의 승인을 유지하고 업무 단말에서 모델 선택을 켭니다."
    } else {
      Step "3/3 정책: 승인 모델을 $label 만 남겨 PC 에서 서명 → gw"
      $rc = Send-Policy @() $what
      if ($rc -ne 0) { Warn "정책이 두 모델 승인 상태로 남았을 수 있다. model status 로 확인하고 model $what 을 다시 실행한다" }
    }
  } else {
    Step "1/2 node 를 모의 모델로 다시 띄운다(모의 모델은 원래 승인 목록에 있다)"
    $rc = Invoke-Vm "node" "$VmSh model mock"
    if ($rc -ne 0) { Die "node 를 바꾸지 못했다(logs node 로 확인한 뒤 model mock 을 다시 실행한다)" }
    Step "2/2 정책: 승인 모델을 원래 목록(모의 모델)으로 PC 에서 서명 → gw"
    $rc = Send-Policy @() "mock"
  }
  if ($rc -ne 0) { Die "모델 바꾸기 실패(model status 로 확인한 뒤 model $what 을 다시 실행한다)" }
  $choice = if ($what -eq "both") { "both" } else { "single" }
  # 업무 단말 UI는 term1에만 배포된다. term2는 단말 에이전트만 실행한다.
  $rc = Invoke-Vm "term1" "$VmSh terminal-models $choice"
  if ($rc -ne 0) { Die "term1 모델 목록을 갱신하지 못했습니다. 연결 상태를 확인한 후 model $what 을 다시 실행하세요." }
  Step "확인"
  Show-ModelState | Out-Null
  Say "현재 모델은 $label 입니다. 업무 단말에 다시 로그인한 후 외부 AI로 질문을 보내세요."
  return 0
}

function Cmd-Open {
  # 시연 화면을 기본 브라우저의 새 탭으로 연다(주소는 설정의 control_url·ui_port 에서. 실제 VM 과 리허설 모의가 같은 명령)
  $pages = [ordered]@{ "term" = "http://127.0.0.1:$UiPort/"; "live" = "$ControlUrl/ui/pathctl/#/live"; "flow" = "$ControlUrl/ui/pathctl/#/flow";
                       "risk" = "$ControlUrl/ui/pathctl/#/risk"; "conditions" = "$ControlUrl/ui/pathctl/#/conditions";
                       "admin" = "$ControlUrl/ui/admin/#/verdicts"; "policy" = "$ControlUrl/ui/admin/#/policy";
                       "terminals" = "$ControlUrl/ui/admin/#/terminals"; "dp-audit" = "$ControlUrl/ui/admin/#/dp-audit"; "sdpn" = "$ControlUrl/sdpn/" }
  if ($Rest.Count -lt 1 -or -not $pages.Contains($Rest[0].ToLower())) { Die "사용: open <$(@($pages.Keys) -join '|')>" 2 }
  $u = $pages[$Rest[0].ToLower()]
  if ($NoBrowser) { Say "주소: $u"; return 0 }
  Start-Process $u
  Say "브라우저에서 열었다: $u"
  return 0
}

function Cmd-Clip {
  # token 이 쓴 관리자 토큰 파일을 클립보드에 넣는다(값은 화면·기록에 찍지 않는다). 브라우저 창마다 하나씩 붙여 넣고 끝나면 clear
  if ($Rest.Count -lt 1 -or @("a", "b", "user", "experimenter", "clear") -notcontains $Rest[0].ToLower()) { Die "사용: clip <A|B|user|experimenter|clear>" 2 }
  $x = $Rest[0].ToUpper()
  Add-Type -AssemblyName System.Windows.Forms
  if ($x -eq "CLEAR") { [System.Windows.Forms.Clipboard]::Clear(); Ok "클립보드를 비웠다"; return 0 }
  if ($x -eq "USER" -or $x -eq "EXPERIMENTER") {
    # 업무 단말 화면 로그인 비밀번호(build 가 pc-state\login\terminal.env 에 둔다). term VM 에는 원문이 없다
    $f = Join-Path $PcState "login\terminal.env"
    if (-not (Test-Path -LiteralPath $f)) { Die "단말 화면 계정 파일이 없다: $f (build 를 다시 한다)" 3 }
    $account = "lab-user"; $envName = "N2SF_KC_PW_LAB_USER"
    if ($x -eq "EXPERIMENTER") { $account = "lab-experimenter"; $envName = "N2SF_KC_PW_LAB_EXPERIMENTER" }
    $line = Get-Content -LiteralPath $f -Encoding UTF8 | Where-Object { $_.StartsWith($envName + "=") } | Select-Object -First 1
    if (-not $line) { Die "단말 화면 계정 $account 의 비밀번호가 없다: $f" 3 }
    [System.Windows.Forms.Clipboard]::SetText($line.Substring($envName.Length + 1))
    Ok "업무 단말 화면 계정 $account 비밀번호를 클립보드에 넣었다(값은 찍지 않는다)"
    Say "  단말 화면 로그인 칸: 계정 $account 를 고르고 비밀번호 칸에 Ctrl+V → [로그인]. 로그인했으면: clip clear"
    return 0
  }
  $f = Join-Path $PcState "tokens\admin-$($x.ToLower()).txt"
  if (-not (Test-Path -LiteralPath $f)) { Die "관리자 토큰 파일이 없다: $f (token 을 먼저 한다)" 3 }
  [System.Windows.Forms.Clipboard]::SetText((Get-Content -LiteralPath $f -Raw).Trim())
  $role = "재개 요청을 쓰는 사람"; if ($x -eq "B") { $role = "승인하는 사람(A 와 다른 계정)" }
  Ok "관리자 $x 토큰($role)을 클립보드에 넣었다(값은 찍지 않는다)"
  Say "  관리자 $x 창의 '액세스 토큰(Bearer)' 칸을 누르고 Ctrl+V → [들어가기]. 다 넣었으면: clip clear"
  return 0
}

# ---------------------------------------------------------------- 사후 표본 감사 옮기기(FR-DPA-04, IF-DP-08)
# 발표 PC 의 %USERPROFILE%\dp-xfer(설정 dp_xfer) 아래 두 폴더를 팀 PC 와 매체(USB 등)로 주고받는다.
#   to-teampc\    pull 이 gw outbox 에서 가져온 <표본>.bundle.age + .sha256(age 암호문), ring 이 둔 dp_export.json(공개키)
#   from-teampc\  팀 PC 가 만든 <표본>.result.json + xfer-manifest.sha256, 등록 때 xfer.pub·dp_result_ring.json·dp_registry-*.json
# 묶음은 팀 PC 의 전달 키로만 풀린다. 결과에는 원문이 없다(코드·해시·시간). 비밀 열쇠는 오가지 않는다.
function Xfer-Dir([string]$name) {
  $d = Join-Path $Xfer $name
  if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
  return $d
}
function Get-Sha256([string]$file) { return (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLower() }
function Read-SumLines([string]$file) {
  # sha256sum 형식(<해시>  <이름>, 이름 앞 * 허용) → 이름 → 해시
  $map = [ordered]@{}
  foreach ($line in (Get-Content -LiteralPath $file -Encoding ASCII)) {
    $parts = ($line.Trim() -split '\s+', 2)
    if ($parts.Count -eq 2 -and $parts[0] -match '^[0-9a-fA-F]{64}$') { $map[$parts[1].TrimStart("*")] = $parts[0].ToLower() }
  }
  return $map
}
function Test-PublicOnly([string]$file) {
  # 팀 PC 에서 온 등록 자료에 비밀 열쇠가 섞였는지(age 비밀키, 서명 열쇠 레코드의 private)
  $t = Get-Content -LiteralPath $file -Raw -Encoding UTF8
  return -not ($t -match 'AGE-SECRET-KEY' -or $t -match '"private"\s*:')
}
function Audit-Kit {
  # 팀 PC 꾸러미(deploy/teampc 스크립트 + 저장소 모듈 사본 + SHA256SUMS)를 만들어 dp-xfer\to-teampc\kit 에 둔다. DeepProve·열쇠·모의 증명기는 넣지 않는다
  Need-Docker
  $tmp = Join-Path $RunDir "teampc-kit"
  if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force }
  if (-not (Test-Path -LiteralPath $RunDir)) { New-Item -ItemType Directory -Path $RunDir -Force | Out-Null }
  $rc = Invoke-Tool @("lab.tools.teampc_kit", "build", "--out", (To-Posix $tmp))
  if ($rc -ne 0) { Die "꾸러미를 만들지 못했다" 3 }
  $rc = Invoke-Tool @("lab.tools.teampc_kit", "check", (To-Posix $tmp))
  if ($rc -ne 0) { Die "꾸러미 확인 실패" 3 }
  $dst = Join-Path (Xfer-Dir "to-teampc") "kit"
  if (Test-Path -LiteralPath $dst) { Remove-Item -LiteralPath $dst -Recurse -Force }
  Copy-Item -LiteralPath $tmp -Destination $dst -Recurse -Force
  Remove-Item -LiteralPath $tmp -Recurse -Force
  Ok "팀 PC 꾸러미: $dst (SHA256SUMS 포함)"
  Say "  다음: kit 폴더를 USB 로 팀 PC 의 dp-xfer\to-teampc 에 옮기고, 팀 PC WSL 에서 sha256sum -c SHA256SUMS 뒤 bash dp_install.sh"
  return 0
}
function Audit-Ring {
  $src = Join-Path $PcState "admin\rings\dp_export.json"
  if (-not (Test-Path -LiteralPath $src)) { Die "묶음 서명 공개키 파일이 없다: $src (build 를 먼저 한다)" 3 }
  if (-not (Test-PublicOnly $src)) { Die "공개키 파일이 아니다: $src" 3 }
  $dst = Join-Path (Xfer-Dir "to-teampc") "dp_export.json"
  Copy-Item -LiteralPath $src -Destination $dst -Force
  Ok "묶음 서명 공개키(AUDIT-EXPORT-01, 공개키만)를 두었다: $dst"
  Say "  다음: 이 파일을 USB 로 팀 PC 의 dp-xfer\to-teampc 에 옮기고, 팀 PC 에서 bash dp_keys.sh import-ring <그 파일>"
  return 0
}
function Audit-Register {
  $from = Xfer-Dir "from-teampc"
  $files = @()
  foreach ($n in @("dp_result_ring.json", "xfer.pub")) {
    $f = Join-Path $from $n
    if (-not (Test-Path -LiteralPath $f)) { Die "팀 PC 공개 자료가 없다: $f (팀 PC 에서 dp_keys.sh export 뒤 USB 로 옮긴다)" 3 }
    $files += $f
  }
  $regs = @(Get-ChildItem -LiteralPath $from -Filter "dp_registry-*.json" | ForEach-Object { $_.FullName })
  if ($regs.Count -eq 0) { Warn "등록부 항목(dp_registry-<모델>.json)이 없다: 팀 PC 의 dp_register.sh 를 먼저 하면 표본을 고르기 시작한다" }
  foreach ($f in ($files + $regs)) { if (-not (Test-PublicOnly $f)) { Die "비밀 열쇠로 보이는 내용이 있다: $f (공개 자료만 옮긴다)" 3 } }
  # 등록부(tokenizer hf)의 토크나이저도 함께 보낸다(공개 파일, 고정 해시가 같은 것만). gw core 가 잘린 긴 입력(GPT-2 256 토큰 초과)을
  # 다시 만들어 표본으로 고를 수 있게 한다. build 가 받은 가중치 폴더(lab\models\hf)에서 찾는다
  $toks = @()
  if (-not (Test-Path -LiteralPath $RunDir)) { New-Item -ItemType Directory -Path $RunDir -Force | Out-Null }
  $found = @(Get-ChildItem -LiteralPath (Join-Path $Root "lab\models\hf") -Filter "tokenizer.json" -Recurse -ErrorAction SilentlyContinue |
    ForEach-Object { [pscustomobject]@{ Path = $_.FullName; Sha = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLower() } })
  foreach ($e in (Get-ChildItem -LiteralPath (Join-Path $Root "config\audit\dp_registry") -Filter "*.json")) {
    $d = Get-Content -LiteralPath $e.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($d.tokenizer -ne "hf" -or -not $d.tokenizer_sha256) { continue }
    $hit = @($found | Where-Object { $_.Sha -eq $d.tokenizer_sha256 }) | Select-Object -First 1
    if ($null -eq $hit) { Say "  ($($d.dp_reg_id) 토크나이저가 이 PC 에 없다: 그 모델의 잘린 긴 입력은 표본에서 빠진다. build 가 가중치와 함께 받는다)"; continue }
    $dst = Join-Path $RunDir ("tokenizer-" + $d.dp_reg_id + ".json")
    Copy-Item -LiteralPath $hit.Path -Destination $dst -Force
    $toks += $dst
  }
  Step "팀 PC 등록(결과 서명 공개키, 전달 공개키, 등록부 항목 $($regs.Count)개, 토크나이저 $($toks.Count)개) → gw core"
  $rc = Invoke-Vm "gw" "mkdir -p n2sf-lab/run/dp-xfer/register && chmod 700 n2sf-lab/run/dp-xfer n2sf-lab/run/dp-xfer/register && rm -f n2sf-lab/run/dp-xfer/register/*" -Quiet
  if ($rc -ne 0) { Die "gw 에 등록 폴더를 만들지 못했다(종료 코드 $rc)" 1 }
  $rc = Copy-ToVm "gw" ($files + $regs + $toks) "n2sf-lab/run/dp-xfer/register/"
  foreach ($t in $toks) { Remove-Item -LiteralPath $t -Force -ErrorAction SilentlyContinue }
  if ($rc -ne 0) { Die "gw 로 복사하지 못했다(종료 코드 $rc)" 1 }
  $rc = Invoke-VmTty "gw" "$VmSh audit-register"
  if ($rc -ne 0) { Bad "gw 등록 실패(종료 코드 $rc)"; return 1 }
  Ok "팀 PC 를 gw 에 등록했다(core 다시 띄움). 이제 고른 표본을 팀 PC 앞으로 암호화해 outbox 에 쓴다"
  return 0
}
function Audit-Pull {
  Step "gw outbox → $(Join-Path $Xfer 'to-teampc')"
  $rc = Invoke-Vm "gw" "$VmSh audit-out"
  if ($rc -ne 0) { Die "gw outbox 를 꺼내지 못했다(종료 코드 $rc)" 1 }
  $stage = Join-Path $RunDir "dp-pull"
  if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
  New-Item -ItemType Directory -Path $stage -Force | Out-Null
  $a = @("-q", "-r", "-i", $Key, "-P", (Vm-Port "gw"), "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new",
         "-o", "UserKnownHostsFile=$KnownHosts", "-o", "LogLevel=ERROR")
  if (-not $Interactive) { $a += @("-o", "BatchMode=yes") }
  $a += @("$User@${SshHost}:n2sf-lab/run/dp-xfer/out", $stage)
  & $Scp @a 2>&1 | ForEach-Object { Write-Host "  $_" }
  if ($LASTEXITCODE -ne 0) { Die "gw 에서 묶음을 가져오지 못했다" 1 }
  $dst = Xfer-Dir "to-teampc"
  $ledger = Join-Path $Xfer "pulled.txt"
  $seen = @(); if (Test-Path -LiteralPath $ledger) { $seen = @(Get-Content -LiteralPath $ledger -Encoding ASCII) }
  $new = 0; $old = 0; $bad = 0
  foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $stage "out") -Filter "smp-*.bundle.age" -ErrorAction SilentlyContinue)) {
    $sid = $f.Name.Split(".")[0]
    $sum = $f.FullName + ".sha256"
    if (-not (Test-Path -LiteralPath $sum) -or (Read-SumLines $sum)[$f.Name] -ne (Get-Sha256 $f.FullName)) { Bad "해시 불일치: $($f.Name)"; $bad++; continue }
    if (($seen -contains $sid) -and -not $Force) { $old++; continue }
    Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $dst $f.Name) -Force
    Copy-Item -LiteralPath $sum -Destination (Join-Path $dst ($f.Name + ".sha256")) -Force
    if (-not ($seen -contains $sid)) { Add-Content -LiteralPath $ledger -Value $sid -Encoding ASCII }
    $new++
  }
  Remove-Item -LiteralPath $stage -Recurse -Force
  Ok "새 묶음 ${new}개를 두었다: $dst (이미 가져간 것 ${old}개는 건너뜀, 다시 가져오기: audit pull -Force)"
  if ($new -gt 0) { Say "  다음: to-teampc 폴더의 파일을 USB 로 팀 PC 의 dp-xfer\to-teampc 로 옮기고, 팀 PC 에서 bash dp_round.sh" }
  if ($bad -gt 0) { return 1 }
  return 0
}
function Audit-Push {
  $from = Xfer-Dir "from-teampc"
  $man = Join-Path $from "xfer-manifest.sha256"
  if (-not (Test-Path -LiteralPath $man)) { Die "해시 목록이 없다: $man (팀 PC 의 dp-xfer\from-teampc 를 통째로 USB 로 옮긴다)" 3 }
  $sums = Read-SumLines $man
  $files = @($man); $n = 0
  foreach ($name in $sums.Keys) {
    if ($name -notmatch '^smp-\d{8}-\d{4}\.result\.json$') { Die "해시 목록에 결과가 아닌 이름이 있다: $name" 3 }
    $f = Join-Path $from $name
    if (-not (Test-Path -LiteralPath $f)) { Die "목록의 결과 파일이 없다: $f" 3 }
    if ((Get-Sha256 $f) -ne $sums[$name]) { Die "결과 파일 해시가 목록과 다르다: $name (매체 복사를 다시 한다)" 3 }
    if (-not (Test-PublicOnly $f)) { Die "결과 파일에 비밀 열쇠로 보이는 내용이 있다: $name" 3 }
    $files += $f; $n++
  }
  foreach ($extra in @(Get-ChildItem -LiteralPath $from -Filter "smp-*.result.json" | Where-Object { -not $sums.Contains($_.Name) })) {
    Warn "해시 목록에 없는 결과는 보내지 않는다: $($extra.Name)"
  }
  if ($n -eq 0) { Die "보낼 결과가 없다(해시 목록이 비어 있다)" 3 }
  Step "결과 ${n}개 → gw inbox"
  $rc = Invoke-Vm "gw" "rm -rf n2sf-lab/run/dp-xfer/in && mkdir -p n2sf-lab/run/dp-xfer/in && chmod 700 n2sf-lab/run/dp-xfer n2sf-lab/run/dp-xfer/in" -Quiet
  if ($rc -ne 0) { Die "gw 에 받는 폴더를 만들지 못했다(종료 코드 $rc)" 1 }
  $rc = Copy-ToVm "gw" $files "n2sf-lab/run/dp-xfer/in/"
  if ($rc -ne 0) { Die "gw 로 복사하지 못했다(종료 코드 $rc)" 1 }
  $rc = Invoke-Vm "gw" "$VmSh audit-in"
  if ($rc -ne 0) { Bad "gw inbox 에 넣지 못했다(종료 코드 $rc)"; return 1 }
  $sent = Join-Path $from ("sent\" + (Get-Date -Format "yyyyMMdd-HHmmss"))
  New-Item -ItemType Directory -Path $sent -Force | Out-Null
  foreach ($f in $files) { Move-Item -LiteralPath $f -Destination $sent -Force }
  Ok "결과 ${n}개를 gw inbox 에 넣었다. core 가 30초 안에 서명·해시를 확인해 판정 기록에 붙인다(확인: audit status, 감사 화면)"
  Say "  보낸 파일은 옮겨 두었다: $sent"
  return 0
}
function Cmd-Audit {
  $sub = ""; if ($Rest.Count -ge 1) { $sub = $Rest[0].ToLower() }
  if ($sub -eq "kit") { return (Audit-Kit) }
  if ($sub -eq "ring") { return (Audit-Ring) }
  if ($sub -eq "register") { return (Audit-Register) }
  if ($sub -eq "pull") { return (Audit-Pull) }
  if ($sub -eq "push") { return (Audit-Push) }
  if ($sub -eq "status") {
    Step "gw 감사 묶음·결과 건수"
    $rc = Invoke-Vm "gw" "$VmSh audit-status"
    $local = @(Get-ChildItem -LiteralPath (Xfer-Dir "to-teampc") -Filter "smp-*.bundle.age" -ErrorAction SilentlyContinue).Count
    $back = @(Get-ChildItem -LiteralPath (Xfer-Dir "from-teampc") -Filter "smp-*.result.json" -ErrorAction SilentlyContinue).Count
    Say "  이 PC: to-teampc 묶음 ${local}개(팀 PC 로 옮길 것), from-teampc 결과 ${back}개(push 할 것)"
    return $rc
  }
  if ($sub -eq "force") {
    $v = ""; if ($Rest.Count -ge 2) { $v = $Rest[1].ToLower() }
    if (@("on", "off") -notcontains $v) { Die "사용: audit force <on|off>" 2 }
    if ($v -eq "on") { Warn "표본 강제 모드: 하루 상한 안에서 모든 대상 요청을 고른다. 기준선 수집 뒤 audit force off" }
    return (Invoke-Vm "gw" "$VmSh audit-force $v")
  }
  Die "사용: audit <kit|ring|register|pull|push|status|force on|off> [-Force]" 2
}

# ---------------------------------------------------------------- 영역별 열쇠·메모리·스냅숏(NFR-SEC-11, NFR-ENV-08, NFR-ENV-10)
function Cmd-ZoneCheck {
  Need-Docker
  Step "VM 묶음의 영역별 열쇠 배치(dist\vm-bundles, 값은 보지 않는다)"
  $rc = Invoke-Tool @("lab.tools.vm_bundle", "check", "--dist", (To-Posix $Dist))
  if ($rc -ne 0) { Bad "VM 묶음 검사 실패(위 '위반' 줄)" } else { Ok "VM 묶음: 각 VM 은 자기 열쇠만" }
  if (-not ($Rest -contains "live")) { Say "  켜진 VM 의 상태 폴더까지 보려면: zone-check live"; if ($rc -ne 0) { return 1 }; return 0 }
  Step "켜진 VM 의 상태 폴더 파일 이름(값은 읽지 않는다) ↔ 영역별 열쇠 배치"
  $dir = Join-Path $RunDir "zone-check"
  if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
  New-Item -ItemType Directory -Path $dir -Force | Out-Null
  foreach ($vm in $VmOrder) {
    $lines = Get-VmOutput $vm "$VmSh keys"
    if ($script:LastRc -ne 0) { Bad "$vm 상태 폴더 목록을 읽지 못했다"; continue }
    $role = [string]$Cfg.vms.$vm.role
    [IO.File]::WriteAllLines((Join-Path $dir "$role.txt"), [string[]]$lines, $Utf8)
  }
  $live = Invoke-Tool @("lab.tools.vm_bundle", "zones", "--listing", (To-Posix $dir))
  if ($live -ne 0) { Bad "배포된 VM 열쇠 배치 위반(위 줄)" } else { Ok "배포된 VM: 각 VM 은 자기 열쇠만, 관리 PC 전용·DeepProve 산출물 없음" }
  if ($script:Problems -gt 0) { return 1 }
  return 0
}
function Cmd-Memory {
  Step "VM 별 메모리 실측(NFR-ENV-08). 시작값은 vm-prepare, 조정은 설정 vbox.memory_mb"
  $rows = @("| VM | 시작값(MB) | 측정 | 컨테이너 |", "|---|---|---|---|")
  foreach ($vm in $VmOrder) {
    $out = Get-VmOutput $vm "$VmSh mem"
    if ($script:LastRc -ne 0) { Bad "$vm 메모리를 읽지 못했다"; continue }
    Say "  $vm (시작값 $(Vm-MemoryNeed $vm)MB)"
    $out | ForEach-Object { Say "    $_" }
    $vmLine = ($out | Where-Object { $_ -match 'VM 메모리' } | Select-Object -First 1)
    $ctr = (($out | Where-Object { $_ -notmatch 'VM 메모리' } | ForEach-Object { $_.Trim() }) -join "; ")
    $rows += "| $vm | $(Vm-MemoryNeed $vm) | $(([string]$vmLine).Trim()) | $ctr |"
  }
  if (-not (Test-Path -LiteralPath $RunDir)) { New-Item -ItemType Directory -Path $RunDir -Force | Out-Null }
  $file = Join-Path $RunDir ("memory-" + (Get-Date -Format "yyyyMMdd-HHmmss") + ".md")
  [IO.File]::WriteAllLines($file, [string[]](@("# VM 메모리 실측 $(Get-Date -Format s)", "") + $rows), $Utf8)
  Ok "기록: $file (부하를 준 뒤 다시 재고, 사용 가능 메모리가 시작값의 20% 아래면 설정 vbox.memory_mb 를 올린다)"
  if ($script:Problems -gt 0) { return 1 }
  return 0
}
function Cmd-Snapshot {
  if ($Kind -ne "virtualbox") { Say "snapshot 은 실제 VirtualBox VM 에서만 한다(모의는 건너뜀)"; return 0 }
  $vbm = Get-Opt $Cfg.vbox "manage" "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
  if (-not (Test-Path -LiteralPath $vbm)) { Die "VBoxManage 가 없다: $vbm" 3 }
  $sub = ""; if ($Rest.Count -ge 1) { $sub = $Rest[0].ToLower() }
  $name = "n2sf-" + (Get-Date -Format "yyyyMMdd-HHmm"); if ($Rest.Count -ge 2) { $name = $Rest[1] }
  if ($name -notmatch '^[A-Za-z0-9._-]{1,60}$') { Die "스냅숏 이름은 영문·숫자·. _ - 만(60자 이내): $name" 2 }
  foreach ($vm in $VmOrder) {
    $v = $Cfg.vms.$vm.vbox
    if ($sub -eq "take") { & $vbm snapshot $v take $name --live 2>&1 | Out-Null; if ($LASTEXITCODE -eq 0) { Ok "$v 스냅숏 $name" } else { Bad "$v 스냅숏 실패" } }
    elseif ($sub -eq "list") { Say "  $v"; & $vbm snapshot $v list --machinereadable 2>$null | Where-Object { $_ -match '^SnapshotName' } | ForEach-Object { Say "    $_" } }
    elseif ($sub -eq "restore") {
      if ($Rest.Count -lt 2) { Die "사용: snapshot restore <이름> (VM 을 모두 끈 뒤)" 2 }
      & $vbm snapshot $v restore $name 2>&1 | Out-Null
      if ($LASTEXITCODE -eq 0) { Ok "$v ← $name" } else { Bad "$v 되돌리기 실패(VM 이 켜져 있으면 down 뒤 VirtualBox 에서 끄고 다시)" }
    }
    else { Die "사용: snapshot <take|list|restore> [이름]" 2 }
  }
  if ($sub -eq "take") { Say "  되돌리기: down 뒤 VM 을 끄고 snapshot restore $name, 다시 vm-prepare 로 켠다" }
  if ($script:Problems -gt 0) { return 1 }
  return 0
}

# ---------------------------------------------------------------- 실행
try {
  $code = 0
  switch ($Command.ToLower()) {
    "help" { $code = Cmd-Help }
    "doctor" { $code = Cmd-Doctor }
    "vm-prepare" { $code = Cmd-VmPrepare }
    "build" { $code = Cmd-Build }
    "push" { $code = Cmd-Push }
    "recover" { $code = Cmd-Recover }
    "backups" { $code = Cmd-Backups }
    "up" { $code = Cmd-Up }
    "down" { $code = Cmd-Down }
    "status" { $code = Cmd-Status }
    "logs" { $code = Cmd-Logs }
    "check" { $code = Cmd-Check }
    "regress" { $code = Cmd-Regress }
    "token" { $code = Cmd-Token }
    "ui" { $code = Cmd-Ui }
    "attack" { $code = Cmd-Attack }
    "send" { $code = Cmd-Send }
    "sdpn" { $code = Cmd-Sdpn }
    "observe" { $code = Cmd-Observe }
    "path2" { $code = Cmd-Path2 }
    "relay" { $code = Cmd-Relay }
    "policy-draft" { $code = Cmd-PolicyDraft }
    "policy-sign" { $code = Cmd-PolicySign }
    "terminal" { $code = Cmd-Terminal }
    "terminal-draft" { $code = Cmd-TerminalDraft }
    "terminal-sign" { $code = Cmd-TerminalSign }
    "resume" { $code = Cmd-Resume }
    "wait" { $code = Cmd-Wait }
    "reset" { $code = Cmd-Reset }
    "model" { $code = Cmd-Model }
    "clip" { $code = Cmd-Clip }
    "open" { $code = Cmd-Open }
    "hf-token" { $code = Cmd-HfToken }
    "audit" { $code = Cmd-Audit }
    "zone-check" { $code = Cmd-ZoneCheck }
    "memory" { $code = Cmd-Memory }
    "snapshot" { $code = Cmd-Snapshot }
    default { Write-Host "모르는 명령: $Command"; Cmd-Help | Out-Null; $code = 2 }
  }
} finally {
  Restore-Console
}
exit ([int]($code | Select-Object -Last 1))
