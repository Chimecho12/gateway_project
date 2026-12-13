// N2SF 하이브리드 AI 게이트웨이 관제 데스크톱 앱.
// 실행하면 이 PC 의 환경(Docker, Git Bash, Python, 게이트웨이 코드 폴더)을 점검하고, 갖춰져 있으면 게이트웨이를
// 구동(scripts/hybrid_demo.sh up)한 뒤 관제 대시보드(http://127.0.0.1:8087/sdpn/)를 앱 창으로 연다.
// 앱은 게이트웨이 판정에 관여하지 않는다(점검·구동·창 열기만). 토큰·비밀번호 값은 읽거나 출력하지 않는다.
// '실환경 추적 · 녹화' 탭(live_vm)은 실제 5-VM(VirtualBox) 환경에서 큐시트 단계를 PC 도구(n2sf.ps1)로 실행하고,
// 관리망 control 의 gw core SDPN 관측을 실시간으로 따라가며 모든 관측을 JSONL 로 녹화한다(재생·HTML 내보내기).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod answer_lab;
mod live_vm;
mod test_mode;
mod vm;

use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager, WebviewUrl, WebviewWindowBuilder};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

const COMPOSE_PROJECT: &str = "n2sf-hybrid";
const DASHBOARD_URL: &str = "http://127.0.0.1:8087/sdpn/";
const TERMUI_URL: &str = "http://127.0.0.1:8090/";
const TASKS: [&str; 6] = ["setup", "up", "scenario", "down", "token", "status"];
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

static BUSY: AtomicBool = AtomicBool::new(false);

#[derive(Serialize, Clone)]
struct Check {
    id: &'static str,
    group: &'static str, // env: 설치·설정, stack: 구동 상태
    label: &'static str,
    ok: bool,
    detail: String,
    fix: String,
    action: Option<&'static str>,
}

#[derive(Serialize)]
struct Report {
    repo: Option<String>,
    env_ready: bool,
    engine_ready: bool,
    stack_ready: bool,
    busy: bool,
    checks: Vec<Check>,
}

#[derive(Serialize, Deserialize, Default)]
struct Settings {
    repo: Option<String>,
}

fn quiet(program: &Path) -> Command {
    let mut c = Command::new(program);
    #[cfg(windows)]
    c.creation_flags(CREATE_NO_WINDOW);
    c
}

/// 명령을 돌려 (성공 여부, 출력)을 받는다. 시간이 넘으면 끝낸다.
fn capture(mut cmd: Command, timeout: Duration) -> Option<(bool, String)> {
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().ok()?;
    let mut so = child.stdout.take()?;
    let mut se = child.stderr.take()?;
    let t1 = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = so.read_to_end(&mut v);
        v
    });
    let t2 = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = se.read_to_end(&mut v);
        v
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if start.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(80)),
            Err(_) => break None,
        }
    };
    let mut text = String::from_utf8_lossy(&t1.join().unwrap_or_default()).into_owned();
    text.push_str(&String::from_utf8_lossy(&t2.join().unwrap_or_default()));
    let text = text.trim().to_string();
    match status {
        Some(st) => Some((st.success(), text)),
        None => Some((false, format!("시간 초과({}초)", timeout.as_secs()))),
    }
}

fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .flat_map(|d| ["exe", "cmd", "bat"].map(|e| d.join(format!("{name}.{e}"))))
        .find(|p| p.is_file())
}

fn env_dir(key: &str) -> Option<PathBuf> {
    std::env::var_os(key).map(PathBuf::from)
}

fn find_docker() -> Option<PathBuf> {
    which("docker").or_else(|| {
        let mut c = Vec::new();
        if let Some(p) = env_dir("ProgramFiles") {
            c.push(p.join(r"Docker\Docker\resources\bin\docker.exe"));
        }
        if let Some(p) = env_dir("LOCALAPPDATA") {
            c.push(p.join(r"Programs\DockerDesktop\resources\bin\docker.exe"));
        }
        c.into_iter().find(|p| p.is_file())
    })
}

fn find_docker_desktop() -> Option<PathBuf> {
    let mut c = Vec::new();
    if let Some(p) = env_dir("ProgramFiles") {
        c.push(p.join(r"Docker\Docker\Docker Desktop.exe"));
    }
    if let Some(p) = env_dir("LOCALAPPDATA") {
        c.push(p.join(r"Programs\DockerDesktop\Docker Desktop.exe"));
    }
    c.into_iter().find(|p| p.is_file())
}

/// Git Bash. PATH 의 bash.exe 는 WSL 일 수 있으므로 git 위치와 알려진 설치 위치만 본다.
fn find_bash() -> Option<PathBuf> {
    let mut c = Vec::new();
    if let Some(git) = which("git") {
        for anc in git.ancestors().skip(1).take(3) {
            c.push(anc.join(r"bin\bash.exe"));
        }
    }
    for key in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(p) = env_dir(key) {
            c.push(p.join(r"Git\bin\bash.exe"));
        }
    }
    if let Some(p) = env_dir("LOCALAPPDATA") {
        c.push(p.join(r"Programs\Git\bin\bash.exe"));
    }
    c.into_iter().find(|p| p.is_file())
}

fn is_repo(p: &Path) -> bool {
    p.join("docker-compose.yml").is_file() && p.join("scripts").join("hybrid_demo.sh").is_file()
}

fn settings_path(app: &AppHandle) -> Option<PathBuf> {
    app.path().app_config_dir().ok().map(|d| d.join("settings.json"))
}

fn load_settings(app: &AppHandle) -> Settings {
    settings_path(app)
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// 게이트웨이 코드 폴더: 저장한 경로 → N2SF_REPO → 앱 위치의 상위 폴더 → 흔한 위치.
fn find_repo(app: &AppHandle) -> Option<PathBuf> {
    let mut c: Vec<PathBuf> = Vec::new();
    if let Some(r) = load_settings(app).repo {
        c.push(PathBuf::from(r));
    }
    if let Some(r) = env_dir("N2SF_REPO") {
        c.push(r);
    }
    if let Ok(exe) = std::env::current_exe() {
        c.extend(exe.ancestors().skip(1).take(6).map(Path::to_path_buf));
    }
    // 트랙 B(실제 5-VM) 가이드의 코드 폴더(docs/hybrid_gateway_vm_test_commands.txt 의 $REPO)
    c.push(PathBuf::from(r"C:\n2sf\gateway-hybrid"));
    c.push(PathBuf::from(r"C:\n2sf\gateway_project"));
    if let Some(home) = env_dir("USERPROFILE") {
        for rel in [r"gateway_project", r"Desktop\gateway_project", r"Documents\gateway_project"] {
            c.push(home.join(rel));
        }
    }
    c.into_iter().find(|p| is_repo(p))
}

fn find_python(repo: &Path) -> Option<PathBuf> {
    let venv = repo.join(r".venv\Scripts\python.exe");
    if venv.is_file() {
        return Some(venv);
    }
    which("python").or_else(|| which("py"))
}

fn http_get(port: u16, path: &str) -> Option<(u16, String)> {
    get_from(SocketAddr::from(([127, 0, 0, 1], port)), path)
}

// 호출 주소와 경로는 앱 안에서만 정한다. WebView가 URL을 넘겨서 요청할 수 없다.
fn get_from(addr: SocketAddr, path: &str) -> Option<(u16, String)> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(6))).ok()?;
    write!(s, "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAccept: */*\r\nConnection: close\r\n\r\n").ok()?;
    let mut buf = Vec::new();
    let _ = s.take(4_000_000).read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf).into_owned();
    let code = text.split_whitespace().nth(1)?.parse().ok()?;
    let body = text.split_once("\r\n\r\n").map(|x| x.1.to_string()).unwrap_or_default();
    Some((code, body))
}

fn first_line(s: &str) -> String {
    s.lines().next().unwrap_or("").chars().take(160).collect()
}

fn run_checks(app: &AppHandle) -> Report {
    if vm::active() {
        return vm::check();
    }
    let mut checks = Vec::new();
    let repo = find_repo(app);

    // 1) Docker
    let docker = find_docker();
    checks.push(Check {
        id: "docker",
        group: "env",
        label: "Docker 설치",
        ok: docker.is_some(),
        detail: docker
            .as_ref()
            .and_then(|d| {
                let mut c = quiet(d);
                c.arg("--version");
                capture(c, Duration::from_secs(10))
            })
            .map(|(_, t)| first_line(&t))
            .unwrap_or_else(|| "docker 명령을 찾지 못함".into()),
        fix: "Docker Desktop 을 설치하세요(docker.com → Docker Desktop for Windows). 설치 뒤 이 앱을 다시 여세요.".into(),
        action: None,
    });
    let engine = docker.as_ref().and_then(|d| {
        let mut c = quiet(d);
        c.args(["info", "--format", "{{.ServerVersion}}"]);
        capture(c, Duration::from_secs(20))
    });
    let engine_ok = engine.as_ref().map(|(ok, _)| *ok).unwrap_or(false);
    checks.push(Check {
        id: "engine",
        group: "env",
        label: "Docker 엔진 실행",
        ok: engine_ok,
        detail: match &engine {
            Some((true, v)) => format!("엔진 {v}"),
            Some((false, t)) => format!("꺼져 있음 · {}", first_line(t)),
            None => "확인 못 함".into(),
        },
        fix: "Docker Desktop 을 실행하세요(아래 버튼). 고래 아이콘이 'Engine running' 이 될 때까지 1~2분 걸립니다.".into(),
        action: if find_docker_desktop().is_some() { Some("start_docker") } else { None },
    });
    let compose = docker.as_ref().and_then(|d| {
        let mut c = quiet(d);
        c.args(["compose", "version", "--short"]);
        capture(c, Duration::from_secs(10))
    });
    checks.push(Check {
        id: "compose",
        group: "env",
        label: "Docker Compose v2",
        ok: compose.as_ref().map(|(ok, _)| *ok).unwrap_or(false),
        detail: compose.map(|(_, t)| first_line(&t)).unwrap_or_else(|| "-".into()),
        fix: "Docker Desktop 최신판에 포함되어 있습니다. Docker Desktop 을 업데이트하세요.".into(),
        action: None,
    });

    // 2) 코드 폴더·Git Bash·Python·화면 빌드
    checks.push(Check {
        id: "repo",
        group: "env",
        label: "게이트웨이 코드 폴더",
        ok: repo.is_some(),
        detail: repo.as_ref().map(|r| r.display().to_string()).unwrap_or_else(|| "찾지 못함".into()),
        fix: "게이트웨이 저장소(docker-compose.yml 과 scripts\\hybrid_demo.sh 가 있는 폴더) 경로를 아래 칸에 넣고 저장하세요.".into(),
        action: Some("choose_repo"),
    });
    let bash = find_bash();
    checks.push(Check {
        id: "bash",
        group: "env",
        label: "Git Bash",
        ok: bash.is_some(),
        detail: bash.as_ref().map(|b| b.display().to_string()).unwrap_or_else(|| "찾지 못함".into()),
        fix: "Git for Windows 를 설치하세요(git-scm.com). 설치 옵션은 기본값 그대로 두면 됩니다.".into(),
        action: None,
    });
    let py = repo.as_ref().and_then(|r| find_python(r).map(|p| (r.clone(), p)));
    let py_check = py.as_ref().and_then(|(r, p)| {
        let mut c = quiet(p);
        c.args(["-c", "import sys, lab.tools.provision; print(sys.version.split()[0])"]).current_dir(r);
        capture(c, Duration::from_secs(30))
    });
    let venv_exists = repo.as_ref().map(|r| r.join(r".venv\Scripts\python.exe").is_file()).unwrap_or(false);
    checks.push(Check {
        id: "python",
        group: "env",
        label: "Python 환경(패키지)",
        ok: py_check.as_ref().map(|(ok, _)| *ok).unwrap_or(false),
        detail: match (&py, &py_check) {
            (_, Some((true, v))) => format!("Python {v}{}", if venv_exists { " · .venv" } else { "" }),
            (Some(_), Some((false, t))) => format!("패키지 없음 · {}", first_line(t.lines().last().unwrap_or(""))),
            _ => "Python 을 찾지 못함".into(),
        },
        fix: "Python 3.12 를 설치(python.org, 'Add python.exe to PATH' 체크)한 뒤 아래 '환경 준비' 를 누르세요(가상환경 .venv 와 패키지 설치).".into(),
        action: Some("setup"),
    });
    let ui_built = repo.as_ref().map(|r| r.join(r"frontend\dist\termui\index.html").is_file()).unwrap_or(false);
    let npm = which("npm");
    checks.push(Check {
        id: "ui",
        group: "env",
        label: "업무 단말 화면 빌드",
        ok: ui_built,
        detail: if ui_built {
            "frontend\\dist\\termui 있음".into()
        } else if npm.is_some() {
            "아직 빌드 안 됨(npm 있음 → '환경 준비' 에서 빌드)".into()
        } else {
            "빌드 안 됨, npm 없음".into()
        },
        fix: "Node.js LTS(nodejs.org)를 설치한 뒤 '환경 준비' 를 누르세요.".into(),
        action: Some("setup"),
    });

    // 3) 구동 상태
    let mut stack_ok = false;
    let mut stack_detail = "Docker 엔진이 꺼져 있음".to_string();
    if let (Some(d), true) = (&docker, engine_ok) {
        let mut c = quiet(d);
        c.args([
            "ps",
            "-a",
            "--filter",
            &format!("label=com.docker.compose.project={COMPOSE_PROJECT}"),
            "--format",
            "{{.Names}}|{{.State}}|{{.Status}}",
        ]);
        if let Some((true, out)) = capture(c, Duration::from_secs(20)) {
            let rows: Vec<&str> = out.lines().filter(|l| !l.trim().is_empty()).collect();
            let running = rows.iter().filter(|r| r.split('|').nth(1) == Some("running")).count();
            let healthy = rows.iter().filter(|r| r.contains("(healthy)")).count();
            let bad: Vec<String> = rows
                .iter()
                .filter(|r| r.contains("unhealthy") || r.split('|').nth(1).map(|s| s != "running").unwrap_or(true))
                .map(|r| r.split('|').next().unwrap_or("").trim_start_matches("n2sf-hybrid-").to_string())
                .collect();
            stack_ok = running >= 10 && bad.is_empty();
            stack_detail = if rows.is_empty() {
                "컨테이너 없음(아직 구동 안 함)".into()
            } else if bad.is_empty() {
                format!("{running}개 실행 중 · 건강 {healthy}개")
            } else {
                format!("{running}/{}개 실행 · 문제: {}", rows.len(), bad.join(", "))
            };
        }
    }
    checks.push(Check {
        id: "stack",
        group: "stack",
        label: "게이트웨이 컨테이너",
        ok: stack_ok,
        detail: stack_detail,
        fix: "'게이트웨이 구동' 을 누르세요. 처음에는 이미지 빌드로 5~10분 걸립니다.".into(),
        action: Some("up"),
    });
    let snap = http_get(8087, "/sdpn/api/snapshot?since=999999999");
    let api_ok = matches!(&snap, Some((200, b)) if b.contains("\"enabled\":true"));
    checks.push(Check {
        id: "dashboard",
        group: "stack",
        label: "관제 API(127.0.0.1:8087)",
        ok: api_ok,
        detail: match &snap {
            Some((200, b)) if b.contains("\"enabled\":true") => "SDPN 관제 응답 정상".into(),
            Some((200, _)) => "응답은 있으나 SDPN 이 꺼져 있음(N2SF_SDPN=0?)".into(),
            Some((code, _)) => format!("HTTP {code}"),
            None => "연결 안 됨".into(),
        },
        fix: "컨테이너가 모두 건강해질 때까지 기다리거나 '게이트웨이 구동' 을 다시 누르세요.".into(),
        action: Some("up"),
    });
    let term = http_get(8090, "/");
    checks.push(Check {
        id: "termui",
        group: "stack",
        label: "업무 단말 화면(127.0.0.1:8090)",
        ok: matches!(term, Some((c, _)) if c < 500),
        detail: term.map(|(c, _)| format!("HTTP {c}")).unwrap_or_else(|| "연결 안 됨".into()),
        fix: "'게이트웨이 구동' 을 누르세요(termui 프로필 포함).".into(),
        action: Some("up"),
    });

    let env_ready = checks.iter().filter(|c| c.group == "env").all(|c| c.ok);
    let stack_ready = checks.iter().filter(|c| c.group == "stack" && c.id != "termui").all(|c| c.ok);
    Report {
        repo: repo.map(|r| r.display().to_string()),
        env_ready,
        engine_ready: engine_ok,
        stack_ready,
        busy: BUSY.load(Ordering::SeqCst),
        checks,
    }
}

#[tauri::command]
async fn check_env(app: AppHandle) -> Report {
    let a = app.clone();
    tauri::async_runtime::spawn_blocking(move || run_checks(&a))
        .await
        .unwrap_or_else(|_| Report { repo: None, env_ready: false, engine_ready: false, stack_ready: false, busy: false, checks: vec![] })
}

#[tauri::command]
async fn set_repo(app: AppHandle, path: String) -> Result<String, String> {
    let p = PathBuf::from(path.trim().trim_matches('"'));
    if !is_repo(&p) {
        return Err("그 폴더에 docker-compose.yml 과 scripts\\hybrid_demo.sh 가 없습니다".into());
    }
    let file = settings_path(&app).ok_or("설정 폴더를 찾지 못함")?;
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let body = serde_json::to_vec_pretty(&Settings { repo: Some(p.display().to_string()) }).map_err(|e| e.to_string())?;
    std::fs::write(&file, body).map_err(|e| e.to_string())?;
    Ok(p.display().to_string())
}

#[tauri::command]
fn start_docker() -> Result<(), String> {
    vm::require_local()?;
    let exe = find_docker_desktop().ok_or("Docker Desktop 실행 파일을 찾지 못함")?;
    Command::new(exe).spawn().map(|_| ()).map_err(|e| e.to_string())
}

/// 작업(scripts/hybrid_demo.sh <task>)을 Git Bash 로 돌리고 출력 줄을 task-log 이벤트로, 끝을 task-done 으로 보낸다.
#[tauri::command]
fn run_task(app: AppHandle, task: String) -> Result<(), String> {
    vm::require_local()?;
    if !TASKS.contains(&task.as_str()) {
        return Err("알 수 없는 작업".into());
    }
    let repo = find_repo(&app).ok_or("게이트웨이 코드 폴더를 먼저 지정하세요")?;
    let bash = find_bash().ok_or("Git Bash 가 없습니다(Git for Windows 설치)")?;
    if BUSY.swap(true, Ordering::SeqCst) {
        return Err("다른 작업이 진행 중입니다".into());
    }
    let path = path_with_docker();
    std::thread::spawn(move || {
        let _ = app.emit("task-log", format!("$ bash scripts/hybrid_demo.sh {task}"));
        let mut cmd = quiet(&bash);
        cmd.args(["--login", "-c", "cd \"$N2SF_REPO_DIR\" && exec bash scripts/hybrid_demo.sh \"$1\"", "hybrid", &task])
            .env("N2SF_REPO_DIR", &repo)
            .env("CHERE_INVOKING", "1")
            .env("PATH", &path)
            .env("PYTHONIOENCODING", "utf-8")
            .env("DOCKER_CLI_HINTS", "false")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let code = match cmd.spawn() {
            Ok(mut child) => {
                let pump = |r: Box<dyn Read + Send>, app: AppHandle| {
                    std::thread::spawn(move || {
                        let mut rd = BufReader::new(r);
                        let mut buf = Vec::new();
                        while rd.read_until(b'\n', &mut buf).map(|n| n > 0).unwrap_or(false) {
                            let line = String::from_utf8_lossy(&buf).trim_end().to_string();
                            if !line.is_empty() {
                                let _ = app.emit("task-log", line);
                            }
                            buf.clear();
                        }
                    })
                };
                let t1 = child.stdout.take().map(|o| pump(Box::new(o), app.clone()));
                let t2 = child.stderr.take().map(|e| pump(Box::new(e), app.clone()));
                for t in [t1, t2].into_iter().flatten() {
                    let _ = t.join();
                }
                child.wait().ok().and_then(|s| s.code()).unwrap_or(-1)
            }
            Err(e) => {
                let _ = app.emit("task-log", format!("시작 실패: {e}"));
                -1
            }
        };
        BUSY.store(false, Ordering::SeqCst);
        let _ = app.emit("task-done", serde_json::json!({ "task": task, "code": code }));
    });
    Ok(())
}

/// Docker 를 PATH 에 늦게 설치했어도 찾도록 docker 폴더를 앞에 붙인 PATH
fn path_with_docker() -> std::ffi::OsString {
    let path = std::env::var_os("PATH").unwrap_or_default();
    match find_docker().and_then(|d| d.parent().map(Path::to_path_buf)) {
        Some(dir) => {
            let mut parts = vec![dir];
            parts.extend(std::env::split_paths(&path));
            std::env::join_paths(parts).unwrap_or(path)
        }
        None => path,
    }
}

fn open_window(app: &AppHandle, label: &str, url: &str, title: &str) -> Result<(), String> {
    if let Some(w) = app.get_webview_window(label) {
        let _ = w.unminimize();
        return w.set_focus().map_err(|e| e.to_string());
    }
    let parsed = url.parse::<tauri::Url>().map_err(|e| e.to_string())?;
    WebviewWindowBuilder::new(app, label, WebviewUrl::External(parsed))
        .title(title)
        .inner_size(1480.0, 960.0)
        .min_inner_size(1000.0, 700.0)
        .build()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn open_dashboard(app: AppHandle) -> Result<(), String> {
    if vm::active() {
        return open_window(&app, "vm-dashboard", vm::DASHBOARD, "SDPN 관제 · VirtualBox");
    }
    open_window(&app, "dashboard", DASHBOARD_URL, "SDPN 하이브리드 AI 게이트웨이 관제")
}

#[tauri::command]
async fn open_terminal_ui(app: AppHandle) -> Result<(), String> {
    if vm::active() {
        return open_window(&app, "vm-terminal", TERMUI_URL, "업무 단말 · VirtualBox");
    }
    open_window(&app, "terminal", TERMUI_URL, "업무 단말 화면(시연)")
}

/// 업무 단말 화면 로그인 비밀번호가 든 파일의 위치만 알려 준다(값은 읽지 않는다).
#[tauri::command]
fn login_hint(app: AppHandle) -> Option<String> {
    if vm::active() {
        return Some(r"dist\pc-state\login\terminal.env".into());
    }
    find_repo(&app).map(|r| r.join(r".run\hybrid\state\iam\keycloak.env").display().to_string())
}

#[tauri::command]
fn win_minimize(window: tauri::Window) -> Result<(), String> {
    window.minimize().map_err(|e| e.to_string())
}

#[tauri::command]
fn win_toggle_maximize(window: tauri::Window) -> Result<bool, String> {
    if window.is_maximized().unwrap_or(false) {
        window.unmaximize().map_err(|e| e.to_string())?;
        Ok(false)
    } else {
        window.maximize().map_err(|e| e.to_string())?;
        Ok(true)
    }
}

#[tauri::command]
fn win_is_maximized(window: tauri::Window) -> bool {
    window.is_maximized().unwrap_or(false)
}

#[tauri::command]
fn win_close(window: tauri::Window) -> Result<(), String> {
    window.close().map_err(|e| e.to_string())
}

#[tauri::command]
fn start_test_mode() -> Result<serde_json::Value, String> {
    vm::require_local()?;
    if live_vm::status()["step"].is_string() {
        return Err("실제 VM 명령이 끝난 후 테스트 모드를 시작하세요.".into());
    }
    test_mode::start()
}

#[tauri::command]
fn stop_test_mode() -> serde_json::Value {
    test_mode::stop()
}

#[tauri::command]
fn get_test_mode() -> serde_json::Value {
    let mut state = test_mode::status();
    state["split_start"] = serde_json::json!(!vm::active() && std::env::args_os().any(|a| a == "--test-split"));
    state
}

#[tauri::command]
fn run_test_scenario(app: AppHandle) -> Result<(), String> {
    test_mode::run_scenario(app)
}

#[tauri::command]
fn run_test_step(step: String) -> Result<serde_json::Value, String> {
    test_mode::run_step(&step)
}

// ---------------------------------------------------------------- 실환경(5-VM) 추적·녹화

fn need_repo(app: &AppHandle) -> Result<PathBuf, String> {
    find_repo(app).ok_or_else(|| "게이트웨이 코드 폴더를 먼저 지정하세요('환경 · 구동' 탭)".to_string())
}

#[tauri::command]
async fn live_probe(app: AppHandle) -> serde_json::Value {
    let a = app.clone();
    tauri::async_runtime::spawn_blocking(move || live_vm::probe(find_repo(&a), find_docker()))
        .await
        .unwrap_or_else(|_| serde_json::json!({"ready": false, "checks": []}))
}

#[tauri::command]
fn live_steps() -> serde_json::Value {
    live_vm::steps_json()
}

#[tauri::command]
async fn live_start(app: AppHandle, label: String, probe: Option<serde_json::Value>) -> Result<serde_json::Value, String> {
    let repo = need_repo(&app)?;
    let a = app.clone();
    tauri::async_runtime::spawn_blocking(move || live_vm::start(&a, repo, &label, probe)).await.map_err(|e| e.to_string())?
}

#[tauri::command]
async fn live_stop(app: AppHandle) -> Result<serde_json::Value, String> {
    let a = app.clone();
    tauri::async_runtime::spawn_blocking(move || live_vm::stop(&a, "사용자가 녹화를 마침")).await.map_err(|e| e.to_string())?
}

#[tauri::command]
fn live_status() -> serde_json::Value {
    live_vm::status()
}

#[tauri::command]
async fn live_run_step(app: AppHandle, id: String) -> Result<serde_json::Value, String> {
    if test_mode::status()["active"] == true {
        return Err("실제 VM 명령은 테스트 모드를 종료한 뒤 실행하세요.".into());
    }
    let repo = need_repo(&app)?;
    let path = path_with_docker();
    let a = app.clone();
    tauri::async_runtime::spawn_blocking(move || live_vm::run_step(&a, repo, &id, path)).await.map_err(|e| e.to_string())?
}

#[tauri::command]
fn live_cancel_step() -> Result<(), String> {
    live_vm::cancel_step()
}

#[tauri::command]
fn live_note(text: String) -> Result<(), String> {
    live_vm::note(&text)
}

#[tauri::command]
async fn live_open_dashboard(app: AppHandle) -> Result<(), String> {
    let repo = need_repo(&app)?;
    let cfg = live_vm::load_config(&repo)?;
    open_window(&app, "vmdashboard", &format!("{}/sdpn/", cfg.control_url), "SDPN 관제(실제 5-VM · 관리망 control)")
}

/// 표본별 사후 감사(DeepProve) 결과는 감사자 역할로만 본다(NFR-DPS-02): control 관리 화면의 사후 감사 쪽을 연다
#[tauri::command]
async fn live_open_dp_audit(app: AppHandle) -> Result<(), String> {
    let repo = need_repo(&app)?;
    let cfg = live_vm::load_config(&repo)?;
    open_window(&app, "vmdpaudit", &format!("{}/ui/admin/#/dp-audit", cfg.control_url), "사후 표본 감사(DeepProve · 감사자)")
}

#[tauri::command]
async fn rec_list(app: AppHandle) -> Result<serde_json::Value, String> {
    let a = app.clone();
    tauri::async_runtime::spawn_blocking(move || live_vm::list(&a)).await.map_err(|e| e.to_string())?
}

#[tauri::command]
async fn rec_load(app: AppHandle, name: String) -> Result<serde_json::Value, String> {
    let a = app.clone();
    tauri::async_runtime::spawn_blocking(move || live_vm::load(&a, &name)).await.map_err(|e| e.to_string())?
}

#[tauri::command]
async fn rec_export(app: AppHandle, name: String) -> Result<String, String> {
    let a = app.clone();
    tauri::async_runtime::spawn_blocking(move || live_vm::export_html(&a, &name)).await.map_err(|e| e.to_string())?
}

#[tauri::command]
fn rec_reveal(app: AppHandle, name: Option<String>) -> Result<(), String> {
    live_vm::reveal(&app, name)
}

// 같은 창에 있는 업무 단말을 포함해 실행기 외의 웹뷰는 앱 명령을 쓰지 못한다.
fn launcher_only(
    handler: impl Fn(tauri::ipc::Invoke<tauri::Wry>) -> bool,
) -> impl Fn(tauri::ipc::Invoke<tauri::Wry>) -> bool {
    move |invoke| {
        if invoke.message.webview().label() != "main" {
            invoke.resolver.reject("실행기에서만 사용할 수 있습니다.");
            return true;
        }
        handler(invoke)
    }
}

fn main() {
    vm::init();
    tauri::Builder::default()
        .invoke_handler(launcher_only(tauri::generate_handler![
            vm::vm_mode,
            vm::vm_terminal_panel,
            vm::vm_panel_selection,
            vm::vm_integrity,
            check_env,
            set_repo,
            start_docker,
            run_task,
            open_dashboard,
            open_terminal_ui,
            login_hint,
            win_minimize,
            win_toggle_maximize,
            win_is_maximized,
            win_close,
            start_test_mode,
            stop_test_mode,
            get_test_mode,
            run_test_scenario,
            run_test_step,
            live_probe,
            live_steps,
            live_start,
            live_stop,
            live_status,
            live_run_step,
            live_cancel_step,
            live_note,
            live_open_dashboard,
            live_open_dp_audit,
            rec_list,
            rec_load,
            rec_export,
            rec_reveal
        ]))
        .run(tauri::generate_context!())
        .expect("앱을 시작하지 못함");
}
