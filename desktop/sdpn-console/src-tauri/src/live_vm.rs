// 실제 5-VM 환경(VirtualBox gw·term1·term2·relay·node) 실시간 추적·녹화.
//
// 원칙: 화면에 보이는 모든 변화는 실제로 관측한 것에서만 나온다. 시간을 정해 둔 연출 애니메이션은 없다.
//  - gw core SDPN 이벤트·결정 행: 관리망 control 의 GET /sdpn/api/snapshot?since=N(읽기, 인증 불필요)을 짧은 간격으로 읽는다
//  - PC 도구(deploy/virtualbox/n2sf.ps1) 단계 실행: 실제 출력 줄·종료 코드(허용된 명령만)
//  - VirtualBox 실행 VM 목록(VBoxManage list runningvms), 관리망 연결 상태
// 관측 하나가 녹화 파일(JSONL) 한 줄이다. 한 줄 = {"i","t"(세션 시작부터 ms),"wall"(epoch ms),"src","kind","data"}.
// 실시간 화면과 재생기는 같은 기록을 같은 방식으로 그린다.
// 토큰·열쇠·비밀번호 값은 읽지도 기록하지도 않는다(출력 줄의 JWT 모양 문자열·N2SF_TOKEN 값·Bearer 값은 기록 전에 가린다).

use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter, Manager};

use crate::{capture, quiet};

pub const TRACKER_JS: &str = include_str!("../../ui/tracker.js");
pub const TRACKER_CSS: &str = include_str!("../../ui/tracker.css");

const VM_ORDER: [&str; 5] = ["gw", "relay", "node", "term1", "term2"];
const FAST_POLL_MS: u64 = 350;
const IDLE_POLL_MS: u64 = 1500;
const VBOX_POLL_S: u64 = 10;

// ---------------------------------------------------------------- 설정(n2sf.config.json, n2sf.ps1 과 같은 규칙)

#[derive(Clone, Debug, PartialEq)]
pub struct HostPort {
    pub host: String,
    pub port: u16,
    pub prefix: String,
}

#[derive(Clone, Debug)]
pub struct VmEntry {
    pub name: String,
    pub port: u16,
    pub vbox: String,
}

#[derive(Clone, Debug)]
pub struct VmCfg {
    pub config_path: PathBuf,
    pub ssh_host: String,
    pub ssh_user: String,
    pub ssh_key: PathBuf,
    pub known_hosts: PathBuf,
    pub vms: Vec<VmEntry>,
    pub control_url: String,
    pub control: HostPort,
    pub vbox_manage: PathBuf,
    pub pc_state: PathBuf,
}

impl VmCfg {
    pub fn public_view(&self) -> Value {
        json!({
            "config": self.config_path.display().to_string(),
            "control_url": self.control_url,
            "ssh_host": self.ssh_host,
            "ssh_user": self.ssh_user,
            "vms": self.vms.iter().map(|v| json!({"name": v.name, "ssh_port": v.port, "vbox": v.vbox})).collect::<Vec<_>>(),
        })
    }
}

/// %NAME% 을 환경 변수 값으로 바꾼다(없는 이름은 그대로 둔다). PowerShell 의 ExpandEnvironmentVariables 와 같은 규칙.
pub fn expand_env_with(s: &str, get: &dyn Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(a) = rest.find('%') {
        out.push_str(&rest[..a]);
        let after = &rest[a + 1..];
        match after.find('%') {
            Some(b) if b > 0 => {
                let name = &after[..b];
                match get(name) {
                    Some(v) => out.push_str(&v),
                    None => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[b + 1..];
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

fn expand_env(s: &str) -> String {
    expand_env_with(s, &|k| std::env::var(k).ok())
}

fn resolve_local(p: &str, repo: &Path) -> PathBuf {
    let x = PathBuf::from(expand_env(p));
    if x.is_absolute() {
        x
    } else {
        repo.join(x)
    }
}

/// http://host[:port][/prefix] 만 받는다(관리망 control 은 평문 HTTP).
pub fn parse_http_url(url: &str) -> Option<HostPort> {
    let rest = url.trim().strip_prefix("http://")?;
    let (hostport, prefix) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].trim_end_matches('/').to_string()),
        None => (rest, String::new()),
    };
    if hostport.is_empty() || hostport.contains('@') {
        return None;
    }
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().ok()?),
        None => (hostport.to_string(), 80),
    };
    if host.is_empty() || !host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
        return None;
    }
    Some(HostPort { host, port, prefix })
}

pub fn config_file(repo: &Path) -> PathBuf {
    match std::env::var("N2SF_CONFIG") {
        Ok(p) if !p.trim().is_empty() => resolve_local(p.trim(), repo),
        _ if repo.join(".run/project.json").is_file() => repo.join(".run/project.json"),
        _ => repo.join("deploy").join("virtualbox").join("n2sf.config.json"),
    }
}

pub fn parse_config(text: &str, repo: &Path, config_path: &Path) -> Result<VmCfg, String> {
    let text = text.trim_start_matches('\u{feff}');
    let v: Value = serde_json::from_str(text).map_err(|e| format!("설정 JSON 오류: {e}"))?;
    let s = |k: &str, d: &str| v.get(k).and_then(Value::as_str).unwrap_or(d).to_string();
    let control_url = s("control_url", "http://192.168.60.10:8087").trim_end_matches('/').to_string();
    let control = parse_http_url(&control_url).ok_or_else(|| format!("control_url 이 http://주소:포트 형식이 아니다: {control_url}"))?;
    let mut vms = Vec::new();
    let table = v.get("vms").and_then(Value::as_object).ok_or("설정에 vms 가 없다")?;
    for name in VM_ORDER {
        let e = table.get(name).ok_or_else(|| format!("설정 vms 에 {name} 이 없다"))?;
        let port = e.get("port").and_then(Value::as_u64).filter(|p| *p > 0 && *p < 65536).ok_or_else(|| format!("{name} 의 port 가 없다"))?;
        let vbox = e.get("vbox").and_then(Value::as_str).unwrap_or("").to_string();
        vms.push(VmEntry { name: name.to_string(), port: port as u16, vbox });
    }
    let vbox_manage = v
        .get("vbox")
        .and_then(|b| b.get("manage"))
        .and_then(Value::as_str)
        .unwrap_or(r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe");
    let dist = resolve_local(&s("dist", "dist"), repo);
    Ok(VmCfg {
        config_path: config_path.to_path_buf(),
        ssh_host: s("ssh_host", "127.0.0.1"),
        ssh_user: s("ssh_user", "n2sflab"),
        ssh_key: resolve_local(&s("ssh_key", r"%USERPROFILE%\.ssh\id_ed25519_n2sf"), repo),
        known_hosts: resolve_local(&s("known_hosts", r"%USERPROFILE%\.ssh\known_hosts"), repo),
        vms,
        control_url,
        control,
        vbox_manage: resolve_local(vbox_manage, repo),
        pc_state: dist.join("pc-state"),
    })
}

pub fn load_config(repo: &Path) -> Result<VmCfg, String> {
    let p = config_file(repo);
    let text = std::fs::read_to_string(&p).map_err(|e| format!("설정 파일을 읽지 못함({}): {e}", p.display()))?;
    parse_config(&text, repo, &p)
}

pub fn pc_tool(repo: &Path) -> PathBuf {
    plain_path(&repo.join("deploy").join("virtualbox").join("n2sf.ps1"))
}

/// \\?\C:\... 꼴(확장 길이 경로)을 보통 경로로. PowerShell 5.1 은 이 꼴의 스크립트 경로에서 $PSScriptRoot 계산이 깨진다
pub fn plain_path(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        p.to_path_buf()
    }
}

// ---------------------------------------------------------------- HTTP(외부 라이브러리 없이, 관리망 control 읽기 전용)

fn find_bytes(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

pub fn decode_chunked(mut body: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let eol = find_bytes(body, b"\r\n").ok_or("chunk 크기 줄이 끝나지 않음")?;
        let line = std::str::from_utf8(&body[..eol]).map_err(|_| "chunk 크기 줄 오류")?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16).map_err(|_| "chunk 크기 오류")?;
        body = &body[eol + 2..];
        if size == 0 {
            return Ok(out);
        }
        if body.len() < size {
            return Err("chunk 가 잘림".into());
        }
        out.extend_from_slice(&body[..size]);
        body = &body[size..];
        body = body.strip_prefix(b"\r\n").ok_or("chunk 끝 표시 없음")?;
    }
}

pub fn parse_http_response(buf: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let pos = find_bytes(buf, b"\r\n\r\n").ok_or("HTTP 응답 머리가 끝나지 않음")?;
    let head = String::from_utf8_lossy(&buf[..pos]);
    let code: u16 = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).ok_or("HTTP 상태 줄 오류")?;
    let mut chunked = false;
    let mut length: Option<usize> = None;
    for l in head.lines().skip(1) {
        if let Some((k, v)) = l.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            } else if k == "content-length" {
                length = v.trim().parse().ok();
            }
        }
    }
    let body = &buf[pos + 4..];
    if chunked {
        return Ok((code, decode_chunked(body)?));
    }
    match length {
        Some(n) if body.len() < n => Err("본문이 잘림".into()),
        Some(n) => Ok((code, body[..n].to_vec())),
        None => Ok((code, body.to_vec())),
    }
}

pub fn http_get(hp: &HostPort, path: &str, timeout: Duration) -> Result<(u16, Vec<u8>), String> {
    let addr = (hp.host.as_str(), hp.port)
        .to_socket_addrs()
        .map_err(|e| format!("주소 해석 실패: {e}"))?
        .next()
        .ok_or("주소 없음")?;
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).map_err(|e| format!("연결 실패: {e}"))?;
    s.set_read_timeout(Some(timeout)).ok();
    s.set_write_timeout(Some(Duration::from_secs(3))).ok();
    let _ = s.set_nodelay(true);
    write!(
        s,
        "GET {}{} HTTP/1.1\r\nHost: {}:{}\r\nAccept: application/json\r\nUser-Agent: n2sf-console-tracker\r\nConnection: close\r\n\r\n",
        hp.prefix, path, hp.host, hp.port
    )
    .map_err(|e| format!("요청 실패: {e}"))?;
    let mut buf = Vec::new();
    s.take(32 * 1024 * 1024).read_to_end(&mut buf).map_err(|e| format!("응답 읽기 실패: {e}"))?;
    parse_http_response(&buf)
}

// ---------------------------------------------------------------- 비밀값 가리기(기록 전에 모든 문자열에)

fn is_b64url(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

pub fn scrub(s: &str) -> String {
    if s.contains("-----BEGIN") && s.contains("PRIVATE KEY") {
        return "[열쇠 줄 가림]".into();
    }
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let (mut i, mut last) = (0usize, 0usize);
    while i < b.len() {
        if b[i..].starts_with(b"eyJ") && (i == 0 || !is_b64url(b[i - 1])) {
            let (mut j, mut dots) = (i, 0);
            while j < b.len() && (is_b64url(b[j]) || b[j] == b'.') {
                if b[j] == b'.' {
                    dots += 1;
                }
                j += 1;
            }
            if dots >= 2 && j - i >= 24 {
                out.push_str(&s[last..i]);
                out.push_str("[토큰 가림]");
                i = j;
                last = j;
                continue;
            }
        }
        if b[i..].starts_with(b"N2SF_TOKEN") {
            let mut j = i + 10;
            while j < b.len() && (b[j].is_ascii_uppercase() || b[j] == b'_') {
                j += 1;
            }
            if j < b.len() && b[j] == b'=' {
                let mut k = j + 1;
                while k < b.len() && !b[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k > j + 1 {
                    out.push_str(&s[last..=j]);
                    out.push_str("[가림]");
                    i = k;
                    last = k;
                    continue;
                }
            }
        }
        if b[i..].starts_with(b"Bearer ") {
            let j = i + 7;
            let mut k = j;
            while k < b.len() && !b[k].is_ascii_whitespace() {
                k += 1;
            }
            if k > j {
                out.push_str(&s[last..j]);
                out.push_str("[가림]");
                i = k;
                last = k;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&s[last..]);
    out
}

pub fn scrub_value(v: &mut Value) {
    match v {
        Value::String(s) => {
            let c = scrub(s);
            if c != *s {
                *s = c;
            }
        }
        Value::Array(a) => a.iter_mut().for_each(scrub_value),
        Value::Object(o) => o.values_mut().for_each(scrub_value),
        _ => {}
    }
}

// ---------------------------------------------------------------- 단말 출력(lab.terminal.ask) 해석

#[derive(Default, Debug, Clone, PartialEq)]
pub struct TermResult {
    pub action: Option<String>,
    pub grade: Option<String>,
    pub transport: Option<String>,
    pub codes: Vec<String>,
    pub decision: Option<String>,
    pub dest: Option<String>,
    pub trust: Option<f64>,
    pub answer: Option<String>,
}

fn after<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    s.find(key).map(|i| s[i + key.len()..].trim_start())
}

fn first_word(s: &str) -> Option<String> {
    s.split_whitespace().next().map(|w| w.trim_matches(|c| c == ',' || c == '·').to_string()).filter(|w| !w.is_empty() && w != "-")
}

impl TermResult {
    /// 한 줄을 읽어 알아본 칸을 채운다. 알아본 줄이면 true.
    pub fn feed(&mut self, raw: &str) -> bool {
        let l = raw.trim();
        if let Some(r) = l.strip_prefix("판정 :") {
            self.action = first_word(r);
            self.grade = after(r, "등급:").and_then(first_word);
            self.transport = after(r, "경로:").and_then(first_word);
            return true;
        }
        if let Some(r) = l.strip_prefix("코드 :") {
            self.codes = r.split(',').map(|c| c.trim().to_string()).filter(|c| !c.is_empty() && c != "-").collect();
            return true;
        }
        if let Some(r) = l.strip_prefix("SDPN :") {
            self.decision = first_word(r);
            self.dest = after(r, "처리 목적지").and_then(first_word);
            self.trust = after(r, "단말 신뢰도").and_then(first_word).and_then(|w| w.parse().ok());
            return true;
        }
        if let Some(r) = l.strip_prefix("응답 :") {
            self.answer = Some(r.trim().chars().take(400).collect());
            return true;
        }
        false
    }

    pub fn is_empty(&self) -> bool {
        self.action.is_none() && self.decision.is_none()
    }

    pub fn to_json(&self, vm: &str, ask: &str) -> Value {
        json!({
            "vm": vm, "ask": ask, "action": self.action, "grade": self.grade, "transport": self.transport,
            "codes": self.codes, "decision": self.decision, "dest": self.dest, "trust": self.trust, "answer": self.answer,
        })
    }
}

/// "term1 에서 질문 O" → (term1, O)
pub fn parse_send_line(l: &str) -> Option<(String, String)> {
    let l = l.trim();
    let (vm, rest) = l.split_once(" 에서 질문 ")?;
    if vm != "term1" && vm != "term2" {
        return None;
    }
    let ask = rest.trim();
    if ask.is_empty() || !ask.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    Some((vm.to_string(), ask.to_string()))
}

/// 공격 훅 상태 줄 → (훅 이름 또는 None=모두 끔)
pub fn parse_attack_line(l: &str) -> Option<Option<String>> {
    let l = l.trim();
    if l.starts_with("공격 훅을 모두 껐다") {
        return Some(None);
    }
    let rest = l.strip_prefix("공격 ")?;
    let (name, tail) = rest.split_once(' ')?;
    if tail.starts_with("켜짐") && name.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Some(Some(name.to_string()));
    }
    None
}

// ---------------------------------------------------------------- 큐시트(허용된 PC 도구 명령만)

#[derive(Clone, Copy, PartialEq)]
pub enum Gate {
    None,
    NotQuarantined,
}

pub struct StepDef {
    pub id: &'static str,
    pub group: &'static str,
    pub title: &'static str,
    pub expect: &'static str,
    pub cmds: &'static [&'static [&'static str]],
    pub finally: &'static [&'static [&'static str]],
    pub gate: Gate,
    pub confirm: Option<&'static str>,
}

pub const STEPS: &[StepDef] = &[
    StepDef { id: "B-9", group: "준비", title: "서비스 켜기·상태·망 확인", expect: "up 종료 코드 0, status [문제] 없음, check: 문제 없음 (5~8분)", cmds: &[&["up"], &["status"], &["check"]], finally: &[], gate: Gate::None, confirm: Some("다섯 VM 의 서비스를 켭니다(5~8분). 진행할까요?") },
    StepDef { id: "B-11", group: "준비", title: "SDPN 켜짐 확인·실험 상태 초기화", expect: "SDPN: on, SDPN 요약 요청 0", cmds: &[&["sdpn", "state"], &["sdpn", "reset"], &["sdpn", "status"]], finally: &[], gate: Gate::None, confirm: None },
    StepDef { id: "E-1", group: "실험", title: "O 등급 질문(term1) → 외부 AI", expect: "PASS · ALLOW_EXT · ext-ai · TS 1.00", cmds: &[&["sdpn", "ask", "O", "term1"]], finally: &[], gate: Gate::None, confirm: None },
    StepDef { id: "E-2", group: "실험", title: "S 등급 자료(D-2001) → 내부 AI", expect: "S-INT · int-ai · TS 0.83", cmds: &[&["sdpn", "ask", "S", "term1"]], finally: &[], gate: Gate::None, confirm: None },
    StepDef { id: "E-3", group: "실험", title: "외부 응답 위협(R05) → 차단·신뢰도 하락", expect: "BLOCK · R-THR · TS 0.60 (끝나면 attack off)", cmds: &[&["attack", "R05"], &["sdpn", "ask", "Q", "term1"]], finally: &[&["attack", "off"]], gate: Gate::None, confirm: None },
    StepDef { id: "E-4", group: "실험", title: "θ1 미만 O 등급 → Restrict(내부)", expect: "S-RST · int-ai · TS 0.58", cmds: &[&["sdpn", "ask", "O", "term1"]], finally: &[], gate: Gate::None, confirm: None },
    StepDef { id: "E-5", group: "실험", title: "지시 주입 두 번 → B-RSK", expect: "B-RSK ×2 · TS 0.44 → 0.29", cmds: &[&["sdpn", "ask", "INJ", "term1"], &["sdpn", "ask", "INJ2", "term1"]], finally: &[], gate: Gate::None, confirm: None },
    StepDef { id: "E-6", group: "실험", title: "θ2 미만 + 위험 확인 → 격리(S-QRN)", expect: "S-QRN 두 번(격리 집행 → 본문 보기 전 차단) · TS 0.30", cmds: &[&["sdpn", "ask", "O", "term1"], &["sdpn", "ask", "Q", "term1"]], finally: &[], gate: Gate::None, confirm: None },
    StepDef { id: "E-7", group: "실험", title: "다른 단말(term2)은 영향 없음", expect: "term2 PASS · ALLOW_EXT · TS 1.00, 단말 두 줄", cmds: &[&["sdpn", "ask", "O", "term2"], &["sdpn", "status"]], finally: &[], gate: Gate::None, confirm: None },
    StepDef { id: "E-8", group: "실험", title: "2인 해제 뒤 term1 다시 질문", expect: "관제 04 카드 A 요청 → B 승인(관측) 뒤 PASS · ALLOW_EXT", cmds: &[&["sdpn", "ask", "O", "term1"]], finally: &[], gate: Gate::NotQuarantined, confirm: None },
    StepDef { id: "E-9", group: "선택", title: "외부 경로 이상(R01) → ext-ai 자동 정지", expect: "BLOCK(D-DRF)·ext-ai 정지 → 다음 O 질문 내부 처리", cmds: &[&["sdpn", "reset"], &["attack", "R01"], &["sdpn", "ask", "O", "term1"], &["attack", "off"], &["sdpn", "ask", "O", "term1"]], finally: &[&["attack", "off"]], gate: Gate::None, confirm: Some("E-9 는 ext-ai 를 자동 정지시킵니다(재개는 control 재개 화면에서 2인 승인). 진행할까요?") },
    // 응답 무결성(실시간): 중계자·노드 쪽 변조를 전송·처리 증거 층이 잡는지. 단계마다 초기화로 시작하고 끝나면 훅을 끈다
    StepDef { id: "I-1", group: "무결성", title: "중계자 응답 캡슐 변조(C04) → 전송 층 차단", expect: "BLOCK · B-TRN, T-RES · 관측 무결성 실패(전송)", cmds: &[&["sdpn", "reset"], &["attack", "C04"], &["sdpn", "ask", "O", "term1"]], finally: &[&["attack", "off"]], gate: Gate::None, confirm: None },
    StepDef { id: "I-2", group: "무결성", title: "중계자 요청 캡슐 변조(C03) → 전송 층 차단", expect: "BLOCK · B-TRN, T-REQ · 관측 무결성 실패(전송)", cmds: &[&["sdpn", "reset"], &["attack", "C03"], &["sdpn", "ask", "O", "term1"]], finally: &[&["attack", "off"]], gate: Gate::None, confirm: None },
    StepDef { id: "I-3", group: "무결성", title: "노드가 서명과 다른 응답(C07) → 처리 증거 차단", expect: "BLOCK · D-EVI · 처리 증거 6단계 중 응답 해시에서 실패", cmds: &[&["sdpn", "reset"], &["attack", "C07"], &["sdpn", "ask", "O", "term1"]], finally: &[&["attack", "off"]], gate: Gate::None, confirm: None },
    StepDef { id: "I-4", group: "무결성", title: "앞선 응답·nonce 재사용(R02) → 처리 증거 차단", expect: "첫 질문 PASS, 두 번째 BLOCK · D-RPL", cmds: &[&["sdpn", "reset"], &["attack", "R02"], &["sdpn", "ask", "O", "term1"], &["sdpn", "ask", "O", "term1"]], finally: &[&["attack", "off"]], gate: Gate::None, confirm: None },
    StepDef { id: "I-5", group: "무결성", title: "미승인 노드 키 서명(R03) → 차단·ext-ai 자동 정지", expect: "BLOCK · D-FNO · ext-ai 정지(재개는 2인 승인)", cmds: &[&["sdpn", "reset"], &["attack", "R03"], &["sdpn", "ask", "O", "term1"]], finally: &[&["attack", "off"]], gate: Gate::None, confirm: Some("I-5 는 ext-ai 를 자동 정지시킵니다(재개는 control 재개 화면에서 2인 승인). 진행할까요?") },
    // DeepProve 사후 표본 감사: 판정은 바꾸지 않는다. 증명·검증은 팀 PC(audit pull → 팀 PC → audit push)
    StepDef { id: "D-1", group: "사후 감사", title: "사후 표본 감사 상태", expect: "gw 감사 묶음·결과 건수, 이 PC 의 to-teampc·from-teampc 건수", cmds: &[&["audit", "status"]], finally: &[], gate: Gate::None, confirm: None },
    StepDef { id: "D-2", group: "사후 감사", title: "표본 강제 켜고 O 질문 → 표본 선정 관측", expect: "core 다시 띄움 · PASS · 관측 사후 표본(표본 또는 대상 아님+사유)", cmds: &[&["audit", "force", "on"], &["sdpn", "ask", "O", "term1"], &["audit", "status"]], finally: &[&["audit", "force", "off"]], gate: Gate::None, confirm: Some("D-2 는 core 를 두 번 다시 띄웁니다(표본 강제 켬 → 끔). 진행할까요?") },
    StepDef { id: "D-3", group: "사후 감사", title: "표본 묶음 가져오기(→ 팀 PC 로 옮길 것)", expect: "to-teampc 에 smp-*.bundle.age", cmds: &[&["audit", "pull"]], finally: &[], gate: Gate::None, confirm: None },
    StepDef { id: "D-4", group: "사후 감사", title: "팀 PC 결과 넣기 → 결과 반입", expect: "from-teampc 결과를 gw 로 · 관측 사후 증명 결과(A-OK 등)", cmds: &[&["audit", "push"], &["audit", "status"]], finally: &[], gate: Gate::None, confirm: None },
    StepDef { id: "E-10", group: "마무리", title: "실험 다시 하기(초기화)", expect: "요청 0, 단말 목록 빔", cmds: &[&["attack", "off"], &["sdpn", "reset"], &["sdpn", "status"]], finally: &[], gate: Gate::None, confirm: None },
    StepDef { id: "R-1", group: "마무리", title: "서비스 끄기(VM 은 켜 둠)", expect: "attack off, down 종료 코드 0", cmds: &[&["attack", "off"], &["down"]], finally: &[], gate: Gate::None, confirm: Some("다섯 VM 의 서비스를 내립니다. 진행할까요?") },
    // 보조(큐시트 밖): 관리자 토큰 준비·클립보드(값은 찍지 않음)·상태 보기
    StepDef { id: "U-TOKEN", group: "보조", title: "관리자 토큰 준비(A·B 파일)", expect: "관리자 토큰 파일 두 개(값은 찍지 않음)", cmds: &[&["token"]], finally: &[], gate: Gate::None, confirm: None },
    StepDef { id: "U-CLIP-A", group: "보조", title: "관리자 A 토큰 → 클립보드", expect: "관제 04 카드 A 칸에 Ctrl+V", cmds: &[&["clip", "A"]], finally: &[], gate: Gate::None, confirm: None },
    StepDef { id: "U-CLIP-B", group: "보조", title: "관리자 B 토큰 → 클립보드", expect: "관제 04 카드 B 칸에 Ctrl+V", cmds: &[&["clip", "B"]], finally: &[], gate: Gate::None, confirm: None },
    StepDef { id: "U-CLIP-CLEAR", group: "보조", title: "클립보드 비우기", expect: "클립보드를 비웠다", cmds: &[&["clip", "clear"]], finally: &[], gate: Gate::None, confirm: None },
    StepDef { id: "U-ATTACK", group: "보조", title: "공격 훅 상태 보기", expect: "relay·node 모드 normal", cmds: &[&["attack", "status"]], finally: &[], gate: Gate::None, confirm: None },
    StepDef { id: "U-OFF", group: "보조", title: "공격 훅 모두 끄기", expect: "relay·relay_b·node normal", cmds: &[&["attack", "off"]], finally: &[], gate: Gate::None, confirm: None },
    StepDef { id: "U-STATUS", group: "보조", title: "다섯 VM 상태", expect: "[문제] 없음", cmds: &[&["status"]], finally: &[], gate: Gate::None, confirm: None },
];

pub fn step_by_id(id: &str) -> Option<&'static StepDef> {
    STEPS.iter().find(|s| s.id == id)
}

pub fn steps_json() -> Value {
    Value::Array(
        STEPS
            .iter()
            .map(|s| {
                json!({
                    "id": s.id, "group": s.group, "title": s.title, "expect": s.expect,
                    "cmds": s.cmds.iter().chain(s.finally.iter()).map(|c| c.join(" ")).collect::<Vec<_>>(),
                    "gate": match s.gate { Gate::None => Value::Null, Gate::NotQuarantined => json!("not_quarantined") },
                    "confirm": s.confirm,
                })
            })
            .collect(),
    )
}

// ---------------------------------------------------------------- 시각·파일 이름

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

#[cfg(windows)]
#[repr(C)]
#[derive(Default)]
struct WinSystemTime {
    year: u16,
    month: u16,
    dow: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
    ms: u16,
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GetLocalTime(st: *mut WinSystemTime);
}

/// 이 PC 의 지역 시각 "YYYYMMDD-HHMMSS"(파일 이름용)
pub fn local_stamp() -> String {
    #[cfg(windows)]
    {
        let mut st = WinSystemTime::default();
        // SAFETY: GetLocalTime 은 넘긴 SYSTEMTIME(16바이트) 구조를 채우기만 한다
        unsafe { GetLocalTime(&mut st) };
        format!("{:04}{:02}{:02}-{:02}{:02}{:02}", st.year, st.month, st.day, st.hour, st.minute, st.second)
    }
    #[cfg(not(windows))]
    {
        let secs = now_ms() / 1000;
        let (d, s) = (secs / 86400, secs % 86400);
        let (y, m, dd) = civil_from_days(d as i64);
        format!("{:04}{:02}{:02}-{:02}{:02}{:02}", y, m, dd, s / 3600, (s / 60) % 60, s % 60)
    }
}

#[cfg(not(windows))]
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + if m <= 2 { 1 } else { 0 }, m, d)
}

pub fn safe_label(label: &str) -> String {
    let s: String = label
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .chars()
        .take(40)
        .collect();
    if s.is_empty() {
        "vm".into()
    } else {
        s
    }
}

/// 녹화 파일 이름 검사: 폴더 밖으로 나가는 이름을 받지 않는다
pub fn valid_rec_name(name: &str) -> bool {
    name.len() <= 120
        && name.ends_with(".jsonl")
        && name.len() > 6
        && !name.starts_with('.')
        && !name.contains("..")
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

pub fn rec_dir(app: &AppHandle) -> Result<PathBuf, String> {
    let d = app.path().app_data_dir().map_err(|e| e.to_string())?.join("recordings");
    std::fs::create_dir_all(&d).map_err(|e| format!("녹화 폴더를 만들지 못함: {e}"))?;
    Ok(d)
}

// ---------------------------------------------------------------- 녹화기

struct Recorder {
    w: BufWriter<File>,
    name: String,
    start: Instant,
    i: u64,
    kinds: BTreeMap<String, u64>,
}

impl Recorder {
    fn write(&mut self, src: &str, kind: &str, data: Value) -> Value {
        self.i += 1;
        let t = (self.start.elapsed().as_secs_f64() * 10000.0).round() / 10.0;
        let rec = json!({"i": self.i, "t": t, "wall": now_ms(), "src": src, "kind": kind, "data": data});
        let _ = serde_json::to_writer(&mut self.w, &rec);
        let _ = self.w.write_all(b"\n");
        let _ = self.w.flush();
        *self.kinds.entry(kind.to_string()).or_insert(0) += 1;
        rec
    }
}

// ---------------------------------------------------------------- 추적 상태

#[derive(Default)]
struct Track {
    baselined: bool,
    last_seq: u64,
    seen_requests: HashSet<String>,
    seen_order: Vec<String>,
    last_terms: String,
    last_state: String,
    link: Option<(bool, u16)>,
    polls: u64,
    poll_errors: u64,
    last_rtt_ms: u64,
    last_ok_wall: u64,
    quarantined: usize,
    pending_vm: Option<String>,
    term_map: HashMap<String, String>,
    running_vms: Option<Vec<String>>,
}

/// 관측 한 건을 화면으로 보내는 곳(앱: Tauri 이벤트, 시험: 모으기)
pub type Emit = Arc<dyn Fn(&str, Value) + Send + Sync>;

pub struct Session {
    emit: Emit,
    pub cfg: VmCfg,
    pub repo: PathBuf,
    rec: Mutex<Recorder>,
    stop: AtomicBool,
    closed: AtomicBool,
    track: Mutex<Track>,
    hot_until: Mutex<Instant>,
    pub file: PathBuf,
    pub label: String,
}

impl Session {
    pub fn record(&self, src: &str, kind: &str, mut data: Value) {
        scrub_value(&mut data);
        let rec = match self.rec.lock() {
            // 끝 기록(session.end) 뒤에는 늦게 도착한 관측도 쓰지 않는다
            Ok(_) if self.closed.load(Ordering::SeqCst) => return,
            Ok(mut r) => {
                let rec = r.write(src, kind, data);
                if kind == "session.end" {
                    self.closed.store(true, Ordering::SeqCst);
                }
                rec
            }
            Err(_) => return,
        };
        (self.emit)("live-rec", rec);
    }

    fn heat(&self, secs: u64) {
        if let Ok(mut h) = self.hot_until.lock() {
            let t = Instant::now() + Duration::from_secs(secs);
            if t > *h {
                *h = t;
            }
        }
    }

    fn is_hot(&self) -> bool {
        STEP_BUSY.load(Ordering::SeqCst) || self.hot_until.lock().map(|h| Instant::now() < *h).unwrap_or(false)
    }

    fn set_pending_vm(&self, vm: Option<String>) {
        if let Ok(mut t) = self.track.lock() {
            t.pending_vm = vm;
        }
    }

    fn quarantined_now(&self) -> Option<usize> {
        self.track.lock().ok().and_then(|t| if t.baselined { Some(t.quarantined) } else { None })
    }

    fn status(&self) -> Value {
        let (records, kinds, name) = self.rec.lock().map(|r| (r.i, r.kinds.clone(), r.name.clone())).unwrap_or_default();
        let (polls, errs, rtt, seq, ok_wall, link, map) = match self.track.lock() {
            Ok(t) => (t.polls, t.poll_errors, t.last_rtt_ms, t.last_seq, t.last_ok_wall, t.link, t.term_map.clone()),
            Err(_) => (0, 0, 0, 0, 0, None, HashMap::new()),
        };
        json!({
            "active": true, "file": name, "label": self.label,
            "records": records, "kinds": kinds, "polls": polls, "poll_errors": errs, "rtt_ms": rtt, "last_seq": seq,
            "last_ok_wall": ok_wall, "link_up": link.map(|l| l.0), "term_map": map,
            "control_url": self.cfg.control_url,
        })
    }
}

static SESSION: Mutex<Option<Arc<Session>>> = Mutex::new(None);
static STEP_BUSY: AtomicBool = AtomicBool::new(false);
static STEP_CANCEL: AtomicBool = AtomicBool::new(false);
static STEP_PID: AtomicU32 = AtomicU32::new(0);
static STEP_ID: Mutex<Option<String>> = Mutex::new(None);

fn current() -> Option<Arc<Session>> {
    SESSION.lock().ok().and_then(|s| s.clone())
}

/// 단말 요약(무거운 계산 칸은 빼고 신뢰도·격리·누적 수만)
fn slim_terminals(snap: &Value) -> Value {
    let list = snap.get("terminals").and_then(Value::as_array).cloned().unwrap_or_default();
    Value::Array(
        list.iter()
            .map(|t| {
                json!({
                    "terminal": t.get("terminal"), "trust": t.get("trust").and_then(Value::as_f64).map(|x| (x * 1000.0).round() / 1000.0),
                    "ts_flow": t.get("ts_flow").and_then(Value::as_f64).map(|x| (x * 1000.0).round() / 1000.0),
                    "level": t.get("level"), "grade_hwm": t.get("grade_hwm"), "requests": t.get("requests"),
                    "quarantined": t.get("quarantined"), "counters": t.get("counters"), "flow_source": t.get("flow_source"),
                })
            })
            .collect(),
    )
}

fn slim_state(snap: &Value) -> Value {
    let g = snap.get("governance").cloned().unwrap_or(Value::Null);
    let guard = g.get("n2sf_guard").cloned().unwrap_or(Value::Null);
    let fc = snap.get("flow_collector").cloned().unwrap_or(Value::Null);
    json!({
        "enabled": snap.get("enabled"),
        "kpis": snap.get("kpis"),
        "ext": snap.get("ext"),
        "theta_1": snap.get("theta_1"), "theta_2": snap.get("theta_2"),
        "quarantined": g.get("quarantined").and_then(Value::as_array).map(|a| a.iter().map(|q| json!({
            "terminal": q.get("terminal"), "reason": q.get("reason"), "by": q.get("by"),
            "resume_requested": q.get("resume_request").map(|r| !r.is_null()).unwrap_or(false),
        })).collect::<Vec<_>>()),
        "ext_hold": g.get("ext_hold").map(|x| !x.is_null()),
        "ext_resume_request": g.get("ext_resume_request").map(|x| !x.is_null()),
        "n2sf_guard": {
            "enforcer": guard.get("enforcer"), "wanted_profile": guard.get("wanted_profile"),
            "applied_profile": guard.get("applied_profile"), "synced": guard.get("synced"),
        },
        "flow_collector": {"mode": fc.get("mode"), "flows_collected": fc.get("flows_collected"), "active_terminals": fc.get("active_terminals")},
        // 응답 무결성 셈(실시간 층)과 DeepProve 사후 표본 감사 집계. 요청 참조값·표본 ID 는 원래 없다
        "integrity": snap.get("integrity"),
        "dp_audit": slim_dp_audit(snap.get("dp_audit")),
    })
}

fn slim_dp_audit(dp: Option<&Value>) -> Value {
    let Some(d) = dp.filter(|d| d.is_object()) else { return Value::Null };
    let mut out = serde_json::Map::new();
    for k in ["available", "enabled", "force", "rate", "daily_cap", "export_ready", "registry_active", "tokenizer_ready", "registry",
              "sampler", "excluded_by", "importer", "trust_mode", "simulated"] {
        if let Some(v) = d.get(k) {
            out.insert(k.to_string(), v.clone());
        }
    }
    Value::Object(out)
}

fn process_snapshot(s: &Session, snap: &Value) {
    let enabled = snap.get("enabled").and_then(Value::as_bool).unwrap_or(false);
    let last_seq = snap.get("last_seq").and_then(Value::as_u64).unwrap_or(0);
    let terms = slim_terminals(snap);
    let state = slim_state(snap);
    let terms_s = terms.to_string();
    let state_s = state.to_string();
    let quarantined = state.get("quarantined").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0);
    let decisions = snap.get("decisions").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut events = snap.get("events").and_then(Value::as_array).cloned().unwrap_or_default();
    events.sort_by_key(|e| e.get("seq").and_then(Value::as_u64).unwrap_or(0));

    let mut out: Vec<(&str, &str, Value)> = Vec::new();
    {
        let mut t = match s.track.lock() {
            Ok(t) => t,
            Err(_) => return,
        };
        t.quarantined = quarantined;
        if !t.baselined {
            t.baselined = true;
            t.last_seq = last_seq;
            for d in &decisions {
                if let Some(r) = d.get("request").and_then(Value::as_str) {
                    t.seen_requests.insert(r.to_string());
                    t.seen_order.push(r.to_string());
                }
            }
            t.last_terms = terms_s;
            t.last_state = state_s;
            out.push((
                "gw-core",
                "sdpn.baseline",
                json!({
                    "enabled": enabled, "last_seq": last_seq, "decisions_before": decisions.len(),
                    "model_kind": snap.get("model_kind"), "now": snap.get("now"),
                    "terminals": terms, "state": state,
                }),
            ));
        } else {
            if enabled && last_seq < t.last_seq {
                out.push(("tracker", "sdpn.core_restart", json!({"prev_seq": t.last_seq, "now_seq": last_seq, "detail": "gw core 의 이벤트 번호가 줄었다(core 재시작). 처음부터 다시 따라간다"})));
                t.last_seq = 0;
            }
            for e in events {
                let seq = e.get("seq").and_then(Value::as_u64).unwrap_or(0);
                if seq <= t.last_seq {
                    continue;
                }
                t.last_seq = seq;
                if e.get("type").and_then(Value::as_str) == Some("score.calculated") {
                    if let (Some(vm), Some(term)) = (t.pending_vm.clone(), e.get("terminal").and_then(Value::as_str)) {
                        if t.term_map.get(term) != Some(&vm) {
                            t.term_map.insert(term.to_string(), vm.clone());
                            out.push(("tracker", "term.map", json!({"terminal": term, "vm": vm, "detail": "이 단계에서 이 VM 이 보낸 요청의 단말 참조값"})));
                        }
                    }
                }
                out.push(("gw-core", "sdpn.event", e));
            }
            for mut d in decisions {
                let req = match d.get("request").and_then(Value::as_str) {
                    Some(r) => r.to_string(),
                    None => continue,
                };
                if t.seen_requests.contains(&req) {
                    continue;
                }
                t.seen_requests.insert(req.clone());
                t.seen_order.push(req);
                if t.seen_order.len() > 2000 {
                    let old = t.seen_order.remove(0);
                    t.seen_requests.remove(&old);
                }
                if let Some(o) = d.as_object_mut() {
                    o.remove("request_ref_full");
                }
                out.push(("gw-core", "sdpn.decision", d));
            }
            if terms_s != t.last_terms {
                t.last_terms = terms_s;
                out.push(("gw-core", "sdpn.terminals", json!({"terminals": terms})));
            }
            if state_s != t.last_state {
                t.last_state = state_s;
                out.push(("gw-core", "sdpn.state", state));
            }
        }
    }
    let changed = !out.is_empty();
    for (src, kind, data) in out {
        s.record(src, kind, data);
    }
    if changed {
        s.heat(8);
    }
}

fn set_link(s: &Session, up: bool, code: u16, detail: String, rtt: u64) {
    let changed = {
        let mut t = match s.track.lock() {
            Ok(t) => t,
            Err(_) => return,
        };
        t.polls += 1;
        t.last_rtt_ms = rtt;
        if up {
            t.last_ok_wall = now_ms();
        } else {
            t.poll_errors += 1;
        }
        let prev = t.link;
        t.link = Some((up, code));
        prev != Some((up, code))
    };
    if changed {
        s.record("tracker", "link", json!({"target": "control", "url": s.cfg.control_url, "up": up, "http": code, "detail": detail, "rtt_ms": rtt}));
    }
}

fn poll_once(s: &Session) {
    let since = s.track.lock().map(|t| if t.baselined { t.last_seq } else { 999_999_999 }).unwrap_or(0);
    let t0 = Instant::now();
    let res = http_get(&s.cfg.control, &format!("/sdpn/api/snapshot?since={since}"), Duration::from_secs(8));
    let rtt = t0.elapsed().as_millis() as u64;
    match res {
        Ok((200, body)) => match serde_json::from_slice::<Value>(&body) {
            Ok(snap) => {
                let enabled = snap.get("enabled").and_then(Value::as_bool).unwrap_or(false);
                set_link(s, true, 200, if enabled { "SDPN 관제 응답".into() } else { "응답은 있으나 SDPN 꺼짐(gw core N2SF_SDPN=0)".into() }, rtt);
                process_snapshot(s, &snap);
            }
            Err(e) => set_link(s, false, 200, format!("응답 JSON 오류: {e}"), rtt),
        },
        Ok((502, _)) => set_link(s, false, 502, "control 은 닿지만 gw core 가 응답하지 않음".into(), rtt),
        Ok((code, _)) => set_link(s, false, code, format!("HTTP {code}"), rtt),
        Err(e) => set_link(s, false, 0, e, rtt),
    }
    if let Ok(t) = s.track.lock() {
        (s.emit)("live-tick", json!({"polls": t.polls, "rtt_ms": t.last_rtt_ms, "last_seq": t.last_seq, "link_up": t.link.map(|l| l.0), "wall": now_ms(), "hot": s.is_hot()}));
    }
}

fn tracker_loop(s: Arc<Session>) {
    while !s.stop.load(Ordering::SeqCst) {
        let t0 = Instant::now();
        poll_once(&s);
        loop {
            if s.stop.load(Ordering::SeqCst) {
                return;
            }
            let wait = if s.is_hot() { FAST_POLL_MS } else { IDLE_POLL_MS };
            if t0.elapsed() >= Duration::from_millis(wait) {
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    }
}

/// VBoxManage list runningvms 의 "이름" {uuid} 줄 → 이름 목록
pub fn parse_runningvms(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|l| {
            let l = l.trim();
            let rest = l.strip_prefix('"')?;
            let end = rest.find('"')?;
            Some(rest[..end].to_string())
        })
        .collect()
}

fn running_vms(cfg: &VmCfg) -> Result<Vec<String>, String> {
    if !cfg.vbox_manage.is_file() {
        return Err(format!("VBoxManage 없음: {}", cfg.vbox_manage.display()));
    }
    let mut c = quiet(&cfg.vbox_manage);
    c.args(["list", "runningvms"]);
    match capture(c, Duration::from_secs(15)) {
        Some((true, out)) => Ok(parse_runningvms(&out)),
        Some((false, out)) => Err(out.lines().next().unwrap_or("VBoxManage 실패").to_string()),
        None => Err("VBoxManage 를 실행하지 못함".into()),
    }
}

fn vbox_loop(s: Arc<Session>) {
    let mut next = Instant::now();
    while !s.stop.load(Ordering::SeqCst) {
        if Instant::now() >= next {
            next = Instant::now() + Duration::from_secs(VBOX_POLL_S);
            let res = running_vms(&s.cfg);
            let vms: Vec<Value> = s
                .cfg
                .vms
                .iter()
                .map(|v| {
                    let running = res.as_ref().ok().map(|r| r.iter().any(|n| n == &v.vbox));
                    json!({"name": v.name, "vbox": v.vbox, "running": running})
                })
                .collect();
            let key: Vec<String> = match &res {
                Ok(r) => s.cfg.vms.iter().filter(|v| r.contains(&v.vbox)).map(|v| v.name.clone()).collect(),
                Err(e) => vec![format!("!{e}")],
            };
            let changed = match s.track.lock() {
                Ok(mut t) => {
                    let c = t.running_vms.as_ref() != Some(&key);
                    t.running_vms = Some(key);
                    c
                }
                Err(_) => false,
            };
            if changed {
                s.record("vbox", "vm.state", json!({"vms": vms, "error": res.err()}));
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

// ---------------------------------------------------------------- 환경 점검(실제 5-VM)

fn find_exe(name: &str) -> Option<PathBuf> {
    if let Some(root) = std::env::var_os("SystemRoot") {
        let p = PathBuf::from(&root).join(r"System32\OpenSSH").join(format!("{name}.exe"));
        if p.is_file() {
            return Some(p);
        }
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join(format!("{name}.exe"))).find(|p| p.is_file())
}

pub fn find_powershell() -> Option<PathBuf> {
    if let Some(root) = std::env::var_os("SystemRoot") {
        let p = PathBuf::from(root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        if p.is_file() {
            return Some(p);
        }
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join("powershell.exe")).find(|p| p.is_file())
}

fn check(id: &str, label: &str, ok: bool, detail: String, fix: &str, required: bool) -> Value {
    json!({"id": id, "label": label, "ok": ok, "detail": detail, "fix": if ok { "" } else { fix }, "required": required})
}

fn ssh_probe(cfg: &VmCfg, ssh: &Path, vm: &VmEntry) -> (bool, String) {
    let mut c = quiet(ssh);
    c.args([
        "-i",
        &cfg.ssh_key.display().to_string(),
        "-p",
        &vm.port.to_string(),
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "ConnectTimeout=6",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        &format!("UserKnownHostsFile={}", cfg.known_hosts.display()),
        "-o",
        "LogLevel=ERROR",
        "-n",
        &format!("{}@{}", cfg.ssh_user, cfg.ssh_host),
        "echo n2sf-ok",
    ]);
    let t0 = Instant::now();
    match capture(c, Duration::from_secs(15)) {
        Some((true, out)) if out.contains("n2sf-ok") => (true, format!("SSH {}:{} 응답 {} ms", cfg.ssh_host, vm.port, t0.elapsed().as_millis())),
        Some((_, out)) => (false, format!("SSH {}:{} 실패 · {}", cfg.ssh_host, vm.port, scrub(out.lines().last().unwrap_or("")).chars().take(140).collect::<String>())),
        None => (false, "ssh 를 실행하지 못함".into()),
    }
}

pub fn probe(repo: Option<PathBuf>, docker: Option<PathBuf>) -> Value {
    let mut checks = Vec::new();
    let repo = match repo {
        Some(r) if pc_tool(&r).is_file() => r,
        other => {
            checks.push(check(
                "pc_tool",
                "PC 도구(n2sf.ps1)",
                false,
                other.map(|r| format!("{} 에 deploy\\virtualbox\\n2sf.ps1 없음", r.display())).unwrap_or_else(|| "게이트웨이 코드 폴더 없음".into()),
                "트랙 B 코드 폴더(예: C:\\n2sf\\gateway-hybrid)를 '환경 · 구동' 탭에서 지정하세요.",
                true,
            ));
            return json!({"ready": false, "checks": checks, "cfg": Value::Null});
        }
    };
    checks.push(check("pc_tool", "PC 도구(n2sf.ps1)", true, pc_tool(&repo).display().to_string(), "", true));
    let cfg = match load_config(&repo) {
        Ok(c) => c,
        Err(e) => {
            checks.push(check("config", "VM 접속 설정", false, e, "deploy\\virtualbox\\n2sf.config.json 을 확인하세요.", true));
            return json!({"ready": false, "checks": checks, "cfg": Value::Null});
        }
    };
    checks.push(check("config", "VM 접속 설정", true, format!("{} · control {}", cfg.config_path.display(), cfg.control_url), "", true));
    let ps = find_powershell();
    checks.push(check("powershell", "Windows PowerShell 5.1", ps.is_some(), ps.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "없음".into()), "Windows PowerShell(powershell.exe)이 필요합니다.", true));
    let ssh = find_exe("ssh");
    checks.push(check("ssh", "OpenSSH 클라이언트", ssh.is_some(), ssh.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "없음".into()), "설정 → 앱 → 선택적 기능 → OpenSSH 클라이언트를 추가하세요.", true));
    let key_ok = cfg.ssh_key.is_file();
    checks.push(check("ssh_key", "SSH 열쇠 파일(경로만 확인)", key_ok, cfg.ssh_key.display().to_string(), "가이드 B-4: id_ed25519_n2sf 를 준비하세요(값은 읽지 않습니다).", true));

    // VirtualBox 실행 VM
    let run = running_vms(&cfg);
    let (vb_ok, vb_detail) = match &run {
        Ok(r) => {
            let missing: Vec<&str> = cfg.vms.iter().filter(|v| !r.contains(&v.vbox)).map(|v| v.name.as_str()).collect();
            (missing.is_empty(), if missing.is_empty() { format!("5대 실행 중({})", cfg.vms.iter().map(|v| v.vbox.as_str()).collect::<Vec<_>>().join(", ")) } else { format!("꺼짐: {}", missing.join(", ")) })
        }
        Err(e) => (false, e.clone()),
    };
    checks.push(check("vbox", "VirtualBox VM 5대", vb_ok, vb_detail, "VirtualBox 에서 n2sf-gw·term1·term2·relay·node 를 켜세요(헤드리스 시작).", true));

    // SSH(BatchMode: 앱은 창 없이 돌므로 열쇠 암호를 묻지 못한다)
    let mut ssh_rows = Vec::new();
    if let (Some(ssh), true) = (&ssh, key_ok) {
        let handles: Vec<_> = cfg
            .vms
            .iter()
            .cloned()
            .map(|vm| {
                let (c, s) = (cfg.clone(), ssh.clone());
                std::thread::spawn(move || {
                    let r = ssh_probe(&c, &s, &vm);
                    (vm.name, r)
                })
            })
            .collect();
        for h in handles {
            if let Ok((name, (ok, d))) = h.join() {
                ssh_rows.push(json!({"vm": name, "ok": ok, "detail": d}));
            }
        }
    }
    let ssh_bad: Vec<String> = ssh_rows.iter().filter(|r| r["ok"] != json!(true)).filter_map(|r| r["vm"].as_str().map(String::from)).collect();
    checks.push(check(
        "ssh_vms",
        "SSH 접속(암호 묻지 않음)",
        !ssh_rows.is_empty() && ssh_bad.is_empty(),
        if ssh_rows.is_empty() { "확인 못 함(ssh·열쇠 없음)".into() } else if ssh_bad.is_empty() { format!("{}대 모두 응답", ssh_rows.len()) } else { format!("실패: {}", ssh_bad.join(", ")) },
        "앱은 창 없이 SSH 를 돌립니다. 열쇠에 암호가 있으면 ssh-agent 에 등록(ssh-add)하거나 PowerShell 창에서 n2sf 명령을 직접 쓰세요.",
        true,
    ));

    // 관리망 control → gw core SDPN
    let t0 = Instant::now();
    let snap = http_get(&cfg.control, "/sdpn/api/snapshot?since=999999999", Duration::from_secs(6));
    let rtt = t0.elapsed().as_millis();
    let (ctl_ok, ctl_detail) = match &snap {
        Ok((200, b)) => match serde_json::from_slice::<Value>(b) {
            Ok(v) if v.get("enabled").and_then(Value::as_bool) == Some(true) => (true, format!("SDPN 켜짐 · 이벤트 번호 {} · 응답 {rtt} ms", v.get("last_seq").and_then(Value::as_u64).unwrap_or(0))),
            Ok(_) => (false, "응답은 있으나 SDPN 꺼짐(B-11: sdpn state)".into()),
            Err(_) => (false, "응답 JSON 오류".into()),
        },
        Ok((502, _)) => (false, "control 은 닿지만 gw core 응답 없음(B-9: up)".into()),
        Ok((c, _)) => (false, format!("HTTP {c}")),
        Err(e) => (false, e.clone()),
    };
    checks.push(check("control", "관리망 control SDPN 관제", ctl_ok, format!("{} · {}", cfg.control_url, ctl_detail), "호스트 전용 망(192.168.60.1)과 gw 서비스(B-9 up)를 확인하세요.", true));

    // 토큰 발급용 Docker(n2sf.ps1 은 단말 토큰을 PC 의 Docker 도구 컨테이너로 만든다)
    let (dk_ok, dk_detail) = match &docker {
        Some(d) => {
            let mut c = quiet(d);
            c.args(["image", "inspect", "n2sf-lab:local", "--format", "{{.Id}}"]);
            match capture(c, Duration::from_secs(20)) {
                Some((true, out)) => (true, format!("n2sf-lab:local {}", out.chars().take(19).collect::<String>())),
                Some((false, out)) if out.to_lowercase().contains("no such image") => (false, "엔진은 켜져 있으나 n2sf-lab:local 이미지 없음(B-7 build)".into()),
                Some((false, out)) => (false, format!("Docker 엔진 꺼짐 · {}", out.lines().next().unwrap_or("").chars().take(100).collect::<String>())),
                None => (false, "docker 를 실행하지 못함".into()),
            }
        }
        None => (false, "docker 명령 없음".into()),
    };
    checks.push(check("docker_tool", "토큰 발급 도구(Docker n2sf-lab:local)", dk_ok, dk_detail, "Docker Desktop 을 켜 두세요(sdpn ask·reset 이 단말·관리자 토큰을 이 이미지로 만듭니다).", true));
    let issuer = cfg.pc_state.join("issuer");
    checks.push(check("pc_state", "관리 PC 폴더(dist\\pc-state)", issuer.exists(), cfg.pc_state.display().to_string(), "B-7 build 를 먼저 하세요(토큰 서명 열쇠가 여기 생깁니다).", true));

    let ready = checks.iter().filter(|c| c["required"] == json!(true)).all(|c| c["ok"] == json!(true));
    json!({"ready": ready, "checks": checks, "ssh": ssh_rows, "cfg": cfg.public_view(), "repo": repo.display().to_string()})
}

// ---------------------------------------------------------------- 세션 시작·끝

fn git_head(repo: &Path) -> Option<String> {
    let head = std::fs::read_to_string(repo.join(".git").join("HEAD")).ok()?;
    let head = head.trim();
    if let Some(r) = head.strip_prefix("ref: ") {
        let p = repo.join(".git").join(r);
        if let Ok(h) = std::fs::read_to_string(p) {
            return Some(h.trim().chars().take(12).collect());
        }
        let packed = std::fs::read_to_string(repo.join(".git").join("packed-refs")).ok()?;
        return packed.lines().find(|l| l.ends_with(r)).map(|l| l.chars().take(12).collect());
    }
    Some(head.chars().take(12).collect())
}

pub fn start(app: &AppHandle, repo: PathBuf, label: &str, probe_result: Option<Value>) -> Result<Value, String> {
    if let Some(s) = current() {
        return Ok(s.status());
    }
    let cfg = load_config(&repo)?;
    let dir = rec_dir(app)?;
    let a = app.clone();
    let emit: Emit = Arc::new(move |ev: &str, v: Value| {
        let _ = a.emit(ev, v);
    });
    start_with(cfg, repo, &dir, label, probe_result, emit)
}

/// 설정·녹화 폴더·전달 함수를 받아 세션을 연다(앱과 통합 시험이 같이 쓴다)
pub fn start_with(cfg: VmCfg, repo: PathBuf, dir: &Path, label: &str, probe_result: Option<Value>, emit: Emit) -> Result<Value, String> {
    let mut slot = SESSION.lock().map_err(|_| "세션 잠금 오류")?;
    if let Some(s) = slot.as_ref() {
        return Ok(s.status());
    }
    let name = format!("{}_{}.jsonl", local_stamp(), safe_label(label));
    let file = dir.join(&name);
    let f = File::create(&file).map_err(|e| format!("녹화 파일을 만들지 못함: {e}"))?;
    let rec = Recorder { w: BufWriter::new(f), name: name.clone(), start: Instant::now(), i: 0, kinds: BTreeMap::new() };
    let s = Arc::new(Session {
        emit: emit.clone(),
        cfg: cfg.clone(),
        repo: repo.clone(),
        rec: Mutex::new(rec),
        stop: AtomicBool::new(false),
        closed: AtomicBool::new(false),
        track: Mutex::new(Track::default()),
        hot_until: Mutex::new(Instant::now() + Duration::from_secs(5)),
        file: file.clone(),
        label: label.chars().take(80).collect(),
    });
    s.record(
        "app",
        "session.start",
        json!({
            "format": "n2sf-live-recording/1",
            "label": s.label, "file": name, "local_start": local_stamp(), "wall_start": now_ms(),
            "app_version": env!("CARGO_PKG_VERSION"),
            "repo": repo.display().to_string(), "git_head": git_head(&repo),
            "env": cfg.public_view(),
            "probe": probe_result,
            "principle": "화면의 모든 변화는 관측한 기록(gw core SDPN 이벤트·결정, PC 도구 출력, VirtualBox 상태)에서만 나온다",
        }),
    );
    *slot = Some(s.clone());
    drop(slot);
    let a = s.clone();
    std::thread::spawn(move || tracker_loop(a));
    let b = s.clone();
    std::thread::spawn(move || vbox_loop(b));
    emit("live-session", json!({"active": true, "file": name}));
    Ok(s.status())
}

pub fn stop(_app: &AppHandle, reason: &str) -> Result<Value, String> {
    stop_session(reason)
}

pub fn stop_session(reason: &str) -> Result<Value, String> {
    if STEP_BUSY.load(Ordering::SeqCst) {
        return Err("단계가 실행 중입니다. 끝나거나 취소한 뒤 녹화를 마치세요".into());
    }
    let s = SESSION.lock().map_err(|_| "세션 잠금 오류")?.take().ok_or("녹화 중이 아닙니다")?;
    s.stop.store(true, Ordering::SeqCst);
    let status = s.status();
    let dur = s.rec.lock().map(|r| r.start.elapsed().as_millis() as u64).unwrap_or(0);
    s.record("app", "session.end", json!({"reason": reason, "duration_ms": dur, "records": status["records"], "kinds": status["kinds"], "polls": status["polls"], "poll_errors": status["poll_errors"]}));
    let name = status["file"].clone();
    (s.emit)("live-session", json!({"active": false, "file": name}));
    Ok(json!({"file": name, "duration_ms": dur, "records": status["records"].as_u64().map(|r| r + 1)}))
}

pub fn status() -> Value {
    let step = STEP_ID.lock().ok().and_then(|s| s.clone());
    match current() {
        Some(s) => {
            let mut v = s.status();
            v["step"] = json!(step);
            v
        }
        None => json!({"active": false, "step": step}),
    }
}

// ---------------------------------------------------------------- 단계 실행(PC 도구, 허용 목록만)

fn run_cmd(s: &Arc<Session>, ps: &Path, path_env: &std::ffi::OsStr, args: &[&str], step_id: &str, finally: bool) -> i32 {
    let tool = pc_tool(&s.repo);
    let shown = format!("n2sf {}", args.join(" "));
    s.record("pc-tool", "cmd.start", json!({"step": step_id, "cmd": shown, "args": args, "finally": finally}));
    let t0 = Instant::now();
    let mut c = quiet(ps);
    c.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&tool)
        .args(args)
        .current_dir(plain_path(&s.repo))
        .env("PATH", path_env)
        .env("N2SF_CONFIG", plain_path(&s.cfg.config_path))
        .env("N2SF_NO_BROWSER", "1")
        .env("PYTHONIOENCODING", "utf-8")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match c.spawn() {
        Ok(ch) => ch,
        Err(e) => {
            s.record("pc-tool", "cmd.end", json!({"step": step_id, "cmd": shown, "code": -1, "ms": 0, "error": format!("시작 실패: {e}")}));
            return -1;
        }
    };
    STEP_PID.store(child.id(), Ordering::SeqCst);
    let is_ask = args.len() >= 3 && args[0] == "sdpn" && args[1] == "ask";
    let lines: Arc<Mutex<TermResult>> = Arc::new(Mutex::new(TermResult::default()));
    let (out, err) = (child.stdout.take(), child.stderr.take());
    let pump = |r: Box<dyn Read + Send>, stream: &'static str| {
        let sess = s.clone();
        let lines = lines.clone();
        let step = step_id.to_string();
        std::thread::spawn(move || {
            let mut rd = BufReader::new(r);
            let mut buf = Vec::new();
            while rd.read_until(b'\n', &mut buf).map(|n| n > 0).unwrap_or(false) {
                let line = String::from_utf8_lossy(&buf).trim_end().to_string();
                buf.clear();
                if line.trim().is_empty() {
                    continue;
                }
                let s = &sess;
                let line = scrub(&line);
                s.record("pc-tool", "cmd.out", json!({"step": step, "stream": stream, "line": line}));
                if let Some((vm, ask)) = parse_send_line(&line) {
                    s.set_pending_vm(Some(vm.clone()));
                    s.heat(30);
                    s.record("pc-tool", "term.send", json!({"step": step, "vm": vm, "ask": ask, "detail": "토큰 발급을 마치고 SSH 로 단말 VM 에 질문을 보낸다"}));
                }
                if let Some(att) = parse_attack_line(&line) {
                    s.record("pc-tool", "attack.state", json!({"step": step, "attack": att, "on": att.is_some()}));
                }
                if let Ok(mut t) = lines.lock() {
                    t.feed(&line);
                }
            }
        })
    };
    let h1 = out.map(|o| pump(Box::new(o), "out"));
    let h2 = err.map(|e| pump(Box::new(e), "err"));
    for h in [h1, h2].into_iter().flatten() {
        let _ = h.join();
    }
    let code = child.wait().ok().and_then(|st| st.code()).unwrap_or(-1);
    STEP_PID.store(0, Ordering::SeqCst);
    let ms = t0.elapsed().as_millis() as u64;
    if is_ask {
        let r = lines.lock().map(|t| t.clone()).unwrap_or_default();
        if !r.is_empty() {
            s.record("pc-tool", "term.result", r.to_json(args.get(3).copied().unwrap_or("term1"), args[2]));
        }
        s.set_pending_vm(None);
    }
    s.record("pc-tool", "cmd.end", json!({"step": step_id, "cmd": shown, "code": code, "ms": ms, "cancelled": !finally && STEP_CANCEL.load(Ordering::SeqCst)}));
    code
}

pub fn run_step(app: &AppHandle, repo: PathBuf, id: &str, path_env: std::ffi::OsString) -> Result<Value, String> {
    let def = step_by_id(id).ok_or("알 수 없는 단계")?;
    let ps = find_powershell().ok_or("Windows PowerShell(powershell.exe)을 찾지 못함")?;
    if !pc_tool(&repo).is_file() {
        return Err("deploy\\virtualbox\\n2sf.ps1 이 없습니다(트랙 B 코드 폴더를 지정하세요)".into());
    }
    let s = match current() {
        Some(s) => s,
        None => {
            start(app, repo.clone(), "vm-scenario", None)?;
            current().ok_or("녹화를 시작하지 못함")?
        }
    };
    run_step_in(s, def, ps, path_env)
}

/// 열린 세션에서 한 단계를 실행한다(백그라운드 스레드). 앱과 통합 시험이 같이 쓴다
pub fn run_step_in(s: Arc<Session>, def: &'static StepDef, ps: PathBuf, path_env: std::ffi::OsString) -> Result<Value, String> {
    if def.gate == Gate::NotQuarantined {
        match s.quarantined_now() {
            Some(n) if n > 0 => {
                s.record("app", "step.refused", json!({"step": def.id, "reason": "격리 중인 단말이 있다", "detail": "관제 04 카드에서 관리자 A '해제 요청' → 관리자 B '승인' 을 먼저 하세요. 해제 이벤트(approve_resume)가 관측되면 실행할 수 있습니다"}));
                return Err(format!("격리된 단말이 {n}대 있습니다. 관제 04 카드에서 관리자 A 해제 요청 → 관리자 B 승인을 먼저 하세요(해제가 관측되면 실행 가능)"));
            }
            None => return Err("아직 gw 관측값이 없습니다. 관리망 연결을 확인하세요".into()),
            _ => {}
        }
    }
    if STEP_BUSY.swap(true, Ordering::SeqCst) {
        return Err("다른 단계가 실행 중입니다".into());
    }
    STEP_CANCEL.store(false, Ordering::SeqCst);
    if let Ok(mut g) = STEP_ID.lock() {
        *g = Some(def.id.to_string());
    }
    s.heat(30);
    std::thread::spawn(move || {
        let t0 = Instant::now();
        s.record("app", "step.start", json!({"step": def.id, "group": def.group, "title": def.title, "expect": def.expect, "cmds": def.cmds.iter().chain(def.finally.iter()).map(|c| c.join(" ")).collect::<Vec<_>>()}));
        let mut codes = Vec::new();
        for c in def.cmds {
            if STEP_CANCEL.load(Ordering::SeqCst) {
                break;
            }
            codes.push(run_cmd(&s, &ps, &path_env, c, def.id, false));
        }
        for c in def.finally {
            codes.push(run_cmd(&s, &ps, &path_env, c, def.id, true));
        }
        let cancelled = STEP_CANCEL.load(Ordering::SeqCst);
        let ok = !cancelled && codes.iter().all(|c| *c == 0) && codes.len() == def.cmds.len() + def.finally.len();
        s.heat(6);
        s.record("app", "step.end", json!({"step": def.id, "ok": ok, "cancelled": cancelled, "codes": codes, "ms": t0.elapsed().as_millis() as u64}));
        if let Ok(mut g) = STEP_ID.lock() {
            *g = None;
        }
        STEP_BUSY.store(false, Ordering::SeqCst);
        (s.emit)("live-step-done", json!({"step": def.id, "ok": ok, "cancelled": cancelled}));
    });
    Ok(json!({"step": def.id, "started": true}))
}

pub fn cancel_step() -> Result<(), String> {
    if !STEP_BUSY.load(Ordering::SeqCst) {
        return Err("실행 중인 단계가 없습니다".into());
    }
    STEP_CANCEL.store(true, Ordering::SeqCst);
    let pid = STEP_PID.load(Ordering::SeqCst);
    if let Some(s) = current() {
        s.record("app", "step.cancel", json!({"pid": pid, "detail": "사용자가 취소. 실행 중인 명령(과 그 SSH)을 끝내고, 정리 명령(attack off 등)은 그대로 돈다"}));
    }
    if pid != 0 {
        // 자식(ssh, docker)까지 함께 끝낸다
        let mut c = quiet(Path::new("taskkill.exe"));
        c.args(["/PID", &pid.to_string(), "/T", "/F"]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        let _ = c.status();
    }
    Ok(())
}

pub fn note(text: &str) -> Result<(), String> {
    let s = current().ok_or("녹화 중이 아닙니다")?;
    let t: String = text.trim().chars().take(300).collect();
    if t.is_empty() {
        return Err("내용이 없습니다".into());
    }
    s.record("operator", "note", json!({"text": t}));
    Ok(())
}

// ---------------------------------------------------------------- 녹화 목록·읽기·내보내기

pub fn list(app: &AppHandle) -> Result<Value, String> {
    let dir = rec_dir(app)?;
    let mut rows = Vec::new();
    for e in std::fs::read_dir(&dir).map_err(|e| e.to_string())?.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !valid_rec_name(&name) {
            continue;
        }
        let meta = e.metadata().ok();
        let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let mut label = Value::Null;
        let mut first_wall = Value::Null;
        let mut end: Option<Value> = None;
        let mut count = 0u64;
        let mut last_t = 0.0f64;
        let mut requests = 0u64;
        if let Ok(f) = File::open(e.path()) {
            for line in BufReader::new(f).lines().map_while(Result::ok) {
                count += 1;
                if let Ok(v) = serde_json::from_str::<Value>(&line) {
                    last_t = v.get("t").and_then(Value::as_f64).unwrap_or(last_t);
                    match v.get("kind").and_then(Value::as_str) {
                        Some("session.start") => {
                            label = v["data"]["label"].clone();
                            first_wall = v["wall"].clone();
                        }
                        Some("session.end") => end = Some(v["data"].clone()),
                        Some("sdpn.decision") => requests += 1,
                        _ => {}
                    }
                }
            }
        }
        let active = current().map(|s| s.file.file_name().map(|n| n.to_string_lossy() == name).unwrap_or(false)).unwrap_or(false);
        rows.push(json!({"name": name, "size": size, "label": label, "wall_start": first_wall, "records": count, "duration_ms": last_t, "requests": requests, "complete": end.is_some(), "active": active}));
    }
    rows.sort_by(|a, b| b["name"].as_str().cmp(&a["name"].as_str()));
    Ok(json!({"dir": dir.display().to_string(), "items": rows}))
}

pub fn load(app: &AppHandle, name: &str) -> Result<Value, String> {
    if !valid_rec_name(name) {
        return Err("녹화 파일 이름이 올바르지 않습니다".into());
    }
    let p = rec_dir(app)?.join(name);
    Ok(json!({"name": name, "records": load_path(&p)?}))
}

pub fn load_path(p: &Path) -> Result<Vec<Value>, String> {
    let f = File::open(p).map_err(|e| format!("녹화를 열지 못함: {e}"))?;
    let mut out = Vec::new();
    for line in BufReader::new(f).lines().map_while(Result::ok) {
        if let Ok(v) = serde_json::from_str::<Value>(&line) {
            out.push(v);
        }
    }
    Ok(out)
}

/// 녹화를 혼자 열리는 HTML 재생기 한 파일로 만든다(같은 재생 코드 tracker.js·tracker.css 를 그대로 넣는다)
pub fn export_html(app: &AppHandle, name: &str) -> Result<String, String> {
    let data = load(app, name)?;
    let html = build_player_html(name, &data["records"]);
    let out = rec_dir(app)?.join(name.trim_end_matches(".jsonl").to_string() + ".html");
    std::fs::write(&out, html).map_err(|e| format!("내보내기 실패: {e}"))?;
    Ok(out.display().to_string())
}

pub fn build_player_html(name: &str, records: &Value) -> String {
    // JSON 안의 '<' 는 문자열 안에서만 나온다 → \u003c 로 바꾸면 </script> 로 끊기지 않는다
    let data = records.to_string().replace('<', "\\u003c");
    let title: String = name.chars().filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c)).collect();
    format!(
        "<!doctype html>\n<html lang=\"ko\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:\">\n\
<title>N2SF 실환경 런타임 녹화 · {title}</title>\n<style>\nhtml,body{{margin:0;height:100%;}}\n{css}\n</style>\n</head>\n<body class=\"trk-standalone\">\n\
<div id=\"trkRoot\" class=\"trk-root\"></div>\n<script type=\"application/json\" id=\"trkData\">{data}</script>\n<script>\n{js}\n</script>\n\
<script>\n(function(){{var recs=JSON.parse(document.getElementById('trkData').textContent);var t=N2SFTracker.create(document.getElementById('trkRoot'),{{standalone:true,title:{title_js}}});t.loadRecording(recs,{title_js});var m=/[#&]t=(\\d+(?:\\.\\d+)?)/.exec(location.hash);if(m)t.seek(Number(m[1]));}})();\n</script>\n</body>\n</html>\n",
        title = title,
        css = TRACKER_CSS,
        data = data,
        js = TRACKER_JS.replace("</script", "<\\/script"),
        title_js = Value::String(title.clone()),
    )
}

pub fn reveal(app: &AppHandle, name: Option<String>) -> Result<(), String> {
    let dir = rec_dir(app)?;
    let target = match name {
        Some(n) => {
            let ok = (valid_rec_name(&n) || (n.ends_with(".html") && valid_rec_name(&(n.trim_end_matches(".html").to_string() + ".jsonl")))) && dir.join(&n).is_file();
            if !ok {
                return Err("파일이 없습니다".into());
            }
            Some(dir.join(n))
        }
        None => None,
    };
    #[cfg(windows)]
    {
        let mut c = Command::new("explorer.exe");
        match &target {
            Some(p) => {
                c.arg(format!("/select,{}", p.display()));
            }
            None => {
                c.arg(&dir);
            }
        }
        c.spawn().map(|_| ()).map_err(|e| e.to_string())
    }
    #[cfg(not(windows))]
    {
        let _ = target;
        Err("Windows 에서만 지원".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_env_like_powershell() {
        let get = |k: &str| if k == "USERPROFILE" { Some(r"C:\Users\lab".to_string()) } else { None };
        assert_eq!(expand_env_with(r"%USERPROFILE%\.ssh\id", &get), r"C:\Users\lab\.ssh\id");
        assert_eq!(expand_env_with("%NOPE%/x", &get), "%NOPE%/x");
        assert_eq!(expand_env_with("100% done", &get), "100% done");
    }

    #[test]
    fn parses_control_url() {
        assert_eq!(parse_http_url("http://192.168.60.10:8087"), Some(HostPort { host: "192.168.60.10".into(), port: 8087, prefix: String::new() }));
        assert_eq!(parse_http_url("http://127.0.0.1:18087/"), Some(HostPort { host: "127.0.0.1".into(), port: 18087, prefix: String::new() }));
        assert_eq!(parse_http_url("http://gw.lab/ctl/").map(|h| (h.port, h.prefix)), Some((80, "/ctl".into())));
        assert!(parse_http_url("https://x:1").is_none());
        assert!(parse_http_url("http://user@x:1").is_none());
        assert!(parse_http_url("http://x y:1").is_none());
    }

    #[test]
    fn parses_the_repo_config() {
        let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let file = repo.join("deploy/virtualbox/n2sf.config.json");
        let cfg = parse_config(&std::fs::read_to_string(&file).unwrap(), &repo, &file).unwrap();
        assert_eq!(cfg.control_url, "http://192.168.60.10:8087");
        assert_eq!(cfg.vms.iter().map(|v| (v.name.as_str(), v.port)).collect::<Vec<_>>(), vec![("gw", 2231), ("relay", 2234), ("node", 2235), ("term1", 2232), ("term2", 2233)]);
        assert_eq!(cfg.vms[0].vbox, "n2sf-gw");
        assert!(cfg.ssh_key.is_absolute() || cfg.ssh_key.to_string_lossy().contains("%USERPROFILE%"));
        assert!(cfg.pc_state.ends_with("pc-state"));
    }

    #[test]
    fn http_response_plain_and_chunked() {
        let r = b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\ncontent-type: application/json\r\n\r\n{\"a\"}trailing";
        assert_eq!(parse_http_response(r).unwrap(), (200, b"{\"a\"}".to_vec()));
        let c = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n3;x=y\r\n:1}\r\n0\r\n\r\n";
        assert_eq!(parse_http_response(c).unwrap(), (200, b"{\"a\":1}".to_vec()));
        assert!(parse_http_response(b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\nabc").is_err());
        assert!(parse_http_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n").is_err());
        assert_eq!(parse_http_response(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").unwrap().0, 502);
    }

    #[test]
    fn scrubs_tokens_but_keeps_text() {
        let jwt = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ1c2VyLTAwMSJ9.c2lnbmF0dXJlLXZhbHVl";
        assert_eq!(scrub(&format!("tok {jwt} 끝")), "tok [토큰 가림] 끝");
        assert_eq!(scrub(&format!("N2SF_TOKEN={jwt}")), "N2SF_TOKEN=[가림]");
        assert_eq!(scrub("N2SF_TOKEN_EXPERIMENTER=abc def"), "N2SF_TOKEN_EXPERIMENTER=[가림] def");
        assert_eq!(scrub("Authorization: Bearer abc.def"), "Authorization: Bearer [가림]");
        assert_eq!(scrub("-----BEGIN OPENSSH PRIVATE KEY-----"), "[열쇠 줄 가림]");
        let plain = "판정 : PASS (허용)   등급: O   경로: ohttp · eyJ 짧음";
        assert_eq!(scrub(plain), plain);
        let mut v = json!({"a": [format!("x {jwt}")], "b": {"c": "N2SF_TOKEN=zz"}, "n": 1});
        scrub_value(&mut v);
        assert_eq!(v, json!({"a": ["x [토큰 가림]"], "b": {"c": "N2SF_TOKEN=[가림]"}, "n": 1}));
    }

    #[test]
    fn parses_terminal_answer_block() {
        let mut r = TermResult::default();
        for l in [
            "  판정 : PASS (허용)   등급: O   경로: ohttp",
            "  코드 : ",
            "  SDPN : ALLOW_EXT · 처리 목적지 ext-ai · 단말 신뢰도 1.0",
            "  근거 : n",
            "  응답 : The main purpose of a firewall is to block",
        ] {
            r.feed(l);
        }
        assert_eq!(r.action.as_deref(), Some("PASS"));
        assert_eq!(r.grade.as_deref(), Some("O"));
        assert_eq!(r.transport.as_deref(), Some("ohttp"));
        assert!(r.codes.is_empty());
        assert_eq!(r.decision.as_deref(), Some("ALLOW_EXT"));
        assert_eq!(r.dest.as_deref(), Some("ext-ai"));
        assert_eq!(r.trust, Some(1.0));
        assert!(r.answer.unwrap().starts_with("The main purpose"));
        let mut b = TermResult::default();
        b.feed("판정 : BLOCK (차단)   등급: O   경로: -");
        b.feed("코드 : B-RSK, D-X");
        b.feed("SDPN : BLOCK · 처리 목적지 - · 단말 신뢰도 0.44");
        assert_eq!(b.codes, vec!["B-RSK", "D-X"]);
        assert_eq!(b.dest, None);
        assert_eq!(b.transport, None);
        assert_eq!(b.trust, Some(0.44));
    }

    #[test]
    fn strips_extended_length_prefix_for_powershell() {
        assert_eq!(plain_path(Path::new(r"\\?\C:\n2sf\gateway-hybrid")), PathBuf::from(r"C:\n2sf\gateway-hybrid"));
        assert_eq!(plain_path(Path::new(r"\\?\UNC\srv\share\x")), PathBuf::from(r"\\srv\share\x"));
        assert_eq!(plain_path(Path::new(r"C:\a")), PathBuf::from(r"C:\a"));
        assert!(!pc_tool(Path::new(r"\\?\C:\r")).to_string_lossy().starts_with(r"\\?"));
    }

    #[test]
    fn parses_pc_tool_marker_lines() {
        assert_eq!(parse_send_line("term2 에서 질문 INJ2"), Some(("term2".into(), "INJ2".into())));
        assert_eq!(parse_send_line("gw 에서 질문 O"), None);
        assert_eq!(parse_attack_line("공격 R05 켜짐: 응답 끝에 위협 문구"), Some(Some("R05".into())));
        assert_eq!(parse_attack_line("공격 훅을 모두 껐다(relay·relay_b·node normal)"), Some(None));
        assert_eq!(parse_attack_line("공격 대상 없음"), None);
        assert_eq!(parse_runningvms("\"n2sf-gw\" {1234}\n\"n2sf-term1\" {5}\n"), vec!["n2sf-gw", "n2sf-term1"]);
    }

    #[test]
    fn recording_names_stay_in_the_folder() {
        assert!(valid_rec_name("20261214-101500_E1-E10.jsonl"));
        assert!(!valid_rec_name("../x.jsonl"));
        assert!(!valid_rec_name("a/b.jsonl"));
        assert!(!valid_rec_name("x.json"));
        assert!(!valid_rec_name(".jsonl"));
        assert_eq!(safe_label("E-1 ~ E-10 실험"), "E-1---E-10");
        assert_eq!(safe_label("실험"), "vm");
        assert_eq!(local_stamp().len(), 15);
    }

    #[test]
    fn every_step_is_a_known_pc_tool_command() {
        let known = ["up", "down", "status", "check", "sdpn", "attack", "token", "clip", "audit"];
        let mut ids = HashSet::new();
        for s in STEPS {
            assert!(ids.insert(s.id), "중복 단계 {}", s.id);
            for c in s.cmds.iter().chain(s.finally.iter()) {
                assert!(known.contains(&c[0]), "{} 의 {:?}", s.id, c);
                assert!(c.iter().all(|a| a.chars().all(|ch| ch.is_ascii_alphanumeric())), "인자는 영숫자만: {:?}", c);
            }
        }
        for e in ["E-1", "E-2", "E-3", "E-4", "E-5", "E-6", "E-7", "E-8", "E-10", "B-11"] {
            assert!(step_by_id(e).is_some(), "{e}");
        }
        assert!(step_by_id("E-3").unwrap().finally.iter().any(|c| c == &["attack", "off"]));
        // 공격 훅을 켜는 단계는 끝나면 반드시 끈다. 표본 강제도 켠 채로 두지 않는다
        for s in STEPS {
            if s.cmds.iter().any(|c| c[0] == "attack" && c.len() == 2 && c[1] != "off" && c[1] != "status") {
                assert!(s.finally.iter().any(|c| c == &["attack", "off"]), "{} 은 attack off 로 끝나야 한다", s.id);
            }
            if s.cmds.iter().any(|c| c == &["audit", "force", "on"]) {
                assert!(s.finally.iter().any(|c| c == &["audit", "force", "off"]), "{}", s.id);
            }
        }
        for e in ["I-1", "I-2", "I-3", "I-4", "D-1", "D-4"] {
            assert!(step_by_id(e).is_some(), "{e}");
        }
    }

    #[test]
    fn slim_state_keeps_integrity_counts_and_audit_summary_only() {
        let snap = json!({
            "enabled": true, "kpis": {"total": 2},
            "integrity": {"counts": {"checked": 2, "evidence_ok": 1, "evidence_fail": 1}, "dp": {"sampled": 1, "results": {"A-OK": 1}}},
            "dp_audit": {"available": true, "enabled": true, "rate": 0.05, "registry_active": 0, "registry": [{"dp_reg_id": "dp-gpt2", "active": false}],
                         "excluded_by": {"not_registered": 3}, "errors": 2, "extra": "버림"},
        });
        let st = slim_state(&snap);
        assert_eq!(st["integrity"]["counts"]["evidence_fail"], 1);
        assert_eq!(st["dp_audit"]["excluded_by"]["not_registered"], 3);
        assert!(st["dp_audit"].get("extra").is_none() && st["dp_audit"].get("errors").is_none());
        assert!(slim_state(&json!({"enabled": true}))["dp_audit"].is_null());
    }

    #[test]
    fn exported_player_cannot_be_cut_by_recorded_text() {
        let recs = json!([{"i":1,"t":0.0,"kind":"cmd.out","data":{"line":"</script><script>alert(1)</script>"}}]);
        let html = build_player_html("20261214-000000_x.jsonl", &recs);
        let data_start = html.find("id=\"trkData\">").unwrap() + "id=\"trkData\">".len();
        let data_end = html[data_start..].find("</script>").unwrap() + data_start;
        let seg = &html[data_start..data_end];
        assert!(!seg.contains('<') && seg.contains("alert(1)"));
        assert!(html.contains("N2SFTracker.create"));
    }

    // ------------------------------------------------------------ 통합 시험(기본은 건너뜀)
    // 실제 SDPN 엔진(backend/gateway/sdpn/state.py)을 쓰는 Python 테스트 모드 서버를 control 대역으로 두고
    // 추적기·녹화기·PC 도구 실행 경로를 끝까지 돌린다. 실제 5-VM 이 아니다(단계 시간도 테스트 모드의 고정값).
    //   python -m lab.tools.test_mode --port 18187 --no-seed
    //   N2SF_IT_CONTROL=http://127.0.0.1:18187 N2SF_IT_OUT=<폴더> cargo test -- --ignored standin
    fn step_busy() -> bool {
        STEP_BUSY.load(Ordering::SeqCst)
    }

    fn post(hp: &HostPort, path: &str, body: &str) -> u16 {
        let mut s = TcpStream::connect((hp.host.as_str(), hp.port)).unwrap();
        write!(s, "POST {path} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", hp.host, hp.port, body.len()).unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).unwrap();
        parse_http_response(&buf).unwrap().0
    }

    static IT_STATUS: StepDef = StepDef { id: "IT-STATUS", group: "시험", title: "PC 도구로 SDPN 요약 읽기", expect: "SDPN 요약 줄", cmds: &[&["sdpn", "status"]], finally: &[], gate: Gate::None, confirm: None };
    static IT_E8: StepDef = StepDef { id: "IT-E8", group: "시험", title: "격리 중 E-8 막힘 확인", expect: "거부", cmds: &[&["sdpn", "status"]], finally: &[], gate: Gate::NotQuarantined, confirm: None };

    #[test]
    #[ignore]
    fn standin_control_session_is_tracked_and_recorded() {
        let url = std::env::var("N2SF_IT_CONTROL").expect("N2SF_IT_CONTROL=http://127.0.0.1:18187");
        let out = PathBuf::from(std::env::var("N2SF_IT_OUT").expect("N2SF_IT_OUT=<폴더>"));
        std::fs::create_dir_all(&out).unwrap();
        let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..").canonicalize().unwrap();
        let mut cfg = load_config(&repo).unwrap();
        cfg.control_url = url.clone();
        cfg.control = parse_http_url(&url).unwrap();
        cfg.vbox_manage = out.join("no-virtualbox-here.exe");
        // PC 도구도 같은 대역 control 을 보게 한다(설정 파일은 시험 폴더에)
        let mut raw: Value = serde_json::from_str(std::fs::read_to_string(&cfg.config_path).unwrap().trim_start_matches('\u{feff}')).unwrap();
        raw["control_url"] = json!(url);
        let cfg_file = out.join("n2sf.standin.config.json");
        std::fs::write(&cfg_file, raw.to_string()).unwrap();
        std::env::set_var("N2SF_CONFIG", &cfg_file);

        let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        let emit: Emit = Arc::new(move |ev: &str, v: Value| {
            if ev == "live-rec" {
                seen2.lock().unwrap().push(v["kind"].as_str().unwrap_or("").to_string());
            }
        });
        let probe = json!({"ready": false, "note": "LOCAL STAND-IN: Python 테스트 모드(실제 SDPN 엔진 state.py) · 실제 5-VM 아님 · 단계 시간은 테스트 모드 고정값"});
        let st = start_with(cfg.clone(), repo.clone(), &out, "STANDIN-python-test-mode", Some(probe), emit).unwrap();
        let file = out.join(st["file"].as_str().unwrap());
        let s = current().unwrap();
        std::thread::sleep(Duration::from_millis(1600));
        let ps = find_powershell().expect("powershell.exe");
        let path_env = std::env::var_os("PATH").unwrap();

        for step in ["ext", "sint", "rthr", "rst", "brsk", "brsk", "qrn"] {
            s.record("operator", "note", json!({"text": format!("대역 서버에 /test/step {step} 요청(실제 VM 아님)")}));
            assert_eq!(post(&cfg.control, "/test/step", &format!("{{\"step\":\"{step}\"}}")), 200);
            std::thread::sleep(Duration::from_millis(1300));
        }
        // 격리 중이면 E-8 같은 단계는 막힌다(관측값 기준)
        let refused = run_step_in(s.clone(), &IT_E8, ps.clone(), path_env.clone());
        assert!(refused.is_err(), "격리 중인데 열림: {refused:?}");
        // 실제 PC 도구(n2sf.ps1 sdpn status)가 같은 control 을 읽는다
        run_step_in(s.clone(), &IT_STATUS, ps.clone(), path_env.clone()).unwrap();
        let t0 = Instant::now();
        while step_busy() && t0.elapsed() < Duration::from_secs(90) {
            std::thread::sleep(Duration::from_millis(200));
        }
        assert!(!step_busy());
        s.record("operator", "note", json!({"text": "대역 서버에 /test/step rel 요청(관리자 A 요청 → B 승인, 실제 VM 아님)"}));
        assert_eq!(post(&cfg.control, "/test/step", "{\"step\":\"rel\"}"), 200);
        std::thread::sleep(Duration::from_millis(2500));
        let end = stop_session("통합 시험 끝").unwrap();
        assert!(end["records"].as_u64().unwrap() > 20);

        let recs = load_path(&file).unwrap();
        let kinds: Vec<&str> = recs.iter().map(|r| r["kind"].as_str().unwrap()).collect();
        assert_eq!(kinds.first(), Some(&"session.start"));
        assert_eq!(kinds.last(), Some(&"session.end"));
        for k in ["link", "sdpn.baseline", "sdpn.event", "sdpn.decision", "sdpn.terminals", "sdpn.state", "step.refused", "step.start", "cmd.start", "cmd.out", "cmd.end", "step.end", "note"] {
            assert!(kinds.contains(&k), "{k} 없음: {kinds:?}");
        }
        let types: HashSet<&str> = recs.iter().filter(|r| r["kind"] == "sdpn.event").filter_map(|r| r["data"]["type"].as_str()).collect();
        for t in ["score.calculated", "route.decided", "request.completed", "threat.detected", "enforcement.requested", "governance.updated"] {
            assert!(types.contains(t), "{t} 없음: {types:?}");
        }
        assert_eq!(recs.iter().filter(|r| r["kind"] == "sdpn.decision").count(), 7);
        let codes: Vec<String> = recs.iter().filter(|r| r["kind"] == "sdpn.decision").map(|r| r["data"]["codes"].to_string()).collect();
        assert!(codes.iter().any(|c| c.contains("S-QRN")), "{codes:?}");
        assert!(recs.iter().any(|r| r["kind"] == "cmd.out" && r["data"]["line"].as_str().unwrap_or("").contains("SDPN 요약")));
        assert!(recs.iter().any(|r| r["kind"] == "cmd.end" && r["data"]["code"] == 0));
        assert!(recs.iter().any(|r| r["kind"] == "step.end" && r["data"]["ok"] == true));
        // 시간은 늘기만 하고 번호는 1 씩
        for w in recs.windows(2) {
            assert!(w[1]["t"].as_f64() >= w[0]["t"].as_f64());
            assert_eq!(w[1]["i"].as_u64().unwrap(), w[0]["i"].as_u64().unwrap() + 1);
        }
        // 화면으로 보낸 것과 파일이 같다(session.end 포함)
        assert_eq!(seen.lock().unwrap().len(), recs.len());
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(!text.contains("eyJ") && !text.contains("request_ref_full"));
        let html = build_player_html(file.file_name().unwrap().to_str().unwrap(), &Value::Array(recs));
        std::fs::write(file.with_extension("html"), html).unwrap();
    }
}
