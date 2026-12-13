//! VirtualBox 관리망 연결. 기존 VM을 조회하며 PC Compose 명령을 실행하지 않는다.
use super::{get_from, http_get, Check, Report, BUSY};
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};

pub const DASHBOARD: &str = "http://192.168.60.10:8087/sdpn/";
static VM: AtomicBool = AtomicBool::new(false);

pub fn init() {
    VM.store(std::env::args_os().any(|a| a == "--vm"), Ordering::SeqCst);
}

pub fn active() -> bool {
    VM.load(Ordering::SeqCst)
}

pub fn require_local() -> Result<(), String> {
    if active() {
        return Err("VirtualBox 연결 중에는 PC 구동 작업을 실행할 수 없습니다.".into());
    }
    Ok(())
}

#[tauri::command]
pub fn vm_mode(enabled: Option<bool>) -> Result<bool, String> {
    if let Some(enable) = enabled {
        if BUSY.load(Ordering::SeqCst) || super::test_mode::status()["active"] == true {
            return Err("실행 중인 작업이나 테스트 모드를 먼저 종료하세요.".into());
        }
        VM.store(enable, Ordering::SeqCst);
    }
    Ok(active())
}

fn json(response: Option<(u16, String)>) -> Value {
    match response {
        Some((200, body)) => serde_json::from_str(&body).unwrap_or_default(),
        _ => Value::Null,
    }
}

pub fn check() -> Report {
    let addr = SocketAddr::from(([192, 168, 60, 10], 8087));
    let health = json(get_from(addr, "/sdpn/api/system-health"));
    let term = json(http_get(8090, "/api/info"));
    let terminal = term["session"].is_object() && term.get("terminal").is_some();
    report(&health, terminal)
}

fn report(health: &Value, terminal: bool) -> Report {
    let guard = &health["sdpn"]["n2sf_guard"];
    let control = health["control"]["ok"] == true && health["test_mode"] != true;
    let core = health["core"]["ok"] == true && health["core"]["detail"]["device_mtls"] == true;
    let sdpn = health["sdpn"]["ok"] == true && guard["transport"] == "mtls";
    let rows = guard["devices"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let verified = rows
        .iter()
        .filter(|d| d["synced"] == true && d["fresh"] == true)
        .count();
    let synced = guard["synced"] == true && verified == rows.len() && verified > 0;
    let checks = vec![
        Check {
            id: "dashboard",
            group: "env",
            label: "관리망 콘솔",
            ok: control,
            detail: DASHBOARD.into(),
            fix: "게이트웨이 VM과 관리망 연결을 확인하세요.".into(),
            action: None,
        },
        Check {
            id: "termui",
            group: "env",
            label: "업무 단말",
            ok: terminal,
            detail: super::TERMUI_URL.into(),
            fix: "관리 PC에서 n2sf.ps1 ui로 단말 연결을 시작하세요.".into(),
            action: None,
        },
        Check {
            id: "core",
            group: "stack",
            label: "게이트웨이 Core",
            ok: core,
            detail: "단말 인증서 검증(mTLS)".into(),
            fix: "Core 상태와 단말 인증서 설정을 확인하세요.".into(),
            action: None,
        },
        Check {
            id: "sdpn",
            group: "stack",
            label: "SDPN 관제",
            ok: sdpn,
            detail: "단말별 mTLS 보고".into(),
            fix: "VM의 SDPN 활성화와 적용 보고 설정을 확인하세요.".into(),
            action: None,
        },
        Check {
            id: "guard",
            group: "stack",
            label: "단말 방화벽",
            ok: synced,
            detail: format!("동기화 {verified}/{}", rows.len()),
            fix: "실시간 관제에서 단말별 지시, 적용 결과와 보고 시각을 확인하세요.".into(),
            action: None,
        },
    ];
    // 보고 지연·단말 연결 장애를 관제할 수 있도록 대시보드 접근과 개별 상태를 구분한다.
    Report {
        repo: None,
        env_ready: control,
        engine_ready: false,
        stack_ready: control && core && sdpn,
        busy: false,
        checks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn vm_is_not_the_embedded_demo_or_a_non_mtls_stack() {
        let mut h = json!({
            "control":{"ok":true}, "core":{"ok":true, "detail":{"device_mtls":true}},
            "sdpn":{"ok":true,"n2sf_guard":{"transport":"mtls","synced":true,
                "devices":[{"synced":true,"fresh":true},{"synced":true,"fresh":true}]}}
        });
        let r = report(&h, false);
        assert!(r.stack_ready && r.checks.iter().any(|c| c.id == "guard" && c.ok));
        assert!(r.checks.iter().any(|c| c.id == "termui" && !c.ok));
        h["sdpn"]["n2sf_guard"]["devices"][0]["fresh"] = json!(false);
        assert!(report(&h, true)
            .checks
            .iter()
            .any(|c| c.id == "guard" && !c.ok));
        h["test_mode"] = json!(true);
        assert!(!report(&h, true).stack_ready);
        h["test_mode"] = json!(false);
        h["core"]["detail"]["device_mtls"] = json!(false);
        assert!(!report(&h, true).stack_ready);
        assert!(!report(&Value::Null, true).stack_ready);
    }
}
