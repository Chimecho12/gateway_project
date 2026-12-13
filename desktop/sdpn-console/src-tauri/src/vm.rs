//! VirtualBox 관리망 연결. 기존 VM을 조회하며 PC Compose 명령을 실행하지 않는다.
use super::{get_from, http_get, Check, Report, BUSY};
use serde::Deserialize;
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use tauri::async_runtime::Mutex;
use tauri::webview::{NewWindowResponse, WebviewBuilder};
use tauri::{LogicalPosition, LogicalSize, Manager, Rect, Url, WebviewUrl, Window};

pub const DASHBOARD: &str = "http://192.168.60.10:8087/sdpn/";
static VM: AtomicBool = AtomicBool::new(false);
const TERMINAL_PANEL: &str = "vm-terminal-panel";
// 생성 중에 탭을 닫거나 PC 모드로 전환해도 단말이 뒤늦게 나타나지 않게 한다.
static PANEL_LOCK: Mutex<()> = Mutex::const_new(());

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
pub async fn vm_mode(window: Window, enabled: Option<bool>) -> Result<bool, String> {
    let _guard = PANEL_LOCK.lock().await;
    if let Some(enable) = enabled {
        if BUSY.load(Ordering::SeqCst) || super::test_mode::status()["active"] == true {
            return Err("실행 중인 작업이나 테스트 모드를 먼저 종료하세요.".into());
        }
        if !enable {
            if let Some(panel) = window.get_webview(TERMINAL_PANEL) {
                panel.close().map_err(|e| e.to_string())?;
            }
        }
        VM.store(enable, Ordering::SeqCst);
    }
    Ok(active())
}

#[derive(Deserialize)]
pub struct PanelBounds {
    x: f64,
    y: f64,
    width: f64,
    height: f64,
}

impl PanelBounds {
    fn rect(self, viewport: LogicalSize<f64>) -> Result<Rect, String> {
        let width = self.width.min(viewport.width - self.x);
        let height = self.height.min(viewport.height - self.y);
        if ![self.x, self.y, self.width, self.height]
            .iter()
            .all(|v| v.is_finite())
            || self.x < 0.0
            || self.y < 0.0
            || width < 1.0
            || height < 1.0
        {
            return Err("업무 단말 표시 영역을 확인하세요.".into());
        }
        Ok(Rect {
            position: LogicalPosition::new(self.x, self.y).into(),
            size: LogicalSize::new(width, height).into(),
        })
    }
}

fn terminal_navigation(url: &Url) -> bool {
    url.scheme() == "http"
        && url.host_str() == Some("127.0.0.1")
        && url.port() == Some(8090)
        && url.username().is_empty()
        && url.password().is_none()
}

// Windows의 WebView2 생성은 비동기 명령에서 수행한다. 단말은 독립된 최상위 문서이므로
// 서버의 프레임 차단 및 로그인 쿠키 정책을 그대로 유지한다.
#[tauri::command]
pub async fn vm_terminal_panel(
    window: Window,
    bounds: Option<PanelBounds>,
    reload: bool,
) -> Result<(), String> {
    let _guard = PANEL_LOCK.lock().await;
    if !active() {
        return Err("VirtualBox 연결 모드에서만 업무 단말 패널을 열 수 있습니다.".into());
    }
    let panel = window.get_webview(TERMINAL_PANEL);
    let Some(bounds) = bounds else {
        if let Some(panel) = panel {
            panel.hide().map_err(|e| e.to_string())?;
        }
        return Ok(());
    };
    let scale = window.scale_factor().map_err(|e| e.to_string())?;
    let viewport = window
        .inner_size()
        .map_err(|e| e.to_string())?
        .to_logical(scale);
    let rect = bounds.rect(viewport)?;
    if let Some(panel) = panel {
        panel.set_bounds(rect).map_err(|e| e.to_string())?;
        if reload {
            panel.reload().map_err(|e| e.to_string())?;
        }
        panel.show().map_err(|e| e.to_string())?;
    } else {
        let url =
            Url::parse(&format!("{}?panel=1", super::TERMUI_URL)).map_err(|e| e.to_string())?;
        let builder = WebviewBuilder::new(TERMINAL_PANEL, WebviewUrl::External(url))
            .on_navigation(terminal_navigation)
            .on_new_window(|_, _| NewWindowResponse::Deny)
            .focused(false);
        window
            .add_child(builder, rect.position, rect.size)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

// Poll only the reference. The local launcher reads displayed text once when opening
// the matching analysis. The remote WebView never receives launcher permissions.
#[tauri::command]
pub async fn vm_panel_selection(window: Window, detailed: bool) -> Result<Value, String> {
    let Some(panel) = window.get_webview(TERMINAL_PANEL) else {
        return Ok(Value::Null);
    };
    if !active()
        || panel.url().ok().as_ref().map(Url::as_str) != Some("http://127.0.0.1:8090/?panel=1")
    {
        return Ok(Value::Null);
    }
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let script = format!("{}({detailed})", include_str!("vm_selection.js").trim());
    panel
        .eval_with_callback(script, move |raw| {
            let _ = tx.try_send(raw);
        })
        .map_err(|_| "단말 선택 확인 실패")?;
    tauri::async_runtime::spawn_blocking(move || {
        rx.recv_timeout(std::time::Duration::from_secs(2))
            .ok()
            .filter(|raw| raw.len() < 128_000)
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or(Value::Null)
    })
    .await
    .map_err(|_| "단말 응답 대기 실패".into())
}

fn match_integrity(snapshot: &Value, request: &str) -> Option<Value> {
    if snapshot["test_mode"] == true
        || request.len() != 12
        || !request.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let mut rows = snapshot["decisions"]
        .as_array()?
        .iter()
        .filter(|d| d["request"] == request);
    let row = rows.next()?;
    if rows.next().is_some() || row["integrity"]["simulated"] == true {
        return None;
    }
    let config = &snapshot["dp_audit"];
    let total = &snapshot["integrity"]["dp"];
    Some(serde_json::json!({
        "decision": row,
        "audit": {
            "enabled": config["enabled"], "available": config["available"], "rate": config["rate"],
            "sampled": total["sampled"], "exported": total["exported"], "excluded": total["excluded"]
        }
    }))
}

#[tauri::command]
pub async fn vm_integrity(request: String) -> Result<Option<Value>, String> {
    if !active() {
        return Ok(None);
    }
    tauri::async_runtime::spawn_blocking(move || {
        let addr = SocketAddr::from(([192, 168, 60, 10], 8087));
        let snap = json(get_from(addr, "/sdpn/api/snapshot?since=999999999"));
        match_integrity(&snap, &request)
    })
    .await
    .map_err(|_| "VM 판정 조회 실패".into())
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
    let sdpn = health["sdpn"]["ok"] == true;
    let rows = guard["devices"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let verified = rows
        .iter()
        .filter(|d| d["synced"] == true && d["fresh"] == true)
        .count();
    // 기본 배포는 전체 상태만 보고한다. 단말별 mTLS 증거가 없으면 동기화로 표시하지 않는다.
    let per_device = guard["transport"] == "mtls" && !rows.is_empty();
    let synced = per_device && guard["synced"] == true && verified == rows.len();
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
            detail: "SDPN 상태 조회".into(),
            fix: "VM의 SDPN 활성화와 적용 보고 설정을 확인하세요.".into(),
            action: None,
        },
        Check {
            id: "guard",
            group: "stack",
            label: "단말 방화벽",
            ok: synced,
            detail: if per_device {
                format!("동기화 {verified}/{}", rows.len())
            } else {
                "단말별 mTLS 보고 확인 불가".into()
            },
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
    fn panel_accepts_only_the_terminal_origin() {
        assert!(terminal_navigation(
            &Url::parse("http://127.0.0.1:8090/?panel=1").unwrap()
        ));
        for rejected in [
            "http://127.0.0.1:8087/",
            "https://127.0.0.1:8090/",
            "http://localhost:8090/",
            "http://tauri.localhost/",
            "http://example.invalid@127.0.0.1:8090/",
            "about:blank",
        ] {
            assert!(!terminal_navigation(&Url::parse(rejected).unwrap()));
        }
    }

    #[test]
    fn panel_stays_in_the_logical_viewport_during_resize() {
        let viewport = LogicalSize::new(1024.0, 700.0);
        let bounds = |x, y, width, height| PanelBounds {
            x,
            y,
            width,
            height,
        };
        let rect = bounds(0.5, 84.5, 360.0, 850.0).rect(viewport).unwrap();
        assert_eq!(
            rect.position.to_logical::<f64>(1.5),
            LogicalPosition::new(0.5, 84.5)
        );
        assert_eq!(
            rect.size.to_logical::<f64>(1.5),
            LogicalSize::new(360.0, 615.5)
        );
        assert!(bounds(-1.0, 0.0, 360.0, 600.0).rect(viewport).is_err());
        assert!(bounds(0.0, 50.0, 0.0, 600.0).rect(viewport).is_err());
        assert!(bounds(0.0, 700.0, 360.0, 600.0).rect(viewport).is_err());
        assert!(bounds(0.0, 0.0, f64::NAN, 600.0).rect(viewport).is_err());
    }

    #[test]
    fn analysis_requires_unique_real_vm_request() {
        let id = "1234567890ab";
        let row = json!({"request": id, "action":"BLOCK", "integrity":null});
        let mut s = json!({"decisions":[row], "dp_audit":{"rate":0.05}});
        assert_eq!(
            match_integrity(&s, id).unwrap()["decision"]["action"],
            "BLOCK"
        );
        assert!(match_integrity(&s, "000000000000").is_none());
        s["test_mode"] = json!(true);
        assert!(match_integrity(&s, id).is_none());
        s["test_mode"] = json!(false);
        s["decisions"] = json!([row, row]);
        assert!(match_integrity(&s, id).is_none());
        s["decisions"] = json!([{"request":id, "integrity":{"simulated":true}}]);
        assert!(match_integrity(&s, id).is_none());
    }

    #[test]
    fn only_the_launcher_webview_has_local_capabilities() {
        let capability: Value =
            serde_json::from_str(include_str!("../capabilities/default.json")).unwrap();
        assert_eq!(capability["webviews"], json!(["main"]));
        assert!(capability.get("windows").is_none());
        assert!(capability.get("remote").is_none());
    }

    #[test]
    fn aggregate_guard_does_not_disable_console_or_prove_device_sync() {
        let mut h = json!({
            "control":{"ok":true}, "core":{"ok":true,"detail":{"device_mtls":true}},
            "sdpn":{"ok":true,"n2sf_guard":{"synced":true,"fresh":true}}
        });
        let r = report(&h, true);
        assert!(r.stack_ready);
        let guard = r.checks.iter().find(|c| c.id == "guard").unwrap();
        assert!(!guard.ok && guard.detail.contains("확인 불가"));
        h["sdpn"]["n2sf_guard"]["devices"] = json!([{"synced":true,"fresh":true}]);
        assert!(report(&h, true)
            .checks
            .iter()
            .any(|c| c.id == "guard" && !c.ok));
        h["sdpn"]["ok"] = json!(false);
        assert!(!report(&h, true).stack_ready);
    }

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
