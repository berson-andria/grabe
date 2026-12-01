// Hide the console window on Windows release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod alert;

use alert::{demo_alerts, resolve_log_dir, status_from, status_text, Alert, LogTailer, Status};
use serde::Serialize;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use tauri::{
    image::Image,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, RunEvent, WebviewUrl, WebviewWindowBuilder, WindowEvent,
};
use tauri_plugin_notification::NotificationExt;

const TRAY_ID: &str = "grabe";
const WINDOW: &str = "alerts";
const MAX_ALERTS: usize = 200;

const ICON_GREEN: &[u8] = include_bytes!("../icons/tray-green.png");
const ICON_YELLOW: &[u8] = include_bytes!("../icons/tray-yellow.png");
const ICON_RED: &[u8] = include_bytes!("../icons/tray-red.png");

struct Inner {
    alerts: Vec<Alert>, // newest first
    source_ok: bool,
}

struct Shared {
    inner: Mutex<Inner>,
    next_key: AtomicU64,
    demo: bool,
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// What the frontend renders.
#[derive(Serialize, Clone)]
struct View {
    alerts: Vec<Alert>,
    status: Status,
    status_text: String,
    source_ok: bool,
    demo: bool,
}

fn snapshot(inner: &Inner, demo: bool) -> View {
    let status = status_from(&inner.alerts, inner.source_ok);
    View {
        status_text: status_text(status, &inner.alerts, inner.source_ok),
        alerts: inner.alerts.clone(),
        status,
        source_ok: inner.source_ok,
        demo,
    }
}

fn update_tray(app: &AppHandle, view: &View) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let bytes = match view.status {
            Status::Green => ICON_GREEN,
            Status::Yellow => ICON_YELLOW,
            Status::Red => ICON_RED,
        };
        if let Ok(img) = Image::from_bytes(bytes) {
            let _ = tray.set_icon(Some(img));
        }
        let _ = tray.set_tooltip(Some(view.status_text.as_str()));
    }
}

fn publish(app: &AppHandle) {
    let shared = app.state::<Shared>();
    let view = snapshot(&shared.lock(), shared.demo);
    update_tray(app, &view);
    let _ = app.emit("alerts-changed", &view);
}

fn show_window(app: &AppHandle) {
    if let Some(w) = app.get_webview_window(WINDOW) {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

fn notify(app: &AppHandle, severe: &[Alert]) {
    let (title, body) = match severe {
        [one] => (
            "grabe: threat alert".to_string(),
            format!(
                "{} (score {:.2})\n{}",
                one.tags.join(", "),
                one.score,
                one.cmdline.chars().take(160).collect::<String>()
            ),
        ),
        many => ("grabe: threat alerts".to_string(), format!("{} new alerts", many.len())),
    };
    let _ = app.notification().builder().title(title).body(body).show();
}

/// Add new alerts and/or update the log-source health, then refresh tray + window.
fn ingest(app: &AppHandle, new: Vec<Alert>, source_ok: Option<bool>) {
    let shared = app.state::<Shared>();
    let mut severe = Vec::new();
    let changed;
    {
        let mut inner = shared.lock();
        changed = !new.is_empty() || source_ok.is_some_and(|s| s != inner.source_ok);
        if let Some(s) = source_ok {
            inner.source_ok = s;
        }
        for mut a in new {
            a.key = shared.next_key.fetch_add(1, Ordering::Relaxed);
            if a.is_severe() {
                severe.push(a.clone());
            }
            inner.alerts.insert(0, a);
        }
        inner.alerts.truncate(MAX_ALERTS);
    }
    if !changed {
        return;
    }
    publish(app);
    if !severe.is_empty() {
        notify(app, &severe);
        show_window(app);
    }
}

fn acknowledge(app: &AppHandle, key: u64) {
    {
        let shared = app.state::<Shared>();
        let mut inner = shared.lock();
        if let Some(a) = inner.alerts.iter_mut().find(|a| a.key == key) {
            a.acknowledged = true;
        }
    }
    publish(app);
}

// ── commands (called from ui/app.js) ────────────────────────────────────────

#[tauri::command]
fn get_state(shared: tauri::State<'_, Shared>) -> View {
    snapshot(&shared.lock(), shared.demo)
}

/// "Allow once": acknowledge only; no config change.
#[tauri::command]
fn allow_once(app: AppHandle, key: u64) {
    acknowledge(&app, key);
}

/// "Always allow": run `grabe allow <event-id>` (the CLI writes the rule and the
/// daemon hot-reloads it), then acknowledge.
#[tauri::command]
async fn always_allow(app: AppHandle, key: u64) -> Result<(), String> {
    let (event_id, demo) = {
        let shared = app.state::<Shared>();
        let inner = shared.lock();
        let id = inner.alerts.iter().find(|a| a.key == key).map(|a| a.id);
        (id, shared.demo)
    };
    let event_id = event_id.ok_or_else(|| "alert no longer available".to_string())?;
    if !demo {
        tauri::async_runtime::spawn_blocking(move || run_cli_allow(event_id))
            .await
            .map_err(|e| e.to_string())??;
    }
    acknowledge(&app, key);
    Ok(())
}

/// INTEGRATION POINT (grabe-cli): the binary should be named `grabe`
/// (`[[bin]] name = "grabe"`). Lookup order: $GRABE_CLI, sibling of this exe, PATH.
fn resolve_cli() -> PathBuf {
    if let Some(p) = std::env::var_os("GRABE_CLI") {
        return p.into();
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in ["grabe", "grabe.exe"] {
                let p = dir.join(name);
                if p.is_file() {
                    return p;
                }
            }
        }
    }
    PathBuf::from("grabe")
}

fn run_cli_allow(event_id: u64) -> Result<(), String> {
    let cli = resolve_cli();
    let mut cmd = Command::new(&cli);
    // Arguments are passed directly (no shell); event_id is a plain integer.
    cmd.arg("allow").arg(event_id.to_string());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let out = cmd
        .output()
        .map_err(|e| format!("could not run {}: {e}", cli.display()))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("grabe allow failed: {}", String::from_utf8_lossy(&out.stderr).trim()))
    }
}

// ── setup ───────────────────────────────────────────────────────────────────

fn build_window(app: &AppHandle) -> tauri::Result<()> {
    let win = WebviewWindowBuilder::new(app, WINDOW, WebviewUrl::App("index.html".into()))
        .title("grabe — alerts")
        .inner_size(560.0, 520.0)
        .min_inner_size(420.0, 320.0)
        .visible(false)
        .always_on_top(true)
        .build()?;
    let w = win.clone();
    // Closing the window only hides it; the app lives in the tray.
    win.on_window_event(move |ev| {
        if let WindowEvent::CloseRequested { api, .. } = ev {
            api.prevent_close();
            let _ = w.hide();
        }
    });
    Ok(())
}

fn build_tray(app: &AppHandle) -> tauri::Result<()> {
    let show = MenuItem::with_id(app, "show", "Show alerts", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit grabe-ui", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show, &quit])?;
    TrayIconBuilder::with_id(TRAY_ID)
        .icon(Image::from_bytes(ICON_GREEN)?)
        .tooltip("grabe: starting")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "show" => show_window(app),
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_window(tray.app_handle());
            }
        })
        .build(app)?;
    Ok(())
}

fn spawn_tail(app: AppHandle, dir: PathBuf) {
    std::thread::spawn(move || {
        let mut tailer = LogTailer::new(dir);
        let mut warned = 0;
        loop {
            let (alerts, ok) = tailer.poll();
            if tailer.malformed != warned {
                eprintln!("grabe-ui: {} unparseable audit-log line(s) skipped", tailer.malformed);
                warned = tailer.malformed;
            }
            ingest(&app, alerts, Some(ok));
            std::thread::sleep(Duration::from_millis(500));
        }
    });
}

fn spawn_demo(app: AppHandle) {
    std::thread::spawn(move || {
        for n in 0.. {
            std::thread::sleep(Duration::from_secs(if n == 0 { 2 } else { 8 }));
            ingest(&app, vec![demo_alerts(n)], Some(true));
        }
    });
}

fn main() {
    // Usage: grabe-ui [--demo] [--log-dir <dir>]
    let args: Vec<String> = std::env::args().skip(1).collect();
    let demo = args.iter().any(|a| a == "--demo");
    let log_dir = args
        .iter()
        .position(|a| a == "--log-dir")
        .and_then(|i| args.get(i + 1))
        .map(PathBuf::from)
        .unwrap_or_else(resolve_log_dir);

    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .manage(Shared {
            inner: Mutex::new(Inner { alerts: Vec::new(), source_ok: true }),
            next_key: AtomicU64::new(1),
            demo,
        })
        .invoke_handler(tauri::generate_handler![get_state, allow_once, always_allow])
        .setup(move |app| {
            let handle = app.handle().clone();
            build_window(&handle)?;
            build_tray(&handle)?;
            publish(&handle);
            if demo {
                spawn_demo(handle);
            } else {
                spawn_tail(handle, log_dir);
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("failed to build grabe-ui")
        .run(|_app, event| {
            // Tray app: keep running when the last window closes.
            if let RunEvent::ExitRequested { api, code, .. } = event {
                if code.is_none() {
                    api.prevent_exit();
                }
            }
        });
}
