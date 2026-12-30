// Hide the console window on Windows release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod alert;
mod commands;

use alert::{Alert, LogTailer, Status, demo_alerts, status_from, status_text};
use anyhow::{Context, Result, anyhow};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tauri::{
    AppHandle, Emitter, Manager, RunEvent, WebviewUrl, WebviewWindowBuilder, WindowEvent,
    image::Image,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};
use tauri_plugin_notification::NotificationExt;
use tracing::{error, info, warn};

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
    data_dir: PathBuf,
    data_dir_source: &'static str,
    tray_only: bool,
}
struct WebviewDir(PathBuf);

#[derive(Serialize)]
struct StartupStatus {
    data_dir: String,
    data_dir_source: &'static str,
    data_dir_exists: bool,
    cli_found: bool,
    has_records: bool,
    no_log_message: &'static str,
    demo_dir: Option<String>,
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
    let app = app.clone();
    // Building a window inside a tray or menu handler can deadlock on Windows.
    std::thread::spawn(move || {
        // Stops an alert and a tray click from creating it at the same time.
        static CREATING: Mutex<()> = Mutex::new(());
        let _guard = CREATING.lock().unwrap_or_else(|e| e.into_inner());

        if app.get_webview_window(WINDOW).is_none() {
            let dir = app.state::<WebviewDir>();
            let tray_only = app.state::<Shared>().tray_only;
            if let Err(e) = build_window(&app, &dir.0, false, tray_only) {
                error!(error = format_args!("{e:#}"), "could not open alert window");
                return;
            }
        }
        if let Some(w) = app.get_webview_window(WINDOW) {
            let _ = w.show();
            let _ = w.unminimize();
            let _ = w.set_focus();
        }
    });
}

fn toggle_window(app: &AppHandle) {
    let app = app.clone();
    std::thread::spawn(move || {
        if let Some(window) = app.get_webview_window(WINDOW) {
            if window.is_visible().unwrap_or(false) {
                let _ = window.hide();
            } else {
                let _ = window.show();
                let _ = window.unminimize();
                let _ = window.set_focus();
            }
        } else {
            show_window(&app);
        }
    });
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
        many => (
            "grabe: threat alerts".to_string(),
            format!("{} new alerts", many.len()),
        ),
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

#[tauri::command]
fn get_startup_status(shared: tauri::State<'_, Shared>) -> StartupStatus {
    let demo_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("demo-data")))
        .filter(|path| path.is_dir())
        .map(|path| path.display().to_string());
    StartupStatus {
        data_dir: shared.data_dir.display().to_string(),
        data_dir_source: shared.data_dir_source,
        data_dir_exists: shared.data_dir.is_dir(),
        cli_found: commands::cli_found(),
        has_records: commands::has_records(&shared.data_dir),
        no_log_message: "No log yet: start the daemon, or use Load recorded demo.",
        demo_dir,
    }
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
    let (event_id, demo, data_dir) = {
        let shared = app.state::<Shared>();
        let inner = shared.lock();
        let id = inner.alerts.iter().find(|a| a.key == key).map(|a| a.id);
        (id, shared.demo, shared.data_dir.clone())
    };
    let event_id = event_id.ok_or_else(|| "alert no longer available".to_string())?;
    if !demo {
        tauri::async_runtime::spawn_blocking(move || {
            let output = commands::run_cli("suppress".into(), event_id.to_string(), data_dir)?;
            if output.exit_code == Some(0) {
                Ok(())
            } else {
                Err(output.stdout)
            }
        })
        .await
        .map_err(|e| e.to_string())??;
    }
    acknowledge(&app, key);
    Ok(())
}

// ── setup ───────────────────────────────────────────────────────────────────

fn build_window(
    app: &AppHandle,
    webview_data_dir: &std::path::Path,
    visible: bool,
    tray_only: bool,
) -> Result<()> {
    info!(path = %webview_data_dir.display(), "creating WebView2 environment with data directory");
    let win = WebviewWindowBuilder::new(app, WINDOW, WebviewUrl::App("index.html".into()))
        .title("grabe — alerts")
        .inner_size(560.0, 520.0)
        .min_inner_size(420.0, 320.0)
        .center()
        .visible(visible)
        .always_on_top(true)
        .data_directory(webview_data_dir.to_path_buf())
        .build()
        .map_err(|e| log_hresult("WebView2 environment/window creation", e))
        .context("failed to create grabe-ui alert window")?;
    if visible {
        let _ = win.set_focus();
    }
    info!("grabe-ui alert window created");
    let w = win.clone();
    let app = app.clone();
    win.on_window_event(move |ev| {
        if let WindowEvent::CloseRequested { api, .. } = ev {
            if tray_only {
                api.prevent_close();
                let _ = w.hide();
            } else {
                app.exit(0);
            }
        }
    });
    Ok(())
}

fn build_tray(app: &AppHandle) -> Result<()> {
    let show = MenuItem::with_id(app, "show", "Open dashboard", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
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
                toggle_window(tray.app_handle());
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
                eprintln!(
                    "grabe-ui: {} unparseable audit-log line(s) skipped",
                    tailer.malformed
                );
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

fn log_hresult(stage: &str, error: tauri::Error) -> anyhow::Error {
    let code = std::error::Error::source(&error)
        .and_then(|source| source.downcast_ref::<std::io::Error>())
        .and_then(std::io::Error::raw_os_error)
        .map(|code| code as u32);
    match code {
        Some(code) => {
            error!(stage, hresult = format_args!("0x{code:08X}"), error = %error, "startup failure")
        }
        None => error!(stage, error = %error, "startup failure"),
    }
    anyhow!("{error}")
}

#[derive(Debug, PartialEq, Eq)]
struct Options {
    demo: bool,
    tray_only: bool,
    data_dir: Option<PathBuf>,
    log_dir: Option<PathBuf>,
    webview_data_dir: Option<PathBuf>,
}

fn parse_options(args: &[String]) -> Result<Options> {
    let mut options = Options {
        demo: false,
        tray_only: false,
        data_dir: None,
        log_dir: None,
        webview_data_dir: None,
    };
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--demo" => options.demo = true,
            "--tray-only" => options.tray_only = true,
            "--data-dir" | "--log-dir" | "--webview-data-dir" => {
                let flag = args[index].as_str();
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| anyhow!("{flag} requires a path"))?;
                if value.starts_with("--") {
                    return Err(anyhow!("{flag} requires a path"));
                }
                if flag == "--data-dir" {
                    options.data_dir = Some(PathBuf::from(value));
                } else if flag == "--log-dir" {
                    options.log_dir = Some(PathBuf::from(value));
                } else {
                    options.webview_data_dir = Some(PathBuf::from(value));
                }
                index += 1;
            }
            other => return Err(anyhow!("unknown argument: {other}")),
        }
        index += 1;
    }
    Ok(options)
}

fn choose_data_dir(
    args: &[String],
    env_value: Option<std::ffi::OsString>,
    default: PathBuf,
) -> Result<(PathBuf, &'static str)> {
    let options = parse_options(args)?;
    if let Some(path) = options.data_dir {
        return Ok((path, "flag"));
    }
    if let Some(path) = env_value.filter(|value| !value.is_empty()) {
        return Ok((PathBuf::from(path), "environment"));
    }
    Ok((default, "default"))
}

fn startup_visible(tray_only: bool) -> bool {
    !tray_only
}

fn choose_webview_dir(
    args: &[String],
    env_value: Option<std::ffi::OsString>,
    local_app_data: Option<PathBuf>,
) -> Result<PathBuf> {
    let options = parse_options(args)?;
    let path = options
        .webview_data_dir
        .or_else(|| env_value.filter(|v| !v.is_empty()).map(PathBuf::from))
        .or_else(|| local_app_data.map(|p| p.join("grabe-ui").join("WebView2")))
        .ok_or_else(|| {
            anyhow!("LOCALAPPDATA is not set and no WebView data directory was provided")
        })?;
    ensure_writable_directory(&path)?;
    Ok(path)
}

fn ensure_writable_directory(path: &std::path::Path) -> Result<()> {
    std::fs::create_dir_all(path)
        .with_context(|| format!("WebView2 data directory {} is not writable", path.display()))?;
    let probe = path.join(format!(".grabe-write-test-{}", std::process::id()));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .with_context(|| format!("WebView2 data directory {} is not writable", path.display()))?;
    std::fs::remove_file(&probe)
        .with_context(|| format!("could not remove write probe in {}", path.display()))?;
    Ok(())
}

fn is_elevated_check(check: impl FnOnce() -> bool) -> bool {
    check()
}

fn elevation_warning(check: impl FnOnce() -> bool) {
    if is_elevated_check(check) {
        warn!(
            "grabe-ui is running elevated; run the UI as a normal user. A different profile can cause WebView2 error 0x800700AA."
        );
    }
}

#[cfg(windows)]
fn is_elevated() -> bool {
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}
#[cfg(not(windows))]
fn is_elevated() -> bool {
    false
}

fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    elevation_warning(is_elevated);
    let args: Vec<String> = std::env::args().skip(1).collect();
    let options = match parse_options(&args) {
        Ok(options) => options,
        Err(error) => {
            error!(error = %error, "invalid command line");
            return;
        }
    };
    let webview_data_dir = match choose_webview_dir(
        &args,
        std::env::var_os("WEBVIEW2_USER_DATA_FOLDER"),
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from),
    ) {
        Ok(path) => path,
        Err(error) => {
            error!(error = %error, "unable to prepare WebView2 data directory");
            return;
        }
    };
    info!(path = %webview_data_dir.display(), "using WebView2 data directory");
    let demo = options.demo;
    let default_data_dir = grabe_daemon::default_data_dir();
    let (data_dir, data_dir_source) =
        match choose_data_dir(&args, std::env::var_os("GRABE_DATA_DIR"), default_data_dir) {
            Ok(selected) => selected,
            Err(error) => {
                error!(error = %error, "invalid data directory");
                return;
            }
        };
    let log_dir = options.log_dir.unwrap_or_else(|| data_dir.join("logs"));

    let result = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            show_window(app);
        }))
        .plugin(tauri_plugin_notification::init())
        .manage(Shared {
            inner: Mutex::new(Inner {
                alerts: Vec::new(),
                source_ok: true,
            }),
            next_key: AtomicU64::new(1),
            demo,
            tray_only: options.tray_only,
            data_dir,
            data_dir_source,
        })
        .invoke_handler(tauri::generate_handler![
            get_state,
            get_startup_status,
            allow_once,
            always_allow,
            commands::read_log,
            commands::read_threat_descriptions,
            commands::run_cli,
            commands::load_demo
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            app.manage(WebviewDir(webview_data_dir));
            build_tray(&handle).context("Tauri setup: tray icon")?;
            build_window(
                &handle,
                &handle.state::<WebviewDir>().0,
                startup_visible(options.tray_only),
                options.tray_only,
            )
            .context("Tauri setup: dashboard window")?;
            publish(&handle);
            let click_handle = handle.clone();
            app.notification().on_action(move |action| {
                if action.action_id() == "tap" {
                    show_window(&click_handle);
                }
            })?;
            if demo {
                spawn_demo(handle);
            } else {
                spawn_tail(handle, log_dir);
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .map_err(|e| log_hresult("Tauri builder", e))
        .context("failed to build grabe-ui Tauri application")
        .map(|app| {
            app.run(|_app, event| {
                if let RunEvent::ExitRequested { api, code, .. } = event
                    && code.is_none()
                {
                    api.prevent_exit();
                }
            });
        });
    if let Err(error) = result {
        error!(error = %error, "grabe-ui startup/runtime failed");
    }
}

#[cfg(test)]
mod startup_tests {
    use super::*;

    #[test]
    fn webview_path_precedence_is_cli_then_environment_then_default() {
        let args = vec!["--webview-data-dir".into(), "cli-path".into()];
        assert_eq!(
            choose_webview_dir(&args, Some("env-path".into()), Some("local".into())).unwrap(),
            PathBuf::from("cli-path")
        );
        assert_eq!(
            choose_webview_dir(&[], Some("env-path".into()), Some("local".into())).unwrap(),
            PathBuf::from("env-path")
        );
        assert_eq!(
            choose_webview_dir(&[], None, Some("local".into())).unwrap(),
            PathBuf::from("local/grabe-ui/WebView2")
        );
    }

    #[test]
    fn data_dir_precedence_reports_its_source_without_creating_a_missing_path() {
        let args = vec!["--data-dir".into(), "flag-path".into()];
        assert_eq!(
            choose_data_dir(&args, Some("env-path".into()), PathBuf::from("default")).unwrap(),
            (PathBuf::from("flag-path"), "flag")
        );
        assert_eq!(
            choose_data_dir(&[], Some("env-path".into()), PathBuf::from("default")).unwrap(),
            (PathBuf::from("env-path"), "environment")
        );
        assert_eq!(
            choose_data_dir(&[], None, PathBuf::from("default")).unwrap(),
            (PathBuf::from("default"), "default")
        );
    }

    #[test]
    fn elevation_warning_check_is_injectable() {
        assert!(!is_elevated_check(|| false));
        assert!(is_elevated_check(|| true));
    }

    #[test]
    fn missing_option_value_is_an_error() {
        assert!(parse_options(&["--webview-data-dir".into()]).is_err());
    }

    #[test]
    fn tray_only_flag_parses_and_controls_startup_visibility() {
        let options = parse_options(&["--tray-only".into(), "--demo".into()]).unwrap();
        assert!(options.tray_only);
        assert!(options.demo);
        assert!(!startup_visible(options.tray_only));
        assert!(startup_visible(parse_options(&[]).unwrap().tray_only));
    }
}
