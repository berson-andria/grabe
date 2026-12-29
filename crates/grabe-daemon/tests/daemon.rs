use grabe_daemon::{
    DaemonAlert, DataPaths, EventSource, InitError, MockSource, RunOptions, init, run_loop,
    run_loop_with_shutdown, start,
};
use grabe_events::{AlertLevel, Decision, EventKind, RawEvent};
use grabe_logger::{KEY_LEN, LogLine, LogRecord, load_key, verify_dir};
use grabe_watcher::{ProcessAttached, WatcherEvent};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

/// SHA-256 of `hash_rule_file()` (lowercase hex).
const HASH_FILE_SHA256: &str = "ab08f0b9358eb4dbde9d541e74b3560bccc9533322c255d9069d82887740cca0";
/// SHA-256 of `structural_rule_file()` (lowercase hex).
const STRUCTURAL_FILE_SHA256: &str =
    "64133f5981476507b0bc881aa2861c5bba746e8648d48c80524c60e36b676377";

fn hash_rule_file() -> String {
    format!(
        "[[hash]]\nid='H001'\nsha256='{}'\nseverity='high'\n",
        "0".repeat(64)
    )
}

fn structural_rule_file() -> &'static str {
    "[[rule]]\nid='S001'\nkind='process_spawn'\nexe=['cmd']\nweight=0.5\nseverity='high'\n"
}

struct Fixture {
    root: tempfile::TempDir,
    data_dir: PathBuf,
    config: PathBuf,
    threats: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let data_dir = root.path().join("data");
        init(&data_dir).unwrap();

        let config = root.path().join("config.toml");
        fs::write(&config, "").unwrap();

        let threats = root.path().join("threats");
        fs::create_dir(&threats).unwrap();
        fs::write(threats.join("hashes.toml"), hash_rule_file()).unwrap();
        fs::write(threats.join("structural.toml"), structural_rule_file()).unwrap();

        Self {
            root,
            data_dir,
            config,
            threats,
        }
    }

    fn options(&self) -> RunOptions {
        RunOptions {
            config: self.config.clone(),
            threats: self.threats.clone(),
            data_dir: self.data_dir.clone(),
            debug_all: false,
            bundle_dir: None,
            record_events: None,
            contain_mode: None,
        }
    }
}

fn read_log(path: &Path) -> Vec<LogLine> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn shutdown_drains_mock_events_and_leaves_a_valid_log() {
    let fixture = Fixture::new();
    let daemon = start(&fixture.options()).unwrap();
    let (watcher_tx, watcher_rx) = tokio::sync::mpsc::channel(1);
    drop(watcher_tx);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    shutdown_tx.send(()).unwrap();
    let events = (1..=5)
        .map(|id| RawEvent::new(20 + id, 1, 1000, id as u64, EventKind::FileWrite))
        .collect();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        run_loop_with_shutdown(
            daemon,
            MockSource::from_events(events),
            watcher_rx,
            async move {
                let _ = shutdown_rx.await;
            },
        )
        .await
        .unwrap();
    });

    let paths = DataPaths::new(&fixture.data_dir);
    let report = verify_dir(&paths.log_dir(), &load_key(&paths.key_path()).unwrap()).unwrap();
    assert!(report.ok, "{report:?}");
    assert_eq!(
        read_log(&report.per_file.last().unwrap().path)
            .iter()
            .filter(|line| matches!(line.record, LogRecord::Event(_)))
            .count(),
        5
    );
}

#[test]
fn journal_written_while_daemon_stopped_is_ingested_at_start() {
    let fixture = Fixture::new();
    fs::write(
        fixture.data_dir.join("manual-actions.jsonl"),
        "{\"time\":\"2025-01-02T03:04:05Z\",\"pid\":77,\"action\":\"resume\",\"outcome\":\"dry_run\"}\n",
    )
    .unwrap();
    fs::OpenOptions::new()
        .append(true)
        .open(fixture.data_dir.join("manual-actions.jsonl"))
        .unwrap()
        .sync_all()
        .unwrap();
    let daemon = start(&fixture.options()).unwrap();
    let (_watcher_tx, watcher_rx) = tokio::sync::mpsc::channel(1);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        run_loop_with_shutdown(
            daemon,
            MockSource::from_events(Vec::new()),
            watcher_rx,
            async {},
        )
        .await
        .unwrap();
    });
    let paths = DataPaths::new(&fixture.data_dir);
    let key = load_key(&paths.key_path()).unwrap();
    let report = verify_dir(&paths.log_dir(), &key).unwrap();
    assert!(report.ok, "{report:?}");
    let lines = read_log(&report.per_file.last().unwrap().path);
    assert_eq!(
        lines
            .iter()
            .filter(|line| matches!(line.record, LogRecord::ManualActionReported { pid: 77, .. }))
            .count(),
        1
    );
}

#[test]
fn init_creates_key_and_refuses_to_overwrite() {
    let root = tempfile::tempdir().unwrap();
    let data_dir = root.path().join("data");

    let report = init(&data_dir).unwrap();
    assert_eq!(report.data_dir, data_dir);
    assert_eq!(report.key_path, data_dir.join("audit.key"));
    assert_eq!(fs::read(&report.key_path).unwrap().len(), KEY_LEN);

    let error = init(&data_dir).unwrap_err();
    assert!(matches!(&error, InitError::KeyExists { .. }), "{error}");
    assert!(
        error.to_string().contains("refusing to overwrite"),
        "{error}"
    );
    // The existing key must be left untouched.
    assert_eq!(fs::read(&report.key_path).unwrap().len(), KEY_LEN);
}

#[test]
fn startup_with_missing_threats_dir_fails_clearly() {
    let fixture = Fixture::new();
    let missing = fixture.root.path().join("missing-threats");

    let error = start(&RunOptions {
        config: fixture.config.clone(),
        threats: missing.clone(),
        data_dir: fixture.data_dir.clone(),
        debug_all: false,
        bundle_dir: None,
        record_events: None,
        contain_mode: None,
    })
    .err()
    .expect("startup must fail when the threat directory is missing");

    let message = error.to_string();
    assert!(message.contains("threat list"), "{message}");
    assert!(
        message.contains(&missing.display().to_string()),
        "{message}"
    );
}

#[test]
fn startup_writes_initial_threat_list_with_file_hashes() {
    let fixture = Fixture::new();
    let daemon = start(&fixture.options()).unwrap();

    let lines = read_log(&daemon.open_report().file);
    assert_eq!(lines.len(), 1, "first run writes only the initial load");
    let files = lines
        .iter()
        .find_map(|line| match &line.record {
            LogRecord::ThreatListLoaded { files, .. } => Some(files),
            _ => None,
        })
        .expect("a ThreatListLoaded record");

    let hashes: HashMap<&str, &str> = files
        .iter()
        .map(|file| (file.name.as_str(), file.sha256.as_str()))
        .collect();
    assert_eq!(
        hashes.get("hashes.toml").copied(),
        Some(HASH_FILE_SHA256),
        "{hashes:?}"
    );
    assert_eq!(
        hashes.get("structural.toml").copied(),
        Some(STRUCTURAL_FILE_SHA256),
        "{hashes:?}"
    );
}

#[test]
fn second_start_writes_daemon_restarted() {
    let fixture = Fixture::new();
    let first = start(&fixture.options()).unwrap();
    let log_file = first.open_report().file.clone();
    drop(first);

    let second = start(&fixture.options()).unwrap();
    assert_eq!(second.open_report().file, log_file);

    let lines = read_log(&second.open_report().file);
    let restarts = lines
        .iter()
        .filter(|line| matches!(line.record, LogRecord::DaemonRestarted { .. }))
        .count();
    let loads = lines
        .iter()
        .filter(|line| matches!(line.record, LogRecord::ThreatListLoaded { .. }))
        .count();
    assert_eq!(restarts, 1, "one restart record for the second run");
    assert_eq!(loads, 2, "one initial load per run");
}

#[test]
fn mock_source_replays_jsonl_events() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("events.jsonl");

    let mut first = RawEvent::new(11, 1, 1000, 5, EventKind::ProcessSpawn);
    first.set_exe_path("/opt/tor-browser/Browser/firefox");
    let second = RawEvent::new(12, 0, 0, 6, EventKind::HookHeartbeat);
    let content = format!(
        "{}\n\n{}\n",
        serde_json::to_string(&first).unwrap(),
        serde_json::to_string(&second).unwrap()
    );
    fs::write(&path, content).unwrap();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut source = MockSource::from_jsonl(&path).unwrap();
        assert_eq!(source.next().await.map(|event| event.raw), Some(first));
        assert_eq!(source.next().await.map(|event| event.raw), Some(second));
        assert_eq!(source.next().await, None);
    });
}

struct DelayedOnce(Option<RawEvent>);

impl EventSource for DelayedOnce {
    async fn next(&mut self) -> Option<grabe_daemon::SourcedEvent> {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        self.0.take().map(Into::into)
    }
}

struct DelayedEnd(tokio::time::Instant);

impl EventSource for DelayedEnd {
    async fn next(&mut self) -> Option<grabe_daemon::SourcedEvent> {
        tokio::time::sleep_until(self.0).await;
        None
    }

    fn expects_heartbeat(&self) -> bool {
        true
    }
}

#[test]
fn allow_event_is_logged_without_alert() {
    let fixture = Fixture::new();
    let daemon = start(&fixture.options()).unwrap();
    let mut alerts = daemon.subscribe_alerts();
    let log_file = daemon.open_report().file.clone();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (watcher_tx, watcher_rx) = tokio::sync::mpsc::channel(4);
        drop(watcher_tx);
        let event = RawEvent::new(8, 1, 1000, 5, EventKind::FileWrite);
        run_loop(daemon, DelayedOnce(Some(event)), watcher_rx)
            .await
            .unwrap();
    });
    let lines = read_log(&log_file);
    assert!(lines.iter().any(|line| matches!(
        &line.record,
        LogRecord::Event(body) if body.decision == Decision::Allow
    )));
    assert!(matches!(
        alerts.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty
            | tokio::sync::broadcast::error::TryRecvError::Closed)
    ));
}

#[test]
fn debug_mode_events_are_marked_in_extra_tags() {
    let fixture = Fixture::new();
    let mut options = fixture.options();
    options.debug_all = true;
    let daemon = start(&options).unwrap();
    let log_file = daemon.open_report().file.clone();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (watcher_tx, watcher_rx) = tokio::sync::mpsc::channel(4);
        drop(watcher_tx);
        run_loop(
            daemon,
            DelayedOnce(Some(RawEvent::new(8, 1, 1000, 5, EventKind::FileWrite))),
            watcher_rx,
        )
        .await
        .unwrap();
    });
    assert!(read_log(&log_file).iter().any(|line| matches!(
        &line.record,
        LogRecord::Event(body) if body.extra_tags.iter().any(|tag| tag == "debug_mode")
    )));
}

#[test]
fn heartbeat_meta_event_is_not_written_as_an_event() {
    let fixture = Fixture::new();
    let daemon = start(&fixture.options()).unwrap();
    let log_file = daemon.open_report().file.clone();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (watcher_tx, watcher_rx) = tokio::sync::mpsc::channel(1);
        drop(watcher_tx);
        let events = vec![
            RawEvent::new(0, 0, 0, 1, EventKind::EventLoss { count: 1 }),
            RawEvent::new(0, 0, 0, 2, EventKind::HookHeartbeat),
            RawEvent::new(8, 1, 1000, 3, EventKind::FileWrite),
        ];
        run_loop(daemon, MockSource::from_events(events), watcher_rx)
            .await
            .unwrap();
    });
    let lines = read_log(&log_file);
    assert_eq!(
        lines
            .iter()
            .filter(|line| matches!(line.record, LogRecord::Event(_)))
            .count(),
        1
    );
    assert!(
        lines
            .iter()
            .any(|line| matches!(line.record, LogRecord::EventLoss { count: 1, .. }))
    );
}

#[tokio::test(start_paused = true)]
async fn heartbeat_outage_is_logged_and_alerted_once() {
    let fixture = Fixture::new();
    fs::write(&fixture.config, "[daemon]\nheartbeat_timeout_secs = 1\n").unwrap();
    let daemon = start(&fixture.options()).unwrap();
    let mut alerts = daemon.subscribe_alerts();
    let log_file = daemon.open_report().file.clone();
    let (watcher_tx, watcher_rx) = tokio::sync::mpsc::channel(1);
    drop(watcher_tx);
    run_loop(
        daemon,
        DelayedEnd(tokio::time::Instant::now() + std::time::Duration::from_millis(1250)),
        watcher_rx,
    )
    .await
    .unwrap();
    assert_eq!(
        read_log(&log_file)
            .iter()
            .filter(|line| matches!(line.record, LogRecord::HookHeartbeatLost { .. }))
            .count(),
        1
    );
    assert!(matches!(
        alerts.try_recv(),
        Ok(DaemonAlert::HeartbeatLost {
            level: AlertLevel::High
        })
    ));
    assert!(matches!(
        alerts.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty
            | tokio::sync::broadcast::error::TryRecvError::Closed)
    ));
}

#[test]
fn alert_decision_is_broadcast() {
    let fixture = Fixture::new();
    fs::write(
        &fixture.config,
        "[routing]\nallow_below = 0.1\ndetonate_up_to = 0.2\nlockdown_alert_above = 0.2\n",
    )
    .unwrap();
    let daemon = start(&fixture.options()).unwrap();
    let mut alerts = daemon.subscribe_alerts();
    let log_file = daemon.open_report().file.clone();
    let mut event = RawEvent::new(8, 1, 1000, 5, EventKind::ProcessSpawn);
    event.set_exe_path("cmd");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (watcher_tx, watcher_rx) = tokio::sync::mpsc::channel(1);
        drop(watcher_tx);
        run_loop(daemon, DelayedOnce(Some(event)), watcher_rx)
            .await
            .unwrap();
    });
    assert!(
        matches!(alerts.try_recv(), Ok(DaemonAlert::Event(body)) if matches!(body.decision, Decision::Alert(_)))
    );
    assert!(read_log(&log_file).iter().any(|line| matches!(
        &line.record,
        LogRecord::Event(body) if matches!(body.decision, Decision::Alert(_))
    )));
}

#[test]
fn event_loss_is_logged_and_drop_burst_alerts() {
    let fixture = Fixture::new();
    let daemon = start(&fixture.options()).unwrap();
    let mut alerts = daemon.subscribe_alerts();
    let log_file = daemon.open_report().file.clone();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (watcher_tx, watcher_rx) = tokio::sync::mpsc::channel(1);
        drop(watcher_tx);
        run_loop(
            daemon,
            MockSource::from_events(vec![RawEvent::new(
                0,
                0,
                0,
                5,
                EventKind::EventLoss { count: 21 },
            )]),
            watcher_rx,
        )
        .await
        .unwrap();
    });
    assert!(
        read_log(&log_file)
            .iter()
            .any(|line| matches!(line.record, LogRecord::EventLoss { count: 21, .. }))
    );
    assert!(matches!(
        alerts.try_recv(),
        Ok(DaemonAlert::EventLoss { count: 21 })
    ));
    assert!(matches!(
        alerts.try_recv(),
        Ok(DaemonAlert::DropBurst {
            count: 21,
            level: AlertLevel::High
        })
    ));
}

#[test]
fn process_exit_keeps_bundle_context_for_l1() {
    let fixture = Fixture::new();
    let daemon = start(&fixture.options()).unwrap();
    let log_file = daemon.open_report().file.clone();
    let bundle = fixture.root.path().join("bundle");
    fs::create_dir(&bundle).unwrap();
    let outside = fixture.root.path().join("outside.exe");
    let mut event = RawEvent::new(8, 1, 1000, 5, EventKind::ProcessSpawn);
    event.set_exe_path(outside.to_str().unwrap());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (watcher_tx, watcher_rx) = tokio::sync::mpsc::channel(4);
        watcher_tx
            .send(WatcherEvent::ProcessAttached(ProcessAttached {
                pid: 8,
                exe: bundle.join("browser.exe"),
                bundle_dir: bundle,
                version: None,
                parsed_version: None,
            }))
            .await
            .unwrap();
        watcher_tx
            .send(WatcherEvent::ProcessExited { pid: 8 })
            .await
            .unwrap();
        drop(watcher_tx);
        run_loop(daemon, DelayedOnce(Some(event)), watcher_rx)
            .await
            .unwrap();
    });
    let lines = read_log(&log_file);
    assert!(lines.iter().any(|line| matches!(
        &line.record,
        LogRecord::Event(body) if body.event.score >= 0.3
    )));
}

#[test]
fn bundle_dir_flag_enables_l1_for_first_event() {
    let fixture = Fixture::new();
    let bundle = fixture.root.path().join("flag-bundle");
    fs::create_dir(&bundle).unwrap();
    let mut options = fixture.options();
    options.bundle_dir = Some(bundle);
    let daemon = start(&options).unwrap();
    let log_file = daemon.open_report().file.clone();
    let mut event = RawEvent::new(8, 1, 1000, 5, EventKind::ProcessSpawn);
    event.set_exe_path(fixture.root.path().join("outside.exe").to_str().unwrap());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (watcher_tx, watcher_rx) = tokio::sync::mpsc::channel(1);
        drop(watcher_tx);
        run_loop(daemon, MockSource::from_events(vec![event]), watcher_rx)
            .await
            .unwrap();
    });
    assert!(read_log(&log_file).iter().any(|line| matches!(
        &line.record,
        LogRecord::Event(body) if body.event.score >= 0.3
    )));
}

#[test]
fn watcher_bundle_dir_overrides_flag_for_l1() {
    let fixture = Fixture::new();
    let flag_bundle = fixture.root.path().join("flag-bundle");
    let watcher_bundle = fixture.root.path().join("watcher-bundle");
    fs::create_dir(&flag_bundle).unwrap();
    fs::create_dir(&watcher_bundle).unwrap();
    let mut options = fixture.options();
    options.bundle_dir = Some(flag_bundle);
    let daemon = start(&options).unwrap();
    let log_file = daemon.open_report().file.clone();
    let mut event = RawEvent::new(8, 1, 1000, 5, EventKind::ProcessSpawn);
    event.set_exe_path(watcher_bundle.join("browser.exe").to_str().unwrap());
    let attached = ProcessAttached {
        pid: 8,
        exe: watcher_bundle.join("browser.exe"),
        bundle_dir: watcher_bundle,
        version: None,
        parsed_version: None,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (watcher_tx, watcher_rx) = tokio::sync::mpsc::channel(2);
        watcher_tx
            .send(WatcherEvent::ProcessAttached(attached))
            .await
            .unwrap();
        drop(watcher_tx);
        run_loop(daemon, MockSource::from_events(vec![event]), watcher_rx)
            .await
            .unwrap();
    });
    assert!(read_log(&log_file).iter().any(|line| matches!(
        &line.record,
        LogRecord::Event(body) if body.event.score == 0.0
    )));
}

#[test]
fn absent_flag_and_attach_keeps_l1_disabled() {
    let fixture = Fixture::new();
    let daemon = start(&fixture.options()).unwrap();
    let log_file = daemon.open_report().file.clone();
    let mut event = RawEvent::new(8, 1, 1000, 5, EventKind::ProcessSpawn);
    event.set_exe_path(fixture.root.path().join("outside.exe").to_str().unwrap());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (watcher_tx, watcher_rx) = tokio::sync::mpsc::channel(1);
        drop(watcher_tx);
        run_loop(daemon, MockSource::from_events(vec![event]), watcher_rx)
            .await
            .unwrap();
    });
    assert!(read_log(&log_file).iter().any(|line| matches!(
        &line.record,
        LogRecord::Event(body) if body.event.score == 0.0
    )));
}
