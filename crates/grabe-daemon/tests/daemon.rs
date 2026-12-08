use grabe_daemon::{EventSource, InitError, MockSource, RunOptions, init, start};
use grabe_events::{EventKind, RawEvent};
use grabe_logger::{KEY_LEN, LogLine, LogRecord};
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
        assert_eq!(source.next().await, Some(first));
        assert_eq!(source.next().await, Some(second));
        assert_eq!(source.next().await, None);
    });
}
