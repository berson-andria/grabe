use grabe_events::{EventKind, RawEvent};
use std::{fs, process::Command};
use tempfile::tempdir;

fn fixture_event() -> String {
    let mut event = RawEvent::new(7, 0, 1000, 10, EventKind::ProcessSpawn);
    event.set_exe_path("payload");
    event.set_cmdline("payload");
    serde_json::to_string(&event).unwrap()
}

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_grabe-replay"))
}

#[test]
fn run_is_byte_deterministic_and_compare_modes_print_deltas() {
    let root = tempdir().unwrap();
    let events = root.path().join("events.jsonl");
    fs::write(&events, format!("{}\n", fixture_event())).unwrap();
    fs::write(
        format!("{}.meta.json", events.display()),
        r#"{"debug_mode":false,"bundle_dir":"/bundle"}"#,
    )
    .unwrap();
    let config = root.path().join("config.toml");
    fs::write(&config, "").unwrap();
    let config_b = root.path().join("config-b.toml");
    fs::write(
        &config_b,
        "[routing]\nallow_below=0.4\ndetonate_up_to=0.8\n",
    )
    .unwrap();
    let threats = root.path().join("threats");
    let threats_b = root.path().join("threats-b");
    fs::create_dir(&threats).unwrap();
    fs::create_dir(&threats_b).unwrap();
    fs::write(threats.join("structural.toml"), "[[rule]]\nid='R1'\nkind='process_spawn'\nexe=['payload']\nweight=0.3\nseverity='medium'\ntags=['PERSISTENCE']\n").unwrap();

    let args = [
        "run",
        "--events",
        events.to_str().unwrap(),
        "--threats",
        threats.to_str().unwrap(),
        "--config",
        config.to_str().unwrap(),
    ];
    let first = cli().args(args).output().unwrap();
    let second = cli().args(args).output().unwrap();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(first.stdout, second.stdout);
    let report = String::from_utf8(first.stdout).unwrap();
    assert!(report.contains("R1: 1"));
    assert!(report.contains("score histogram:"));
    assert!(report.contains("GRAY-ZONE RATE:"));

    let compare_config = cli()
        .args(args)
        .arg("--compare-config")
        .arg(&config_b)
        .output()
        .unwrap();
    assert!(
        compare_config.status.success(),
        "{}",
        String::from_utf8_lossy(&compare_config.stderr)
    );
    assert!(String::from_utf8_lossy(&compare_config.stdout).contains("gray-zone rate delta:"));
    let compare_threats = cli()
        .args(args)
        .arg("--compare-threats")
        .arg(&threats_b)
        .output()
        .unwrap();
    assert!(
        compare_threats.status.success(),
        "{}",
        String::from_utf8_lossy(&compare_threats.stderr)
    );
    assert!(String::from_utf8_lossy(&compare_threats.stdout).contains("decision Allow delta:"));
}

#[test]
fn heldout_tuning_is_refused_but_measurement_runs() {
    let root = tempdir().unwrap();
    let events = root.path().join("heldout").join("events.jsonl");
    fs::create_dir_all(events.parent().unwrap()).unwrap();
    fs::write(&events, "").unwrap();
    fs::write(
        format!("{}.meta.json", events.display()),
        r#"{"bundle_dir":"/bundle"}"#,
    )
    .unwrap();
    let threats = root.path().join("threats");
    fs::create_dir(&threats).unwrap();
    let config = root.path().join("config.toml");
    fs::write(&config, "").unwrap();
    let args = [
        "run",
        "--events",
        events.to_str().unwrap(),
        "--threats",
        threats.to_str().unwrap(),
        "--config",
        config.to_str().unwrap(),
    ];
    assert!(cli().args(args).output().unwrap().status.success());
    let tuned = cli()
        .args(args)
        .arg("--combine")
        .arg("sum")
        .output()
        .unwrap();
    assert!(!tuned.status.success());
    assert!(String::from_utf8_lossy(&tuned.stderr).contains("held-out sets are for measurement"));
}
