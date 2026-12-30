use grabe_analyzer::threats::ThreatSet;
use grabe_logger::{LogLine, LogRecord};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

const MAX_LOG_LIMIT: usize = 5_000;

#[derive(Debug, Serialize)]
pub struct LogRead {
    pub records: Vec<UiRecord>,
    pub highest_seq: Option<u64>,
    pub malformed: u64,
}

#[derive(Debug, Serialize)]
pub struct UiRecord {
    pub seq: u64,
    pub record: LogRecord,
}

#[derive(Debug, Serialize)]
pub struct CliResult {
    pub stdout: String,
    pub exit_code: Option<i32>,
}

fn read_log_dir(dir: &Path, from_seq: u64, limit: usize) -> Result<LogRead, String> {
    let mut files = std::fs::read_dir(dir)
        .map_err(|error| error.to_string())?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "jsonl"))
        .collect::<Vec<_>>();
    files.sort();

    let mut records = Vec::new();
    let mut highest_seq = None;
    let mut malformed = 0;
    for path in files {
        let contents = std::fs::read(path).map_err(|error| error.to_string())?;
        for raw_line in contents
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.iter().all(u8::is_ascii_whitespace))
        {
            let line = String::from_utf8_lossy(raw_line);
            let parsed: LogLine = match serde_json::from_str(&line) {
                Ok(value) => value,
                Err(_) => {
                    malformed += 1;
                    continue;
                }
            };
            highest_seq = Some(highest_seq.map_or(parsed.seq, |seq: u64| seq.max(parsed.seq)));
            if parsed.seq >= from_seq && records.len() < limit.min(MAX_LOG_LIMIT) {
                records.push(UiRecord {
                    seq: parsed.seq,
                    record: parsed.record,
                });
            }
        }
    }
    records.sort_by_key(|record| record.seq);
    Ok(LogRead {
        records,
        highest_seq,
        malformed,
    })
}

#[tauri::command]
pub fn read_log(data_dir: PathBuf, from_seq: u64, limit: usize) -> Result<LogRead, String> {
    read_log_dir(&data_dir.join("logs"), from_seq, limit)
}

#[tauri::command]
pub fn load_demo(dir: PathBuf) -> Result<LogRead, String> {
    read_log_dir(&dir.join("logs"), 0, MAX_LOG_LIMIT)
}

#[tauri::command]
pub fn read_threat_descriptions(threats_dir: PathBuf) -> Result<BTreeMap<String, String>, String> {
    let (threats, _) = ThreatSet::load_dir(&threats_dir).map_err(|error| error.to_string())?;
    let mut descriptions = BTreeMap::new();
    for rule in threats.structural {
        if let Some(description) = rule.description {
            descriptions.insert(rule.id, description);
        }
    }
    for rule in threats.sequences {
        if let Some(description) = rule.description {
            descriptions.insert(rule.id, description);
        }
    }
    Ok(descriptions)
}

fn resolve_cli() -> Result<PathBuf, String> {
    resolve_cli_from(
        std::env::var_os("GRABE_CLI").map(PathBuf::from),
        std::env::current_exe().ok().as_deref(),
    )
}

fn resolve_cli_from(
    explicit: Option<PathBuf>,
    executable: Option<&Path>,
) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        if path.is_file() {
            return Ok(path);
        }
        return Err("GRABE_CLI does not point to a file".into());
    }
    if let Some(dir) = executable.and_then(Path::parent) {
        for name in ["grabe.exe", "grabe"] {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Err("grabe CLI not found in GRABE_CLI or beside grabe-ui".into())
}

pub fn cli_found() -> bool {
    resolve_cli().is_ok()
}

pub fn has_records(data_dir: &Path) -> bool {
    read_log_dir(&data_dir.join("logs"), 0, 1).is_ok_and(|result| !result.records.is_empty())
}

fn cli_arguments(action: &str, id: &str, data_dir: &Path) -> Result<Vec<String>, String> {
    match action {
        "verify" => Ok(vec![
            "log".into(),
            "verify".into(),
            "--data-dir".into(),
            data_dir.display().to_string(),
        ]),
        "suppress" => {
            let numeric_id = id
                .parse::<u64>()
                .map_err(|_| "id must be numeric".to_string())?;
            Ok(vec![
                "allow".into(),
                numeric_id.to_string(),
                "--days".into(),
                "30".into(),
                "--yes".into(),
                "--data-dir".into(),
                data_dir.display().to_string(),
            ])
        }
        "remove-suppression" => {
            if id.is_empty()
                || !id.chars().all(|character| {
                    character.is_ascii_alphanumeric() || character == '-' || character == '_'
                })
            {
                return Err("suppression id contains unsupported characters".into());
            }
            Ok(vec![
                "suppressions".into(),
                "remove".into(),
                id.to_string(),
                "--data-dir".into(),
                data_dir.display().to_string(),
            ])
        }
        "list-suppressions" => Ok(vec![
            "suppressions".into(),
            "list".into(),
            "--data-dir".into(),
            data_dir.display().to_string(),
        ]),
        _ => Err("unknown CLI action".into()),
    }
}

#[tauri::command]
pub fn run_cli(action: String, id: String, data_dir: PathBuf) -> Result<CliResult, String> {
    let args = cli_arguments(&action, &id, &data_dir)?;
    let mut command = Command::new(resolve_cli()?);
    command.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    let output = command.output().map_err(|error| error.to_string())?;
    let mut stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stderr.is_empty() {
        if !stdout.is_empty() && !stdout.ends_with('\n') {
            stdout.push('\n');
        }
        stdout.push_str(&stderr);
    }
    Ok(CliResult {
        stdout,
        exit_code: output.status.code(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alert::demo_alerts;
    use grabe_events::Decision;
    use grabe_logger::{LogEntryBody, LogLine, LogRecord};

    fn log_line(seq: u64) -> String {
        let alert = demo_alerts(seq as usize);
        let mut event = grabe_events::ClassifiedEvent::new(
            alert.id,
            grabe_events::RawEvent::new(1, 0, 0, 0, grabe_events::EventKind::ProcessSpawn),
        );
        event.bump(0.9, grabe_events::ThreatTags::RECON);
        let record = LogRecord::Event(LogEntryBody {
            timestamp: serde_json::from_str("\"2026-01-01T00:00:00.000Z\"").unwrap(),
            event,
            decision: Decision::Alert(grabe_events::AlertLevel::High),
            extra_tags: Vec::new(),
            suppressed_by: None,
        });
        serde_json::to_string(&LogLine {
            seq,
            record,
            prev_hmac: "00".repeat(32),
            hmac: "00".repeat(32),
        })
        .unwrap()
    }

    #[test]
    fn parses_filters_and_counts_malformed_records() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("audit.jsonl"),
            format!("{}\nnot-json\n{}\n", log_line(1), log_line(3)),
        )
        .unwrap();
        let result = read_log_dir(dir.path(), 2, 10).unwrap();
        assert_eq!(
            result
                .records
                .iter()
                .map(|record| record.seq)
                .collect::<Vec<_>>(),
            [3]
        );
        assert_eq!(result.highest_seq, Some(3));
        assert_eq!(result.malformed, 1);
    }

    #[test]
    fn cli_arguments_are_closed_and_numeric() {
        assert_eq!(
            cli_arguments("verify", "1", Path::new("data")).unwrap(),
            ["log", "verify", "--data-dir", "data"]
        );
        assert!(cli_arguments("suppress", "abc", Path::new("data")).is_err());
        assert!(cli_arguments("remove-suppression", "1;whoami", Path::new("data")).is_err());
        assert!(cli_arguments("remove-suppression", "U-EXAMPLE", Path::new("data")).is_ok());
        assert_eq!(
            cli_arguments("list-suppressions", "0", Path::new("data")).unwrap(),
            ["suppressions", "list", "--data-dir", "data"]
        );
        assert!(cli_arguments("unknown", "1", Path::new("data")).is_err());
    }

    #[test]
    fn cli_discovery_prefers_environment_then_executable_directory() {
        let dir = tempfile::tempdir().unwrap();
        let env_cli = dir.path().join("configured-cli.exe");
        let adjacent_cli = dir.path().join("grabe.exe");
        std::fs::write(&env_cli, b"").unwrap();
        std::fs::write(&adjacent_cli, b"").unwrap();
        let executable = dir.path().join("grabe-ui.exe");
        assert_eq!(
            resolve_cli_from(Some(env_cli.clone()), Some(&executable)).unwrap(),
            env_cli
        );
        assert_eq!(
            resolve_cli_from(None, Some(&executable)).unwrap(),
            adjacent_cli
        );
        assert!(resolve_cli_from(Some(dir.path().join("missing.exe")), Some(&executable)).is_err());
    }
}
