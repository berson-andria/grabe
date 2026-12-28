use anyhow::{Context, Result, bail};
use chrono::Utc;
use clap::{Parser, Subcommand};
use grabe_analyzer::threats::ThreatSet;
use grabe_events::{CMDLINE_CAP, EXE_PATH_CAP, RawEventFlags, ThreatTags};
use grabe_logger::{DirVerifyReport, LogLine, LogRecord, verify_dir};
use grabe_policy::{Suppression, SuppressionSet};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

const KEY_FILE: &str = "audit.key";
const LOG_DIR: &str = "logs";
const SUPPRESSIONS_FILE: &str = "suppressions.toml";
const MANUAL_ACTIONS_FILE: &str = "manual-actions.jsonl";

#[derive(Debug, Parser)]
#[command(name = "grabe", version, about = "grabe security event CLI")]
struct Cli {
    #[arg(long, global = true, default_value_os_t = default_data_dir())]
    data_dir: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    Threats {
        #[command(subcommand)]
        command: ThreatsCommand,
    },
    Log {
        #[command(subcommand)]
        command: LogCommand,
    },
    Allow {
        event_id: u64,
        #[arg(long)]
        days: Option<i64>,
        #[arg(long)]
        yes: bool,
    },
    Suppressions {
        #[command(subcommand)]
        command: SuppressionsCommand,
    },
    Contain {
        #[command(subcommand)]
        command: ContainCommand,
    },
    Status,
    Version,
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    Check {
        #[arg(long)]
        config: Option<PathBuf>,
    },
}
#[derive(Debug, Subcommand)]
enum ThreatsCommand {
    Check {
        #[arg(long)]
        threats: Option<PathBuf>,
    },
}
#[derive(Debug, Subcommand)]
enum LogCommand {
    Verify,
    Tail {
        #[arg(long)]
        follow: bool,
        #[arg(short = 'n', default_value_t = 10)]
        n: usize,
        #[arg(long)]
        redact: bool,
    },
}
#[derive(Debug, Subcommand)]
enum SuppressionsCommand {
    List,
    Remove { id: String },
}
#[derive(Debug, Subcommand)]
enum ContainCommand {
    Kill {
        pid: u32,
        #[arg(long)]
        yes: bool,
    },
    Resume {
        pid: u32,
        #[arg(long)]
        yes: bool,
    },
}

fn main() {
    if let Err(error) = run(Cli::parse()) {
        eprintln!("{error:#}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    let data_dir = cli.data_dir;
    match cli.command {
        Command::Config {
            command: ConfigCommand::Check { config },
        } => {
            let path = config.unwrap_or_else(default_config_path);
            match grabe_config::Config::check(&path) {
                Ok(()) => println!("OK"),
                Err(error) => bail!("{error}"),
            }
        }
        Command::Threats {
            command: ThreatsCommand::Check { threats },
        } => {
            let path = threats.unwrap_or_else(default_threats_path);
            let (_, report) =
                ThreatSet::load_dir(&path).map_err(|error| anyhow::anyhow!("{error}"))?;
            println!(
                "rules: hashes={} structural={} iocs={} patterns={} sequences={}",
                report.rule_counts.hashes,
                report.rule_counts.structural,
                report.rule_counts.iocs,
                report.rule_counts.patterns,
                report.rule_counts.sequences
            );
            for file in report.files {
                println!("{} sha256={}", file.name, file.sha256);
            }
        }
        Command::Log { command } => match command {
            LogCommand::Verify => verify_logs(&data_dir)?,
            LogCommand::Tail { follow, n, redact } => tail(&data_dir, n, redact, follow)?,
        },
        Command::Allow {
            event_id,
            days,
            yes,
        } => allow(&data_dir, event_id, days, yes)?,
        Command::Suppressions { command } => suppressions(&data_dir, command)?,
        Command::Contain { command } => contain_action(&data_dir, command)?,
        Command::Status => status(&data_dir)?,
        Command::Version => println!("grabe {}", env!("CARGO_PKG_VERSION")),
    }
    Ok(())
}

#[cfg(windows)]
fn contain_action(data_dir: &Path, command: ContainCommand) -> Result<()> {
    let (pid, mode, yes) = match command {
        ContainCommand::Kill { pid, yes } => (pid, grabe_contain::Mode::Terminate, yes),
        ContainCommand::Resume { pid, yes } => (pid, grabe_contain::Mode::Resume, yes),
    };
    let guards = grabe_contain::GuardRails::for_current_process(cli_bundle_dirs());
    let backend = grabe_contain::NativeContainment::new(guards);
    let verb = if mode == grabe_contain::Mode::Terminate {
        "terminate"
    } else {
        "resume"
    };
    println!("Will {verb} process {pid}.");
    if !yes {
        print!("Continue? [y/N] ");
        io::stdout().flush()?;
        let mut answer = String::new();
        io::stdin().lock().read_line(&mut answer)?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            bail!("cancelled");
        }
    }
    let outcome = backend.contain_current(pid, mode);
    append_manual_action(
        data_dir,
        pid,
        if mode == grabe_contain::Mode::Terminate {
            grabe_logger::ManualAction::Kill
        } else {
            grabe_logger::ManualAction::Resume
        },
        &outcome,
    )?;
    println!("{outcome:?}");
    if matches!(&outcome, grabe_contain::Outcome::Refused(_)) {
        bail!("containment refused by guard rails");
    }
    Ok(())
}

fn append_manual_action(
    data_dir: &Path,
    pid: u32,
    action: grabe_logger::ManualAction,
    outcome: &grabe_contain::Outcome,
) -> Result<()> {
    #[derive(serde::Serialize)]
    struct Entry<'a> {
        time: chrono::DateTime<Utc>,
        pid: u32,
        action: grabe_logger::ManualAction,
        outcome: &'a grabe_contain::Outcome,
    }
    std::fs::create_dir_all(data_dir)?;
    let path = data_dir.join(MANUAL_ACTIONS_FILE);
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    // TODO(windows-acl): protect the journal with a restrictive Windows ACL.
    // TODO(windows-acl): protect the journal with a restrictive Windows ACL.
    serde_json::to_writer(
        &mut file,
        &Entry {
            time: Utc::now(),
            pid,
            action,
            outcome,
        },
    )?;
    file.write_all(b"\n")?;
    file.sync_data()?;
    Ok(())
}

#[cfg(windows)]
fn cli_bundle_dirs() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(path) = std::env::var_os("TOR_BROWSER_DIR") {
        paths.push(PathBuf::from(path));
    }
    for (variable, tail) in [
        ("LOCALAPPDATA", "Tor Browser"),
        ("PROGRAMFILES", "Tor Browser"),
        ("USERPROFILE", "Desktop\\Tor Browser"),
        ("USERPROFILE", "Downloads\\Tor Browser"),
    ] {
        if let Some(base) = std::env::var_os(variable) {
            paths.push(PathBuf::from(base).join(tail));
        }
    }
    paths
}

#[cfg(not(windows))]
fn contain_action(_: &Path, _: ContainCommand) -> Result<()> {
    bail!("process containment commands are available on Windows only")
}

fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("grabe")
    }
    #[cfg(unix)]
    {
        PathBuf::from("/var/lib/grabe")
    }
    #[cfg(not(any(windows, unix)))]
    {
        PathBuf::from("grabe-data")
    }
}
fn default_config_path() -> PathBuf {
    PathBuf::from("config/config.toml")
}
fn default_threats_path() -> PathBuf {
    PathBuf::from("threats")
}
fn log_path(data: &Path) -> PathBuf {
    data.join(LOG_DIR)
}
fn suppression_path(data: &Path) -> PathBuf {
    data.join(SUPPRESSIONS_FILE)
}

fn verify_logs(data: &Path) -> Result<()> {
    let key = grabe_logger::load_key(&data.join(KEY_FILE)).context("could not load audit key")?;
    let report = verify_dir(&log_path(data), &key)?;
    print_verify(&report);
    if !report.ok {
        bail!("audit log verification failed");
    }
    Ok(())
}
fn print_verify(report: &DirVerifyReport) {
    println!(
        "files: {}\nlines: {}\ngaps: {}\nreordered: {}\nfirst bad seq: {}\nfirst bad file: {}\ntrusted anchor: {}",
        report.files,
        report.lines,
        report.gaps,
        report.reordered,
        opt_display(report.first_bad_seq),
        report
            .first_bad_file
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "none".into()),
        report.trusted_anchor.as_deref().unwrap_or("none")
    );
    let last = report
        .per_file
        .iter()
        .rev()
        .find(|f| f.report.last_seq.is_some());
    println!(
        "last seq: {}\nlast hmac: {}",
        last.and_then(|f| f.report.last_seq)
            .map(|v| v.to_string())
            .unwrap_or_else(|| "none".into()),
        last.and_then(|f| f.report.last_hmac.as_deref())
            .unwrap_or("none")
    );
}
fn opt_display(value: Option<u64>) -> String {
    value
        .map(|v| v.to_string())
        .unwrap_or_else(|| "none".into())
}

fn read_lines(data: &Path) -> Result<Vec<(PathBuf, String)>> {
    let dir = log_path(data);
    let mut paths = std::fs::read_dir(&dir)
        .with_context(|| format!("could not read {}", dir.display()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("audit-") && n.ends_with(".jsonl"))
        })
        .collect::<Vec<_>>();
    paths.sort();
    let mut lines = Vec::new();
    for path in paths {
        let file = std::fs::File::open(&path)?;
        for line in io::BufReader::new(file).lines() {
            match line {
                Ok(line) => lines.push((path.clone(), line)),
                Err(error) => lines.push((path.clone(), format!("<malformed line: {error}>"))),
            }
        }
    }
    Ok(lines)
}
fn tail(data: &Path, n: usize, redact: bool, follow: bool) -> Result<()> {
    let mut seen = std::collections::HashSet::new();
    loop {
        let lines = read_lines(data)?;
        let start = if follow && seen.is_empty() {
            lines.len().saturating_sub(n)
        } else if follow {
            0
        } else {
            lines.len().saturating_sub(n)
        };
        for (path, raw) in lines.iter().skip(start) {
            let key = format!("{}:{}", path.display(), raw);
            if follow && !seen.insert(key) {
                continue;
            }
            match serde_json::from_str::<LogLine>(raw) {
                Ok(line) => println!("{}", format_line(&line, redact)),
                Err(_) => println!("<malformed log line>"),
            }
        }
        if !follow {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    #[allow(unreachable_code)]
    Ok(())
}
fn format_line(line: &LogLine, redact: bool) -> String {
    match &line.record {
        LogRecord::Event(body) => {
            let exe = if redact {
                redact_text(body.event.event.exe_path.as_str())
            } else {
                body.event.event.exe_path.to_string()
            };
            let tags = if body.extra_tags.is_empty() {
                format!("{:?}", body.event.tags)
            } else {
                format!("{:?} + {:?}", body.event.tags, body.extra_tags)
            };
            format!(
                "{} seq={} decision={:?} score={:.3} exe={} rules=[{}] tags={}",
                body.timestamp.to_rfc3339(),
                line.seq,
                body.decision,
                body.event.score,
                exe,
                body.event
                    .matched_rules
                    .iter()
                    .map(|r| r.as_str())
                    .collect::<Vec<_>>()
                    .join(","),
                tags
            )
        }
        LogRecord::ContainmentAction {
            timestamp,
            event_id,
            pid,
            mode,
            outcome,
            latency_ms,
            reason,
        } => format!(
            "{} seq={} containment event={} pid={} mode={:?} outcome={:?} latency={}ms reason={}",
            timestamp.to_rfc3339(),
            line.seq,
            event_id,
            pid,
            mode,
            outcome,
            latency_ms,
            reason.map_or_else(|| "none".to_owned(), |value| format!("{value:?}"))
        ),
        LogRecord::ManualActionReported {
            timestamp,
            pid,
            action,
            outcome,
        } => format!(
            "{} seq={} manual {:?} pid={} outcome={:?} (reported by CLI)",
            timestamp.to_rfc3339(),
            line.seq,
            action,
            pid,
            outcome
        ),
        other => format!(
            "{} seq={} record={:?}",
            other.timestamp().to_rfc3339(),
            line.seq,
            other
        ),
    }
}
fn redact_text(text: &str) -> String {
    let mut output = String::new();
    for part in text.split_inclusive(char::is_whitespace) {
        let mut redacted = part.to_owned();
        for marker in ["/home/", "\\home\\", "\\Users\\", "/Users/"] {
            if let Some(start) = redacted
                .to_ascii_lowercase()
                .find(&marker.to_ascii_lowercase())
            {
                let name_start = start + marker.len();
                if let Some(relative_end) = redacted[name_start..].find(['/', '\\']) {
                    redacted.replace_range(name_start..name_start + relative_end, "[user]");
                }
            }
        }
        let mut remaining = redacted.as_str();
        while !remaining.is_empty() {
            let boundary = remaining
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-')
                .unwrap_or(remaining.len());
            let (token, tail) = remaining.split_at(boundary);
            if token.to_ascii_lowercase().contains(".onion") {
                output.push_str("[redacted-onion]");
            } else {
                output.push_str(token);
            }
            if tail.is_empty() {
                break;
            }
            let separator = tail.chars().next().unwrap();
            output.push(separator);
            remaining = &tail[separator.len_utf8()..];
        }
    }
    output
}

fn allow(data: &Path, event_id: u64, days: Option<i64>, yes: bool) -> Result<()> {
    let days = days.unwrap_or(grabe_policy::DEFAULT_SUPPRESSION_DAYS);
    if !(1..=grabe_policy::MAX_SUPPRESSION_DAYS).contains(&days) {
        bail!("days must be between 1 and 90");
    }
    let found = read_lines(data)?
        .into_iter()
        .filter_map(|(_, raw)| serde_json::from_str::<LogLine>(&raw).ok())
        .find_map(|line| match line.record {
            LogRecord::Event(body) if body.event.id == event_id => Some(body.event),
            _ => None,
        })
        .ok_or_else(|| anyhow::anyhow!("event {event_id} not found"))?;
    let tags = found.tags;
    if tags.contains(ThreatTags::CRITICAL_HIT) {
        bail!("refusing suppression: event carries CRITICAL_HIT");
    }
    if tags.contains(ThreatTags::SANDBOX_EVASION) {
        bail!("refusing suppression: event carries SANDBOX_EVASION");
    }
    if found.event.cmdline.is_empty()
        || found
            .event
            .flags()
            .contains(RawEventFlags::CMDLINE_UNAVAILABLE)
    {
        bail!("refusing suppression: command line is empty or unavailable");
    }
    if found.event.parent_exe.is_empty() || tags.contains(ThreatTags::PARENT_UNKNOWN) {
        bail!("refusing suppression: parent executable is empty or unknown");
    }
    if found
        .event
        .flags()
        .intersects(RawEventFlags::EXE_PATH_TRUNCATED | RawEventFlags::CMDLINE_TRUNCATED)
        || found.event.exe_path.len() >= EXE_PATH_CAP
        || found.event.cmdline.len() >= CMDLINE_CAP
        || found.event.parent_exe.len() >= EXE_PATH_CAP
    {
        bail!("refusing suppression: a matched field is truncated");
    }
    let suppression = Suppression::for_event_with_note(
        format!("event-{event_id}"),
        &found,
        "",
        Utc::now(),
        days,
    )?;
    println!(
        "Will suppress exe_path={} cmdline_sha256={} parent_exe={} for {} days",
        suppression.exe_path, suppression.cmdline_sha256, suppression.parent_exe, days
    );
    if !yes {
        print!("Create suppression? [y/N] ");
        io::stdout().flush()?;
        let mut answer = String::new();
        io::stdin().lock().read_line(&mut answer)?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            bail!("cancelled");
        }
    }
    let path = suppression_path(data);
    let (set, _) = SuppressionSet::load(&path)?;
    if set.entries().iter().any(|entry| entry.id == suppression.id) {
        bail!("suppression for event {event_id} already exists");
    }
    let mut entries = set.entries().to_vec();
    entries.push(suppression);
    SuppressionSet::from_entries(entries).save_atomic(&path)?;
    println!("suppression created");
    Ok(())
}

fn suppressions(data: &Path, command: SuppressionsCommand) -> Result<()> {
    let path = suppression_path(data);
    let (set, _) = SuppressionSet::load(&path)?;
    match command {
        SuppressionsCommand::List => {
            for item in set.entries() {
                println!(
                    "{} event={} exe={} parent={} expires={}",
                    item.id, item.event_id, item.exe_path, item.parent_exe, item.expires
                );
            }
        }
        SuppressionsCommand::Remove { id } => {
            let entries = set
                .entries()
                .iter()
                .filter(|item| item.id != id)
                .cloned()
                .collect::<Vec<_>>();
            if entries.len() == set.len() {
                bail!("suppression {id} not found");
            }
            SuppressionSet::from_entries(entries).save_atomic(&path)?;
            println!("removed {id}");
        }
    }
    Ok(())
}

fn status(data: &Path) -> Result<()> {
    let key_present = data.join(KEY_FILE).is_file();
    let logs = log_path(data);
    let mut size = 0u64;
    let mut newest: Option<(PathBuf, std::time::SystemTime)> = None;
    if logs.exists() {
        for entry in std::fs::read_dir(&logs)? {
            let entry = entry?;
            let meta = entry.metadata()?;
            if meta.is_file() {
                size += meta.len();
                let modified = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
                if newest.as_ref().is_none_or(|(_, time)| modified > *time) {
                    newest = Some((entry.path(), modified));
                }
            }
        }
    }
    let (suppressions, _) = SuppressionSet::load(&suppression_path(data))?;
    let suppression_count = suppressions.len();
    let (last_seq, last_time) = if key_present && logs.exists() {
        let key = grabe_logger::load_key(&data.join(KEY_FILE))?;
        let report = verify_dir(&logs, &key)?;
        let last = report
            .per_file
            .iter()
            .rev()
            .find(|f| f.report.last_seq.is_some());
        (
            last.and_then(|f| f.report.last_seq),
            last.and_then(|f| f.report.last_timestamp),
        )
    } else {
        (None, None)
    };
    println!(
        "key present: {key_present}\nlog directory size: {size} bytes\nnewest segment: {}\nlast seq: {}\nlast time: {}\nactive suppressions: {suppression_count}\ndaemon liveness: not implemented yet",
        newest
            .map(|(p, _)| p.display().to_string())
            .unwrap_or_else(|| "none".into()),
        opt_display(last_seq),
        last_time
            .map(|t| t.to_rfc3339())
            .unwrap_or_else(|| "none".into())
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use grabe_events::{ClassifiedEvent, Decision, EventKind, RawEvent};
    use grabe_logger::{Key, LogEntryBody, Logger, LoggerOptions};

    fn event(id: u64, tags: ThreatTags, cmdline: &str, parent: &str) -> ClassifiedEvent {
        let mut raw = RawEvent::new(1, 2, 0, 0, EventKind::ProcessSpawn);
        raw.set_exe_path("/usr/bin/demo");
        raw.set_parent_exe(parent);
        raw.set_cmdline(cmdline);
        let mut event = ClassifiedEvent::new(id, raw);
        event.score = 0.75;
        event.tags = tags;
        event
    }

    fn write_event(data: &Path, event: ClassifiedEvent) {
        std::fs::create_dir_all(data.join(LOG_DIR)).unwrap();
        let key = Key::from_bytes([7; 32]);
        std::fs::write(data.join(KEY_FILE), key.as_bytes()).unwrap();
        let (mut logger, _) =
            Logger::open_dir(data.join(LOG_DIR), key, LoggerOptions::default()).unwrap();
        logger
            .append(LogRecord::Event(LogEntryBody {
                timestamp: Utc::now(),
                event,
                decision: Decision::Alert(grabe_events::AlertLevel::High),
                extra_tags: Vec::new(),
                suppressed_by: None,
            }))
            .unwrap();
    }

    fn cli(data: &Path, command: Command) -> Cli {
        Cli {
            data_dir: data.to_path_buf(),
            command,
        }
    }

    #[test]
    fn logger_verify_succeeds_and_detects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        write_event(
            dir.path(),
            event(1, ThreatTags::empty(), "demo --safe", "/bin/sh"),
        );
        let key = grabe_logger::load_key(&dir.path().join(KEY_FILE)).unwrap();
        assert!(verify_dir(&log_path(dir.path()), &key).unwrap().ok);
        let path = std::fs::read_dir(log_path(dir.path()))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let contents = std::fs::read_to_string(&path)
            .unwrap()
            .replace("demo --safe", "demo --evil");
        std::fs::write(path, contents).unwrap();
        assert!(!verify_dir(&log_path(dir.path()), &key).unwrap().ok);
    }

    #[test]
    fn tail_format_and_redaction_are_readable() {
        let dir = tempfile::tempdir().unwrap();
        write_event(
            dir.path(),
            event(9, ThreatTags::empty(), "visit abcdef.onion", "/bin/sh"),
        );
        let raw = read_lines(dir.path()).unwrap().pop().unwrap().1;
        let line: LogLine = serde_json::from_str(&raw).unwrap();
        let rendered = format_line(&line, true);
        assert!(rendered.contains("seq=1"));
        assert!(rendered.contains("score=0.750"));
        assert!(!redact_text("host abcdef.onion").contains("abcdef.onion"));
        assert!(!redact_text("/home/alice/file").contains("alice"));
    }

    #[test]
    fn tail_formats_containment_action_readably() {
        let line = LogLine {
            seq: 7,
            record: LogRecord::ContainmentAction {
                timestamp: Utc::now(),
                event_id: 12,
                pid: 99,
                mode: grabe_contain::Mode::Suspend,
                outcome: grabe_contain::Outcome::IdentityMismatch,
                latency_ms: 31,
                reason: None,
            },
            prev_hmac: String::new(),
            hmac: String::new(),
        };
        let rendered = format_line(&line, false);
        assert!(rendered.contains("containment event=12 pid=99"));
        assert!(rendered.contains("IdentityMismatch latency=31ms"));
        assert!(rendered.contains("reason=none"));
    }

    #[test]
    fn tail_marks_manual_actions_as_cli_reported() {
        let line = LogLine {
            seq: 8,
            record: LogRecord::ManualActionReported {
                timestamp: Utc::now(),
                pid: 99,
                action: grabe_logger::ManualAction::Resume,
                outcome: grabe_contain::Outcome::DryRun,
            },
            prev_hmac: String::new(),
            hmac: String::new(),
        };
        let rendered = format_line(&line, false);
        assert!(rendered.contains("(reported by CLI)"));
        assert!(rendered.contains("manual Resume pid=99"));
    }

    #[test]
    fn parses_manual_containment_commands() {
        let kill = Cli::try_parse_from(["grabe", "contain", "kill", "42", "--yes"]).unwrap();
        assert!(matches!(
            kill.command,
            Command::Contain {
                command: ContainCommand::Kill { pid: 42, yes: true }
            }
        ));
        let resume = Cli::try_parse_from(["grabe", "contain", "resume", "42"]).unwrap();
        assert!(matches!(
            resume.command,
            Command::Contain {
                command: ContainCommand::Resume {
                    pid: 42,
                    yes: false
                }
            }
        ));
    }

    #[test]
    fn manual_action_appends_one_journal_line_and_never_opens_audit_files() {
        let dir = tempfile::tempdir().unwrap();
        let outcome = grabe_contain::Outcome::DryRun;
        append_manual_action(dir.path(), 42, grabe_logger::ManualAction::Kill, &outcome).unwrap();
        let journal = dir.path().join(MANUAL_ACTIONS_FILE);
        let contents = std::fs::read_to_string(&journal).unwrap();
        assert_eq!(contents.lines().count(), 1);
        let value: serde_json::Value = serde_json::from_str(contents.trim()).unwrap();
        assert_eq!(value["pid"], 42);
        assert_eq!(value["action"], "kill");
        assert!(!dir.path().join(KEY_FILE).exists());
        assert!(!dir.path().join(LOG_DIR).exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(journal).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn guard_rail_refusal_appends_only_refused_line() {
        let dir = tempfile::tempdir().unwrap();
        let refused = grabe_contain::Outcome::Refused("protected pid".into());
        append_manual_action(dir.path(), 1, grabe_logger::ManualAction::Kill, &refused).unwrap();
        let contents = std::fs::read_to_string(dir.path().join(MANUAL_ACTIONS_FILE)).unwrap();
        assert_eq!(contents.lines().count(), 1);
        assert!(contents.contains("protected pid"));
        assert!(!dir.path().join(KEY_FILE).exists());
        assert!(!dir.path().join(LOG_DIR).exists());
    }

    #[test]
    fn allow_refuses_all_five_unsafe_event_classes() {
        let cases = [
            event(1, ThreatTags::CRITICAL_HIT, "x", "p"),
            event(2, ThreatTags::SANDBOX_EVASION, "x", "p"),
            event(3, ThreatTags::empty(), "", "p"),
            event(4, ThreatTags::PARENT_UNKNOWN, "x", ""),
        ];
        for item in cases {
            let dir = tempfile::tempdir().unwrap();
            let id = item.id;
            write_event(dir.path(), item);
            assert!(allow(dir.path(), id, None, true).is_err());
        }
        let dir = tempfile::tempdir().unwrap();
        let mut unavailable = event(6, ThreatTags::empty(), "x", "p");
        unavailable.event.flags |= RawEventFlags::CMDLINE_UNAVAILABLE.bits();
        write_event(dir.path(), unavailable);
        assert!(allow(dir.path(), 6, None, true).is_err());

        let dir = tempfile::tempdir().unwrap();
        let mut truncated = event(5, ThreatTags::empty(), "x", "p");
        truncated.event.flags |= RawEventFlags::CMDLINE_TRUNCATED.bits();
        write_event(dir.path(), truncated);
        assert!(allow(dir.path(), 5, None, true).is_err());
    }

    #[test]
    fn allow_success_is_honoured_by_policy_set_matcher() {
        let dir = tempfile::tempdir().unwrap();
        let item = event(42, ThreatTags::empty(), "demo --safe", "/bin/sh");
        write_event(dir.path(), item.clone());
        allow(dir.path(), 42, Some(10), true).unwrap();
        let (set, report) = SuppressionSet::load(&suppression_path(dir.path())).unwrap();
        assert_eq!(report.loaded, 1);
        assert!(set.find_for_event(&item).is_some());
    }

    #[test]
    fn status_handles_empty_data_directory() {
        let dir = tempfile::tempdir().unwrap();
        status(dir.path()).unwrap();
    }

    #[test]
    fn command_dispatch_accepts_data_dir_and_version() {
        let parsed = Cli::try_parse_from(["grabe", "--data-dir", "tmp", "version"]).unwrap();
        assert_eq!(parsed.data_dir, PathBuf::from("tmp"));
        let _ = cli(Path::new("tmp"), Command::Version);
    }
}
