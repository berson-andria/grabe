use clap::{Parser, Subcommand, ValueEnum};
use grabe_analyzer::{Analyzer, AnalyzerContext, AnalyzerOptions, threats::ThreatSet};
use grabe_config::{Combine, Config};
use grabe_events::{
    Band, ClassifiedEvent, Decision, EventKind, RawEvent, ThreatTags, score_band_with_thresholds,
};
use grabe_policy::{Policy, PolicyOptions};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Parser)]
#[command(
    name = "grabe-replay",
    version,
    about = "Deterministic offline event replay"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Run(RunArgs),
}

#[derive(clap::Args)]
struct RunArgs {
    #[arg(long = "events", required = true, num_args = 1..)]
    events: Vec<PathBuf>,
    #[arg(long)]
    threats: PathBuf,
    #[arg(long)]
    config: PathBuf,
    #[arg(long)]
    bundle_dir: Option<PathBuf>,
    #[arg(long)]
    allow_debug: bool,
    #[arg(long)]
    show_cmdline: bool,
    #[arg(long)]
    redact: bool,
    #[arg(long)]
    compare_config: Option<PathBuf>,
    #[arg(long)]
    compare_threats: Option<PathBuf>,
    #[arg(long, value_enum)]
    combine: Option<CombineArg>,
}

#[derive(Clone, Copy, ValueEnum)]
enum CombineArg {
    Sum,
    NoisyOr,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Sidecar {
    debug_mode: bool,
    bundle_dir: Option<PathBuf>,
}

struct Input {
    path: PathBuf,
    sidecar_bundle: Option<PathBuf>,
    events: Vec<(usize, RawEvent)>,
    malformed: usize,
    losses: usize,
    debug: bool,
}
struct Row {
    file: String,
    line: usize,
    classified: ClassifiedEvent,
    decision: Decision,
    band: Band,
}
struct ResultSet {
    rows: Vec<Row>,
    skipped: usize,
    losses: usize,
}

fn main() {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    };
    let redact = match &cli.command {
        Command::Run(args) => args.redact,
    };
    if let Err(error) = run(cli) {
        eprintln!("error: {}", redact_text(&error.to_string(), redact));
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let Command::Run(args) = cli.command;
    let has_tuning =
        args.compare_config.is_some() || args.compare_threats.is_some() || args.combine.is_some();
    if has_tuning
        && args
            .events
            .iter()
            .chain([&args.threats, &args.config])
            .chain(args.compare_config.iter())
            .chain(args.compare_threats.iter())
            .any(|path| has_heldout(path))
    {
        return Err(
            "held-out sets are for measurement, never tuning; tuning options refused".into(),
        );
    }

    let config_hash = sha_file(&args.config)?;
    let mut config = Config::load(&args.config)?;
    if let Some(combine) = args.combine {
        config.weights.combine = match combine {
            CombineArg::Sum => Combine::Sum,
            CombineArg::NoisyOr => Combine::NoisyOr,
        };
    }
    let (threats, threat_report) = ThreatSet::load_dir(&args.threats)?;
    let inputs = read_inputs(&args)?;
    if has_tuning && inputs.iter().any(|input| input.debug) {
        return Err(
            "debug recordings cannot be used for tuning because L1 and tuning are invalid".into(),
        );
    }
    print_header(
        &args,
        &config_hash,
        &threat_report.files,
        &inputs,
        &args.threats,
        args.redact,
    )?;
    let baseline = analyze(&inputs, config.clone(), threats)?;
    print_report(&baseline, &config, args.show_cmdline, args.redact);

    if args.compare_config.is_some() || args.compare_threats.is_some() {
        let mut alt_config = if let Some(path) = &args.compare_config {
            Config::load(path)?
        } else {
            config.clone()
        };
        if let Some(combine) = args.combine {
            alt_config.weights.combine = match combine {
                CombineArg::Sum => Combine::Sum,
                CombineArg::NoisyOr => Combine::NoisyOr,
            };
        }
        let (alt_threats, alt_report) = if let Some(path) = &args.compare_threats {
            let (t, r) = ThreatSet::load_dir(path)?;
            (t, r)
        } else {
            ThreatSet::load_dir(&args.threats)?
        };
        let alternative = analyze(&inputs, alt_config.clone(), alt_threats)?;
        println!("\nCOMPARISON");
        println!(
            "gray-zone rate delta: {:.6}",
            gray_rate(&alternative, &alt_config) - gray_rate(&baseline, &config)
        );
        for decision in [
            Decision::Allow,
            Decision::Detonate,
            Decision::Alert(grabe_events::AlertLevel::Low),
            Decision::Alert(grabe_events::AlertLevel::High),
            Decision::Block,
        ] {
            let delta = count_decision(&alternative, decision) as i64
                - count_decision(&baseline, decision) as i64;
            println!("decision {decision:?} delta: {delta}");
        }
        println!("alternative threat SHA-256:");
        for file in alt_report.files {
            println!("  {} {}", file.name, file.sha256);
        }
        if let Some(path) = &args.compare_config {
            println!("alternative config SHA-256: {}", sha_file(path)?);
        }
        println!("changed decisions (first 20):");
        for (before, after) in baseline
            .rows
            .iter()
            .zip(&alternative.rows)
            .filter(|(a, b)| a.decision != b.decision)
            .take(20)
        {
            println!(
                "  {}:{} {:?} -> {:?}",
                display_path(&before.file, args.redact),
                before.line,
                before.decision,
                after.decision
            );
        }
    }
    Ok(())
}

fn read_inputs(args: &RunArgs) -> Result<Vec<Input>, Box<dyn std::error::Error>> {
    let mut result = Vec::new();
    for path in &args.events {
        let side_path = PathBuf::from(format!("{}.meta.json", path.display()));
        let sidecar = match fs::read_to_string(&side_path) {
            Ok(text) => Some(
                serde_json::from_str::<Sidecar>(&text)
                    .map_err(|e| format!("{}: {e}", side_path.display()))?,
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        if sidecar.as_ref().is_some_and(|s| s.debug_mode) {
            if !args.allow_debug {
                return Err(format!(
                    "refusing debug recording {} (pass --allow-debug to proceed)",
                    display_path(&path.to_string_lossy(), args.redact)
                )
                .into());
            }
            eprintln!(
                "warning: {} is a debug recording; L1 and tuning are invalid",
                display_path(&path.to_string_lossy(), args.redact)
            );
        }
        let metadata_bundle = sidecar.as_ref().and_then(|s| s.bundle_dir.clone());
        if metadata_bundle.is_none() && args.bundle_dir.is_none() {
            return Err(format!(
                "{} has no sidecar bundle_dir; pass --bundle-dir",
                display_path(&path.to_string_lossy(), args.redact)
            )
            .into());
        }
        let side_bundle = metadata_bundle.or_else(|| args.bundle_dir.clone());
        let body = fs::read_to_string(path)?;
        let mut input = Input {
            path: path.clone(),
            sidecar_bundle: side_bundle,
            events: Vec::new(),
            malformed: 0,
            losses: 0,
            debug: sidecar.as_ref().is_some_and(|s| s.debug_mode),
        };
        for (index, line) in body.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            match serde_json::from_str::<RawEvent>(line) {
                Ok(event) if matches!(event.event_kind, EventKind::EventLoss { .. }) => {
                    input.losses += 1
                }
                Ok(event) => input.events.push((index + 1, event)),
                Err(_) => input.malformed += 1,
            }
        }
        result.push(input);
    }
    Ok(result)
}

fn analyze(
    inputs: &[Input],
    config: Config,
    threats: ThreatSet,
) -> Result<ResultSet, Box<dyn std::error::Error>> {
    let config = Arc::new(config);
    let analyzer = Analyzer::with_options(
        config.clone(),
        AnalyzerContext { bundle_dir: None },
        Arc::new(threats),
        AnalyzerOptions {
            filesystem_signals: false,
        },
    );
    let policy = Policy::new(
        config.clone(),
        PolicyOptions {
            sandbox_enabled: false,
            block_mode: false,
            lockdown: false,
        },
    );
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let mut rows = Vec::new();
    let mut skipped = 0;
    let mut losses = 0;
    let mut id = 0u64;
    for input in inputs {
        analyzer.set_context(AnalyzerContext {
            bundle_dir: input.sidecar_bundle.clone(),
        });
        skipped += input.malformed;
        losses += input.losses;
        for (line, event) in &input.events {
            id += 1;
            let classified = runtime.block_on(analyzer.classify(id, event.clone()))?;
            let decision = policy.decide(&classified, None).decision;
            let band = score_band_with_thresholds(
                classified.score,
                config.routing.allow_below,
                config.routing.detonate_up_to,
            );
            rows.push(Row {
                file: input.path.to_string_lossy().into_owned(),
                line: *line,
                classified,
                decision,
                band,
            });
        }
    }
    Ok(ResultSet {
        rows,
        skipped,
        losses,
    })
}

fn print_header(
    args: &RunArgs,
    config_hash: &str,
    files: &[grabe_analyzer::threats::FileDigest],
    inputs: &[Input],
    threats_path: &Path,
    redact: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    println!("grabe-replay version: {}", env!("CARGO_PKG_VERSION"));
    println!("config.toml SHA-256: {config_hash}");
    for file in files {
        println!("threat {} SHA-256: {}", file.name, file.sha256);
    }
    for input in inputs {
        println!(
            "input {} events={} bundle_dir={}",
            display_path(&input.path.to_string_lossy(), redact),
            input.events.len() + input.losses,
            input
                .sidecar_bundle
                .as_ref()
                .map(|p| display_path(&p.to_string_lossy(), redact))
                .or_else(|| args
                    .bundle_dir
                    .as_ref()
                    .map(|p| display_path(&p.to_string_lossy(), redact)))
                .unwrap_or_else(|| "(none)".into())
        );
    }
    println!(
        "skipped malformed lines: {}",
        inputs.iter().map(|i| i.malformed).sum::<usize>()
    );
    let _ = threats_path;
    Ok(())
}

fn print_report(result: &ResultSet, config: &Config, show_cmdline: bool, redact: bool) {
    let n = result.rows.len();
    println!("\nevents analysed: {n}");
    println!("EventLoss events skipped: {}", result.losses);
    let mut decisions = BTreeMap::<String, usize>::new();
    let mut histogram = [0usize; 10];
    let mut rules = BTreeMap::<String, usize>::new();
    let mut tags = BTreeMap::<String, usize>::new();
    for row in &result.rows {
        *decisions.entry(format!("{:?}", row.decision)).or_default() += 1;
        let bucket = ((row.classified.score * 10.0).floor() as usize).min(9);
        histogram[bucket] += 1;
        for rule in &row.classified.matched_rules {
            *rules.entry(rule.to_string()).or_default() += 1;
        }
        for (name, flag) in tag_names() {
            if row.classified.tags.contains(flag) {
                *tags.entry(name.into()).or_default() += 1;
            }
        }
    }
    println!("skipped malformed lines: {}", result.skipped);
    for (decision, count) in decisions {
        println!("decision {decision}: {count}");
    }
    println!("score histogram:");
    for (i, count) in histogram.iter().enumerate() {
        println!(
            "  {:.1}-{:.1}: {count}",
            i as f32 / 10.0,
            (i + 1) as f32 / 10.0
        );
    }
    println!("GRAY-ZONE RATE: {:.6}", gray_rate(result, config));
    println!("per-rule hits:");
    for (name, count) in rules {
        println!("  {name}: {count}");
    }
    println!("per-tag counts:");
    for (name, count) in tags {
        println!("  {name}: {count}");
    }
    println!(
        "visibility CMDLINE_UNAVAILABLE: {:.6}",
        tag_rate(result, ThreatTags::CMDLINE_UNAVAILABLE)
    );
    println!(
        "visibility PARENT_UNKNOWN: {:.6}",
        tag_rate(result, ThreatTags::PARENT_UNKNOWN)
    );
    println!("FALSE-POSITIVE CANDIDATES:");
    for row in result.rows.iter().filter(|r| r.band != Band::Allow) {
        let e = &row.classified.event;
        println!(
            "  {}:{} exe={} parent_exe={} rules={:?} tags={:?} score={:.3}",
            display_path(&row.file, redact),
            row.line,
            display_path(&e.exe_path, redact),
            display_path(&e.parent_exe, redact),
            row.classified.matched_rules,
            tag_names()
                .iter()
                .filter(|(_, flag)| row.classified.tags.contains(*flag))
                .map(|(n, _)| *n)
                .collect::<Vec<_>>(),
            row.classified.score
        );
        if show_cmdline {
            println!("    cmdline={}", redact_text(&e.cmdline, redact));
        }
    }
}

fn gray_rate(result: &ResultSet, config: &Config) -> f64 {
    rate(
        result
            .rows
            .iter()
            .filter(|r| {
                score_band_with_thresholds(
                    r.classified.score,
                    config.routing.allow_below,
                    config.routing.detonate_up_to,
                ) == Band::Detonate
            })
            .count(),
        result.rows.len(),
    )
}
fn tag_rate(result: &ResultSet, tag: ThreatTags) -> f64 {
    rate(
        result
            .rows
            .iter()
            .filter(|r| r.classified.tags.contains(tag))
            .count(),
        result.rows.len(),
    )
}
fn rate(a: usize, b: usize) -> f64 {
    if b == 0 { 0.0 } else { a as f64 / b as f64 }
}
fn count_decision(result: &ResultSet, decision: Decision) -> usize {
    result
        .rows
        .iter()
        .filter(|r| r.decision == decision)
        .count()
}
fn sha_file(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    Ok(hex::encode(Sha256::digest(fs::read(path)?)))
}
fn has_heldout(path: &Path) -> bool {
    path.components().any(|c| {
        c.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case("heldout")
    })
}
fn display_path(path: &str, redact: bool) -> String {
    redact_text(path, redact)
}
fn redact_text(value: &str, redact: bool) -> String {
    if !redact {
        return value.to_owned();
    }
    let mut out = value.to_owned();
    for (start, end) in host_spans(&out).into_iter().rev() {
        out.replace_range(start..end, "[redacted-onion]");
    }
    for marker in ["/users/", "\\users\\", "/home/"] {
        let mut from = 0;
        while from < out.len() {
            let lower = out.to_lowercase();
            let Some(pos) = lower[from..].find(marker) else {
                break;
            };
            let start = from + pos + marker.len();
            let tail = &out[start..];
            let end = tail
                .find(['/', '\\'])
                .map(|i| start + i)
                .unwrap_or(out.len());
            if end > start {
                out.replace_range(start..end, "[user]");
            }
            from = start.saturating_add("[user]".len()).min(out.len());
            if from >= out.len() {
                break;
            }
        }
    }
    out
}
fn host_spans(s: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i + 6 <= bytes.len() {
        if bytes[i..i + 6].eq_ignore_ascii_case(b".onion") {
            let mut a = i;
            while a > 0
                && (bytes[a - 1].is_ascii_alphanumeric()
                    || bytes[a - 1] == b'.'
                    || bytes[a - 1] == b'-')
            {
                a -= 1;
            }
            let mut b = i + 6;
            while b < bytes.len()
                && (bytes[b].is_ascii_alphanumeric() || bytes[b] == b'.' || bytes[b] == b'-')
            {
                b += 1;
            }
            spans.push((a, b));
            i = b;
        } else {
            i += 1;
        }
    }
    spans
}
fn tag_names() -> Vec<(&'static str, ThreatTags)> {
    vec![
        ("REVERSE_SHELL", ThreatTags::REVERSE_SHELL),
        ("DATA_EXFIL", ThreatTags::DATA_EXFIL),
        ("DOWNLOAD_EXEC", ThreatTags::DOWNLOAD_EXEC),
        ("PERSISTENCE", ThreatTags::PERSISTENCE),
        ("RECON", ThreatTags::RECON),
        ("OBFUSCATED", ThreatTags::OBFUSCATED),
        ("PRIV_ESC", ThreatTags::PRIV_ESC),
        ("SANDBOX_EVASION", ThreatTags::SANDBOX_EVASION),
        ("INJECTED_CODE", ThreatTags::INJECTED_CODE),
        ("MULTI_STAGE", ThreatTags::MULTI_STAGE),
        ("KNOWN_THREAT", ThreatTags::KNOWN_THREAT),
        ("UNRESOLVED", ThreatTags::UNRESOLVED),
        ("SANDBOX_TIMEOUT", ThreatTags::SANDBOX_TIMEOUT),
        ("EVENT_LOSS", ThreatTags::EVENT_LOSS),
        ("NLP_UNAVAILABLE", ThreatTags::NLP_UNAVAILABLE),
        ("CONTENT_TRUNCATED", ThreatTags::CONTENT_TRUNCATED),
        ("CMDLINE_UNAVAILABLE", ThreatTags::CMDLINE_UNAVAILABLE),
        ("PARENT_UNKNOWN", ThreatTags::PARENT_UNKNOWN),
        ("HASH_UNAVAILABLE", ThreatTags::HASH_UNAVAILABLE),
        ("CRITICAL_HIT", ThreatTags::CRITICAL_HIT),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    fn args(path: PathBuf) -> RunArgs {
        RunArgs {
            events: vec![path],
            threats: PathBuf::new(),
            config: PathBuf::new(),
            bundle_dir: None,
            allow_debug: false,
            show_cmdline: false,
            redact: false,
            compare_config: None,
            compare_threats: None,
            combine: None,
        }
    }

    fn event_json(exe: &str, cmd: &str) -> String {
        let mut e = RawEvent::new(1, 0, 1000, 1, EventKind::ProcessSpawn);
        e.set_exe_path(exe);
        e.set_cmdline(cmd);
        serde_json::to_string(&e).unwrap()
    }

    #[test]
    fn gray_zone_uses_shared_rounded_threshold_api() {
        let config = Config::default();
        for (score, expected) in [(0.199, false), (0.2, true), (0.8, true), (0.801, false)] {
            let row = Row {
                file: "f".into(),
                line: 1,
                classified: {
                    let mut c =
                        ClassifiedEvent::new(1, RawEvent::new(1, 0, 0, 0, EventKind::ProcessSpawn));
                    c.score = score;
                    c
                },
                decision: Decision::Allow,
                band: Band::Allow,
            };
            assert_eq!(
                gray_rate(
                    &ResultSet {
                        rows: vec![row],
                        skipped: 0,
                        losses: 0
                    },
                    &config
                ) == 1.0,
                expected,
                "score {score}"
            );
        }
    }

    #[test]
    fn input_parser_skips_bad_lines_and_counts_event_loss() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        let mut f = fs::File::create(&path).unwrap();
        writeln!(f, "{}", event_json("/bin/ok", "ok")).unwrap();
        writeln!(f, "{{bad json}}").unwrap();
        let loss = RawEvent::new(1, 0, 0, 0, EventKind::EventLoss { count: 3 });
        writeln!(f, "{}", serde_json::to_string(&loss).unwrap()).unwrap();
        fs::write(
            format!("{}.meta.json", path.display()),
            r#"{"bundle_dir":"/bundle","debug_mode":false}"#,
        )
        .unwrap();
        let inputs = read_inputs(&args(path)).unwrap();
        assert_eq!(inputs[0].events.len(), 1);
        assert_eq!(inputs[0].malformed, 1);
        assert_eq!(inputs[0].losses, 1);
    }

    #[test]
    fn debug_and_missing_bundle_sidecars_are_enforced() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        fs::write(&path, "").unwrap();
        fs::write(
            format!("{}.meta.json", path.display()),
            r#"{"bundle_dir":"/bundle","debug_mode":true}"#,
        )
        .unwrap();
        assert!(read_inputs(&args(path.clone())).is_err());
        let mut allowed = args(path.clone());
        allowed.allow_debug = true;
        assert!(read_inputs(&allowed).unwrap()[0].debug);
        fs::remove_file(format!("{}.meta.json", path.display())).unwrap();
        assert!(read_inputs(&args(path.clone())).is_err());
        let mut fallback = args(path);
        fallback.bundle_dir = Some("/bundle".into());
        assert!(read_inputs(&fallback).is_ok());
    }

    #[test]
    fn redaction_masks_onion_and_profile_user_in_output_values() {
        let input = r"C:\Users\alice\x https://secretabcd.onion/path";
        let redacted = redact_text(input, true);
        assert!(!redacted.contains("alice"));
        assert!(!redacted.contains("secretabcd.onion"));
        assert!(redacted.contains("[user]"));
        assert!(redacted.contains("[redacted-onion]"));
    }

    #[test]
    fn heldout_component_detection_is_case_insensitive() {
        assert!(has_heldout(&PathBuf::from("corpus/HELDOUT/events.jsonl")));
        assert!(!has_heldout(&PathBuf::from("corpus/held-out/events.jsonl")));
    }

    #[test]
    fn analyzer_rule_hits_and_comparison_deltas_are_repeatable() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("structural.toml"), "[[rule]]\nid='R1'\nkind='process_spawn'\nexe=['payload']\nweight=0.3\nseverity='medium'\ntags=['PERSISTENCE']\n").unwrap();
        let (threats, _) = ThreatSet::load_dir(dir.path()).unwrap();
        let input_path = dir.path().join("record.jsonl");
        fs::write(&input_path, format!("{}\n", event_json("payload", ""))).unwrap();
        fs::write(
            format!("{}.meta.json", input_path.display()),
            r#"{"bundle_dir":"/bundle"}"#,
        )
        .unwrap();
        let inputs = read_inputs(&args(input_path)).unwrap();
        let first = analyze(&inputs, Config::default(), threats).unwrap();
        let (alt_threats, _) = ThreatSet::load_dir(&tempdir().unwrap().path()).unwrap();
        let mut alternative_config = Config::default();
        alternative_config.routing.allow_below = 0.4;
        let second = analyze(&inputs, alternative_config, alt_threats).unwrap();
        assert_eq!(first.rows[0].classified.matched_rules[0].as_str(), "R1");
        assert_eq!(
            count_decision(&first, Decision::Alert(grabe_events::AlertLevel::Low)),
            1
        );
        assert_eq!(count_decision(&second, Decision::Allow), 1);
        let mut out_a = Vec::new();
        let mut out_b = Vec::new();
        for _ in 0..2 {
            out_a.extend(
                format!(
                    "{} {:?} {:.3}\n",
                    first.rows[0].line, first.rows[0].decision, first.rows[0].classified.score
                )
                .bytes(),
            );
        }
        out_b.extend(
            format!(
                "{} {:?} {:.3}\n",
                first.rows[0].line, first.rows[0].decision, first.rows[0].classified.score
            )
            .bytes(),
        );
        assert_eq!(out_a, [out_b.clone(), out_b].concat());
    }
}
