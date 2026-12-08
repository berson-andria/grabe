//! Threat-list rule types and loading.

use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::File,
    io::Read,
    net::IpAddr,
    path::Path,
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, RecvTimeoutError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use tokio::sync::{broadcast, watch};

const THREAT_FILES: [&str; 5] = [
    "hashes.toml",
    "structural.toml",
    "iocs.toml",
    "patterns.toml",
    "sequences.toml",
];
const MAX_FILE_BYTES: usize = 1024 * 1024;
/// Maximum total number of rules accepted across all threat files.
const MAX_TOTAL_RULES: usize = 10_000;
const REGEX_SIZE_LIMIT: usize = 1024 * 1024;
const RELOAD_DEBOUNCE: Duration = Duration::from_millis(500);
const WATCH_POLL: Duration = Duration::from_millis(100);

/// Severity metadata attached to L0 threat rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Medium,
}

/// Event kinds a structural rule may inspect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKindFilter {
    ProcessSpawn,
    FileWrite,
    SocketConnect,
}

/// Value format used by an indicator of compromise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IocKind {
    Ip,
    Cidr,
    Domain,
}

/// Category assigned to an L3a argument pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatternCategory {
    ReverseShell,
    DownloadExec,
    Persistence,
    Recon,
    Obfuscated,
    Exfil,
    PrivEsc,
}

/// SHA-256 entry in `hashes.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HashRule {
    pub id: String,
    pub sha256: String,
    pub name: Option<String>,
    pub source: Option<String>,
    pub severity: Severity,
}

/// Structural behavior entry in `structural.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StructuralRule {
    pub id: String,
    pub description: Option<String>,
    pub kind: EventKindFilter,
    #[serde(default)]
    pub parent_exe: Vec<String>,
    #[serde(default)]
    pub exe: Vec<String>,
    #[serde(default)]
    pub path: Vec<String>,
    pub weight: f32,
    pub severity: Severity,
    #[serde(default)]
    pub tags: Vec<String>,
}

/// IP, CIDR, or domain indicator in `iocs.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ioc {
    pub id: String,
    pub kind: IocKind,
    pub value: String,
    pub source: Option<String>,
    pub severity: Severity,
}

/// Compiled-at-load L3a signature definition in `patterns.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pattern {
    pub id: String,
    pub category: PatternCategory,
    pub regex: String,
    pub weight: f32,
}

/// Multi-event sequence definition in `sequences.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sequence {
    pub id: String,
    pub description: Option<String>,
    pub window_secs: u64,
    pub steps: Vec<String>,
    pub weight: f32,
}

/// SHA-256 metadata for one file read by the loader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDigest {
    pub name: String,
    pub sha256: String,
    pub bytes: usize,
}

/// Counts of rules successfully loaded from each threat file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleCounts {
    pub hashes: usize,
    pub structural: usize,
    pub iocs: usize,
    pub patterns: usize,
    pub sequences: usize,
}

/// File integrity and rule-count information for one successful load.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadReport {
    pub files: Vec<FileDigest>,
    pub rule_counts: RuleCounts,
}

/// A failed load. `files` contains digests for files read before the failure.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct ThreatError {
    pub message: String,
    pub files: Vec<FileDigest>,
}

/// Details broadcast when a changed threat directory fails validation.
#[derive(Debug, Clone)]
pub struct ReloadRejected {
    pub error: String,
    pub files: Vec<FileDigest>,
}

/// Result of a completed threat-directory reload.
#[derive(Debug, Clone)]
pub enum ReloadEvent {
    Loaded(LoadReport),
    Rejected(ReloadRejected),
}

/// Debounced filesystem watcher that publishes only fully valid threat sets.
pub struct ThreatWatcher {
    updates: watch::Receiver<Arc<ThreatSet>>,
    events: broadcast::Receiver<ReloadEvent>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

/// A validated structural rule and the regexes compiled for its matchers.
#[derive(Debug)]
pub struct CompiledStructuralRule {
    pub rule: StructuralRule,
    pub parent_exe: Vec<Regex>,
    pub exe: Vec<Regex>,
    pub path: Vec<Regex>,
}

/// Fully validated threat rules. Regexes are compiled once during loading.
#[derive(Debug, Default)]
pub struct ThreatSet {
    pub hashes: Vec<HashRule>,
    pub structural: Vec<StructuralRule>,
    pub iocs: Vec<Ioc>,
    pub patterns: Vec<Pattern>,
    pub sequences: Vec<Sequence>,
    structural_regexes: Vec<CompiledStructuralRule>,
    pattern_regexes: Vec<Regex>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HashFile {
    #[serde(default)]
    hash: Vec<HashRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StructuralFile {
    #[serde(default)]
    rule: Vec<StructuralRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IocFile {
    #[serde(default)]
    ioc: Vec<Ioc>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PatternFile {
    #[serde(default)]
    pattern: Vec<Pattern>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SequenceFile {
    #[serde(default)]
    sequence: Vec<Sequence>,
}

impl ThreatSet {
    /// Load and validate all present threat files as one atomic set.
    ///
    /// Missing files are treated as empty rule lists. No partially loaded set
    /// is returned when any file or rule is invalid.
    pub fn load_dir(dir: &Path) -> Result<(Self, LoadReport), ThreatError> {
        let mut files = Vec::new();
        let mut hashes: HashFile = read_toml(dir, THREAT_FILES[0], &mut files)?;
        let structural: StructuralFile = read_toml(dir, THREAT_FILES[1], &mut files)?;
        let mut iocs: IocFile = read_toml(dir, THREAT_FILES[2], &mut files)?;
        let patterns: PatternFile = read_toml(dir, THREAT_FILES[3], &mut files)?;
        let sequences: SequenceFile = read_toml(dir, THREAT_FILES[4], &mut files)?;

        let counts = RuleCounts {
            hashes: hashes.hash.len(),
            structural: structural.rule.len(),
            iocs: iocs.ioc.len(),
            patterns: patterns.pattern.len(),
            sequences: sequences.sequence.len(),
        };
        let total_rules =
            counts.hashes + counts.structural + counts.iocs + counts.patterns + counts.sequences;
        if total_rules > MAX_TOTAL_RULES {
            return Err(load_error(
                format!("threat set contains {total_rules} rules; maximum is {MAX_TOTAL_RULES}"),
                files,
            ));
        }

        let mut ids = HashSet::with_capacity(total_rules);
        for rule in &mut hashes.hash {
            add_id(&mut ids, &rule.id, &files)?;
            if rule.sha256.len() != 64 || !rule.sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(load_error(
                    format!(
                        "hash rule '{}': sha256 must be exactly 64 hexadecimal characters",
                        rule.id
                    ),
                    files,
                ));
            }
            rule.sha256.make_ascii_lowercase();
        }

        let mut structural_regexes = Vec::with_capacity(structural.rule.len());
        for rule in &structural.rule {
            add_id(&mut ids, &rule.id, &files)?;
            validate_weight(&rule.id, rule.weight, &files)?;
            if rule.parent_exe.is_empty() && rule.exe.is_empty() && rule.path.is_empty() {
                return Err(load_error(
                    format!(
                        "structural rule '{}': at least one matcher is required",
                        rule.id
                    ),
                    files,
                ));
            }
            if rule.kind != EventKindFilter::FileWrite && !rule.path.is_empty() {
                return Err(load_error(
                    format!(
                        "structural rule '{}': path matchers are only valid for file_write",
                        rule.id
                    ),
                    files,
                ));
            }
            let parent_exe = compile_regexes(&rule.id, &rule.parent_exe, &files)?;
            let exe = compile_regexes(&rule.id, &rule.exe, &files)?;
            let path = compile_regexes(&rule.id, &rule.path, &files)?;
            structural_regexes.push(CompiledStructuralRule {
                rule: rule.clone(),
                parent_exe,
                exe,
                path,
            });
        }

        for ioc in &mut iocs.ioc {
            add_id(&mut ids, &ioc.id, &files)?;
            validate_ioc(ioc).map_err(|message| load_error(message, files.clone()))?;
        }

        let mut pattern_regexes = Vec::with_capacity(patterns.pattern.len());
        for pattern in &patterns.pattern {
            add_id(&mut ids, &pattern.id, &files)?;
            validate_weight(&pattern.id, pattern.weight, &files)?;
            pattern_regexes.push(compile_regex(&pattern.id, &pattern.regex, true, &files)?);
        }

        for sequence in &sequences.sequence {
            add_id(&mut ids, &sequence.id, &files)?;
            validate_weight(&sequence.id, sequence.weight, &files)?;
            if sequence.window_secs == 0 {
                return Err(load_error(
                    format!(
                        "sequence '{}': window_secs must be greater than zero",
                        sequence.id
                    ),
                    files,
                ));
            }
            if sequence.steps.is_empty() || sequence.steps.iter().any(String::is_empty) {
                return Err(load_error(
                    format!(
                        "sequence '{}': steps must be non-empty strings",
                        sequence.id
                    ),
                    files,
                ));
            }
        }

        let report = LoadReport {
            files,
            rule_counts: counts,
        };
        let set = Self {
            hashes: hashes.hash,
            structural: structural.rule,
            iocs: iocs.ioc,
            patterns: patterns.pattern,
            sequences: sequences.sequence,
            structural_regexes,
            pattern_regexes,
        };
        Ok((set, report))
    }

    /// Iterate over L3a patterns and their precompiled regular expressions.
    pub fn patterns_with_regex(&self) -> impl Iterator<Item = (&Pattern, &Regex)> {
        self.patterns.iter().zip(self.pattern_regexes.iter())
    }

    /// Iterate over structural rules and their precompiled matchers.
    pub fn structural_with_regex(&self) -> impl Iterator<Item = &CompiledStructuralRule> {
        self.structural_regexes.iter()
    }
}

impl ThreatWatcher {
    /// Load the initial set and start watching its directory.
    pub fn start(dir: &Path) -> Result<(Self, LoadReport), ThreatError> {
        let (event_tx, event_rx) = mpsc::channel();
        let mut watcher: RecommendedWatcher = notify::recommended_watcher(move |event| {
            let _ = event_tx.send(event);
        })
        .map_err(|error| load_error(format!("could not create threat watcher: {error}"), vec![]))?;
        watcher
            .watch(dir, RecursiveMode::NonRecursive)
            .map_err(|error| {
                load_error(
                    format!("could not watch {}: {error}", dir.display()),
                    vec![],
                )
            })?;
        let (initial, report) = ThreatSet::load_dir(dir)?;
        let (update_tx, updates) = watch::channel(Arc::new(initial));
        let (event_tx, events) = broadcast::channel(16);

        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let path = dir.to_path_buf();
        let thread = thread::Builder::new()
            .name("grabe-threat-watcher".to_owned())
            .spawn(move || {
                run_watch_loop(path, event_rx, update_tx, event_tx, thread_stop, watcher);
            })
            .map_err(|error| {
                load_error(
                    format!("could not start threat watcher thread: {error}"),
                    report.files.clone(),
                )
            })?;

        Ok((
            Self {
                updates,
                events,
                stop,
                thread: Some(thread),
            },
            report,
        ))
    }

    /// Subscribe to updates. Each update is a complete, validated threat set.
    pub fn subscribe(&self) -> watch::Receiver<Arc<ThreatSet>> {
        self.updates.clone()
    }

    /// Subscribe to successful and rejected reload notifications.
    pub fn subscribe_events(&self) -> broadcast::Receiver<ReloadEvent> {
        self.events.resubscribe()
    }

    /// Get the currently published set.
    pub fn current(&self) -> Arc<ThreatSet> {
        Arc::clone(&self.updates.borrow())
    }
}

impl Drop for ThreatWatcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn run_watch_loop(
    dir: std::path::PathBuf,
    events: mpsc::Receiver<notify::Result<notify::Event>>,
    updates: watch::Sender<Arc<ThreatSet>>,
    reload_events: broadcast::Sender<ReloadEvent>,
    stop: Arc<AtomicBool>,
    _watcher: RecommendedWatcher,
) {
    let mut reload_at = None;
    while !stop.load(Ordering::Acquire) {
        let timeout = reload_at
            .map(|deadline: Instant| deadline.saturating_duration_since(Instant::now()))
            .unwrap_or(WATCH_POLL)
            .min(WATCH_POLL);
        match events.recv_timeout(timeout) {
            Ok(Ok(_)) => reload_at = Some(Instant::now() + RELOAD_DEBOUNCE),
            Ok(Err(error)) => {
                tracing::error!(%error, "threat directory watcher failed");
                let _ = reload_events.send(ReloadEvent::Rejected(ReloadRejected {
                    error: format!("filesystem watcher error: {error}"),
                    files: Vec::new(),
                }));
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }

        if reload_at.is_some_and(|deadline| Instant::now() >= deadline) {
            reload_at = None;
            match ThreatSet::load_dir(&dir) {
                Ok((set, report)) => {
                    tracing::info!(
                        rules = ?report.rule_counts,
                        files = report.files.len(),
                        "threat set reloaded"
                    );
                    updates.send_replace(Arc::new(set));
                    let _ = reload_events.send(ReloadEvent::Loaded(report));
                }
                Err(error) => {
                    tracing::error!(%error, files = ?error.files, "threat set reload rejected");
                    let _ = reload_events.send(ReloadEvent::Rejected(ReloadRejected {
                        error: error.to_string(),
                        files: error.files,
                    }));
                }
            }
        }
    }
}

fn read_toml<T: DeserializeOwned>(
    dir: &Path,
    name: &str,
    files: &mut Vec<FileDigest>,
) -> Result<T, ThreatError> {
    let path = dir.join(name);
    let mut file = match File::open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return toml::from_str("").map_err(|error| {
                load_error(
                    format!("could not parse missing {name}: {error}"),
                    files.clone(),
                )
            });
        }
        Err(error) => {
            return Err(load_error(
                format!("could not read {}: {error}", path.display()),
                files.clone(),
            ));
        }
    };

    let mut bytes = Vec::new();
    file.by_ref()
        .take((MAX_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            load_error(
                format!("could not read {}: {error}", path.display()),
                files.clone(),
            )
        })?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err(load_error(
            format!(
                "{} exceeds the per-file limit of {MAX_FILE_BYTES} bytes",
                path.display()
            ),
            files.clone(),
        ));
    }

    files.push(FileDigest {
        name: name.to_owned(),
        sha256: hex::encode(Sha256::digest(&bytes)),
        bytes: bytes.len(),
    });
    let content = String::from_utf8(bytes).map_err(|error| {
        load_error(
            format!("{} is not valid UTF-8: {error}", path.display()),
            files.clone(),
        )
    })?;
    toml::from_str(&content).map_err(|error| {
        load_error(
            format!("could not parse {}: {error}", path.display()),
            files.clone(),
        )
    })
}

fn add_id(ids: &mut HashSet<String>, id: &str, files: &[FileDigest]) -> Result<(), ThreatError> {
    if id.trim().is_empty() {
        return Err(load_error(
            "rule id must not be empty".to_owned(),
            files.to_vec(),
        ));
    }
    if !ids.insert(id.to_owned()) {
        return Err(load_error(
            format!("duplicate rule id '{id}'"),
            files.to_vec(),
        ));
    }
    Ok(())
}

fn validate_weight(id: &str, weight: f32, files: &[FileDigest]) -> Result<(), ThreatError> {
    if !weight.is_finite() || !(0.0..=1.0).contains(&weight) {
        return Err(load_error(
            format!("rule '{id}': weight must be finite and in 0.0..=1.0"),
            files.to_vec(),
        ));
    }
    Ok(())
}

fn compile_regexes(
    id: &str,
    patterns: &[String],
    files: &[FileDigest],
) -> Result<Vec<Regex>, ThreatError> {
    patterns
        .iter()
        .map(|pattern| compile_regex(id, pattern, false, files))
        .collect()
}

fn compile_regex(
    id: &str,
    pattern: &str,
    case_insensitive: bool,
    files: &[FileDigest],
) -> Result<Regex, ThreatError> {
    RegexBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .nest_limit(64)
        .multi_line(true)
        .build()
        .map_err(|error| {
            load_error(
                format!("rule '{id}': invalid or oversized regex: {error}"),
                files.to_vec(),
            )
        })
}

fn validate_ioc(ioc: &mut Ioc) -> Result<(), String> {
    match ioc.kind {
        IocKind::Ip => IpAddr::from_str(&ioc.value)
            .map(|_| ())
            .map_err(|_| format!("IOC '{}': invalid IP address", ioc.id)),
        IocKind::Cidr => validate_cidr(&ioc.value)
            .then_some(())
            .ok_or_else(|| format!("IOC '{}': invalid CIDR", ioc.id)),
        IocKind::Domain => {
            let normalized = ioc.value.to_ascii_lowercase();
            let domain = normalized.strip_prefix("*.").unwrap_or(&normalized);
            if !normalized.is_ascii() || !valid_domain(domain) {
                return Err(format!("IOC '{}': invalid domain", ioc.id));
            }
            ioc.value = normalized;
            Ok(())
        }
    }
}

fn validate_cidr(value: &str) -> bool {
    let Some((address, prefix)) = value.split_once('/') else {
        return false;
    };
    if prefix.is_empty() || !prefix.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    match IpAddr::from_str(address) {
        Ok(IpAddr::V4(_)) => prefix <= 32,
        Ok(IpAddr::V6(_)) => prefix <= 128,
        Err(_) => false,
    }
}

fn valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && label
                    .bytes()
                    .next()
                    .is_some_and(|byte| byte.is_ascii_alphanumeric())
                && label
                    .bytes()
                    .last()
                    .is_some_and(|byte| byte.is_ascii_alphanumeric())
        })
}

fn load_error(message: String, files: Vec<FileDigest>) -> ThreatError {
    ThreatError { message, files }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{thread, time::Instant};

    fn write_file(directory: &Path, name: &str, content: &str) {
        std::fs::write(directory.join(name), content).unwrap();
    }

    fn valid_pattern(id: &str, weight: &str, regex: &str) -> String {
        format!(
            "[[pattern]]\nid='{id}'\ncategory='reverse_shell'\nweight={weight}\nregex='{regex}'\n"
        )
    }

    #[test]
    fn valid_directory_loads_and_reports_exact_file_hashes() {
        let directory = tempfile::tempdir().unwrap();
        let source = valid_pattern("P001", "0.5", "bash");
        write_file(directory.path(), "patterns.toml", &source);

        let (threats, report) = ThreatSet::load_dir(directory.path()).unwrap();

        assert_eq!(threats.patterns.len(), 1);
        assert_eq!(report.rule_counts.patterns, 1);
        let pattern_file = report
            .files
            .iter()
            .find(|file| file.name == "patterns.toml")
            .unwrap();
        assert_eq!(pattern_file.bytes, source.len());
        assert_eq!(
            pattern_file.sha256,
            hex::encode(Sha256::digest(source.as_bytes()))
        );
    }

    #[test]
    fn repository_seed_directory_loads() {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("threats");
        let (threats, report) = ThreatSet::load_dir(&directory).unwrap();

        assert_eq!(threats.structural.len(), 3);
        assert_eq!(threats.iocs.len(), 1);
        assert_eq!(threats.sequences.len(), 1);
        assert_eq!(threats.patterns.len(), 60);
        assert_eq!(report.rule_counts.hashes, 0);
    }

    #[test]
    fn missing_files_load_as_empty_rule_kinds() {
        let directory = tempfile::tempdir().unwrap();
        let (threats, report) = ThreatSet::load_dir(directory.path()).unwrap();

        assert!(threats.hashes.is_empty());
        assert!(threats.structural.is_empty());
        assert!(threats.iocs.is_empty());
        assert!(threats.patterns.is_empty());
        assert!(threats.sequences.is_empty());
        assert!(report.files.is_empty());
    }

    #[test]
    fn rejects_bad_regex_and_duplicate_ids_across_files() {
        let directory = tempfile::tempdir().unwrap();
        write_file(
            directory.path(),
            "patterns.toml",
            &valid_pattern("same-id", "0.5", "["),
        );
        assert!(ThreatSet::load_dir(directory.path()).is_err());

        write_file(directory.path(), "patterns.toml", "");
        write_file(
            directory.path(),
            "hashes.toml",
            &format!(
                "[[hash]]\nid='same-id'\nsha256='{}'\nseverity='high'\n",
                "a".repeat(64)
            ),
        );
        write_file(
            directory.path(),
            "patterns.toml",
            &valid_pattern("same-id", "0.5", "bash"),
        );
        assert!(
            ThreatSet::load_dir(directory.path())
                .unwrap_err()
                .to_string()
                .contains("duplicate")
        );
    }

    #[test]
    fn rejects_nan_and_out_of_range_weights() {
        let directory = tempfile::tempdir().unwrap();
        write_file(
            directory.path(),
            "patterns.toml",
            &valid_pattern("P001", "nan", "bash"),
        );
        assert!(ThreatSet::load_dir(directory.path()).is_err());

        write_file(
            directory.path(),
            "patterns.toml",
            &valid_pattern("P001", "1.01", "bash"),
        );
        assert!(ThreatSet::load_dir(directory.path()).is_err());
    }

    #[test]
    fn rejects_missing_severity_and_invalid_sha256() {
        let directory = tempfile::tempdir().unwrap();
        write_file(
            directory.path(),
            "hashes.toml",
            &format!("[[hash]]\nid='H001'\nsha256='{}'\n", "a".repeat(64)),
        );
        assert!(ThreatSet::load_dir(directory.path()).is_err());

        write_file(
            directory.path(),
            "hashes.toml",
            "[[hash]]\nid='H001'\nsha256='xyz'\nseverity='high'\n",
        );
        assert!(ThreatSet::load_dir(directory.path()).is_err());
    }

    #[test]
    fn rejects_bad_cidr_unknown_fields_and_oversized_files() {
        let directory = tempfile::tempdir().unwrap();
        write_file(
            directory.path(),
            "iocs.toml",
            "[[ioc]]\nid='I001'\nkind='cidr'\nvalue='203.0.113.0/99'\nseverity='high'\n",
        );
        assert!(ThreatSet::load_dir(directory.path()).is_err());

        write_file(directory.path(), "iocs.toml", "unexpected = true\n");
        assert!(ThreatSet::load_dir(directory.path()).is_err());

        std::fs::write(
            directory.path().join("iocs.toml"),
            vec![b' '; MAX_FILE_BYTES + 1],
        )
        .unwrap();
        assert!(
            ThreatSet::load_dir(directory.path())
                .unwrap_err()
                .to_string()
                .contains("limit")
        );
    }

    #[test]
    fn enforces_total_rule_cap_and_normalizes_domain_iocs() {
        let directory = tempfile::tempdir().unwrap();
        let patterns = (0..=MAX_TOTAL_RULES)
            .map(|index| valid_pattern(&format!("P{index:05}"), "0.5", "a"))
            .collect::<String>();
        write_file(directory.path(), "patterns.toml", &patterns);
        assert!(
            ThreatSet::load_dir(directory.path())
                .unwrap_err()
                .to_string()
                .contains("maximum")
        );

        write_file(directory.path(), "patterns.toml", "");
        write_file(
            directory.path(),
            "iocs.toml",
            "[[ioc]]\nid='I001'\nkind='domain'\nvalue='*.Example.COM'\nseverity='high'\n",
        );
        let (threats, _) = ThreatSet::load_dir(directory.path()).unwrap();
        assert_eq!(threats.iocs[0].value, "*.example.com");

        write_file(
            directory.path(),
            "iocs.toml",
            "[[ioc]]\nid='I001'\nkind='domain'\nvalue='bad.*.example'\nseverity='high'\n",
        );
        assert!(ThreatSet::load_dir(directory.path()).is_err());
    }

    #[test]
    fn rejects_deep_pathological_regex_without_unbounded_work() {
        let directory = tempfile::tempdir().unwrap();
        let nested = format!("{}a{}", "(".repeat(100), ")".repeat(100));
        write_file(
            directory.path(),
            "patterns.toml",
            &valid_pattern("P001", "0.5", &nested),
        );

        let started = Instant::now();
        assert!(ThreatSet::load_dir(directory.path()).is_err());
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn structural_path_matchers_accept_both_separator_styles() {
        let directory = tempfile::tempdir().unwrap();
        write_file(
            directory.path(),
            "structural.toml",
            " [[rule]]\nid='S001'\nkind='file_write'\npath=['(?i)[/\\\\]etc[/\\\\]cron']\nweight=0.5\nseverity='high'\n",
        );
        let (threats, _) = ThreatSet::load_dir(directory.path()).unwrap();
        let rule = threats.structural_with_regex().next().unwrap();

        assert!(rule.path[0].is_match("/etc/cron.d/job"));
        assert!(rule.path[0].is_match(r"\etc\cron.d\job"));
    }

    #[test]
    fn invalid_reload_emits_rejection_and_keeps_previous_set_published() {
        let directory = tempfile::tempdir().unwrap();
        write_file(
            directory.path(),
            "patterns.toml",
            &valid_pattern("P001", "0.2", "bash"),
        );
        let (watcher, _) = ThreatWatcher::start(directory.path()).unwrap();
        let mut events = watcher.subscribe_events();
        write_file(
            directory.path(),
            "patterns.toml",
            &valid_pattern("P001", "0.5", "["),
        );

        let rejection = match wait_for_event(&mut events) {
            ReloadEvent::Rejected(rejection) => rejection,
            ReloadEvent::Loaded(_) => panic!("invalid reload unexpectedly loaded"),
        };
        assert!(rejection.error.contains("regex"));
        assert!(
            rejection
                .files
                .iter()
                .any(|file| file.name == "patterns.toml")
        );
        assert_eq!(watcher.current().patterns[0].weight, 0.2);
    }

    #[test]
    fn valid_reload_emits_load_report_with_hashes_and_publishes_new_set() {
        let directory = tempfile::tempdir().unwrap();
        write_file(
            directory.path(),
            "patterns.toml",
            &valid_pattern("P001", "0.2", "bash"),
        );
        let (watcher, _) = ThreatWatcher::start(directory.path()).unwrap();
        let mut events = watcher.subscribe_events();
        write_file(
            directory.path(),
            "patterns.toml",
            &valid_pattern("P001", "0.7", "curl"),
        );

        let report = match wait_for_event(&mut events) {
            ReloadEvent::Loaded(report) => report,
            ReloadEvent::Rejected(rejection) => {
                panic!("valid reload unexpectedly rejected: {}", rejection.error)
            }
        };
        assert_eq!(report.files.len(), 1);
        for file in report.files {
            let contents = std::fs::read(directory.path().join(&file.name)).unwrap();
            assert_eq!(file.sha256, hex::encode(Sha256::digest(&contents)));
        }
        assert_eq!(watcher.current().patterns[0].weight, 0.7);
        assert_eq!(watcher.current().patterns[0].regex, "curl");
    }

    fn wait_for_event(receiver: &mut broadcast::Receiver<ReloadEvent>) -> ReloadEvent {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            match receiver.try_recv() {
                Ok(event) => return event,
                Err(broadcast::error::TryRecvError::Empty)
                | Err(broadcast::error::TryRecvError::Lagged(_)) => {}
                Err(broadcast::error::TryRecvError::Closed) => {
                    panic!("reload event channel closed before result")
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for reload event"
            );
            thread::sleep(Duration::from_millis(25));
        }
    }
}
