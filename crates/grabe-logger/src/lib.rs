//! Tamper-evident audit logger for grabe.
//!
//! Every record is written as one JSON line. Lines are hash-chained: the HMAC of
//! each line covers the previous line's HMAC, so deleting, reordering or editing
//! lines is detectable by [`verify`] and [`verify_dir`].
//!
//! Log files live in a directory and are named after the UTC time at which they
//! were created. Each file is a segment of one continuous chain: the first line
//! of a new segment carries the last HMAC of the previous segment. Deleting a
//! whole segment therefore breaks the link into the next one.
//!
//! Rotation happens when the current file reaches [`LoggerOptions::rotate_bytes`]
//! or [`LoggerOptions::rotate_after`]. Old segments are deleted by
//! [`apply_retention`], always as a prefix of the chain. The oldest remaining
//! segment's `prev_hmac` is treated by [`verify_dir`] as a trusted anchor, so
//! routine retention does not look like tampering.
//!
//! The HMAC key is 32 random bytes generated at install time by
//! [`generate_key`]. It is deliberately **not** derived from the machine id,
//! hostname, or any other world-readable value: such a key could be recomputed
//! by an attacker and would void the tamper evidence.
//!
//! On Unix the key file and every log file are created mode `0600`, and
//! [`load_key`] refuses a key file that grants any group or world permissions.
//! On Windows there is no permission check yet; see the note on [`load_key`].

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use grabe_events::{ClassifiedEvent, Decision};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use tracing::warn;

/// Length of the audit-log HMAC key and of HMAC-SHA256 tags, in bytes.
pub const KEY_LEN: usize = 32;

/// Anchor used for the first line of a chain: 32 zero bytes.
pub const DEFAULT_ANCHOR: [u8; KEY_LEN] = [0; KEY_LEN];

/// Highest sequence/event id the logger will hand out.
///
/// Ids stay below 2^53 so they can be represented exactly by the JSON number
/// handling in the UI and by JavaScript clients.
pub const MAX_EVENT_ID: u64 = (1u64 << 53) - 1;

/// Prefix of every audit-log file name.
pub const LOG_FILE_PREFIX: &str = "audit-";

/// Suffix of every audit-log file name.
pub const LOG_FILE_SUFFIX: &str = ".jsonl";

/// A 32-byte HMAC key loaded from (or generated into) the audit-key file.
///
/// The `Debug` implementation is redacted so the key cannot leak through logs.
#[derive(Clone, PartialEq, Eq)]
pub struct Key([u8; KEY_LEN]);

impl Key {
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key([REDACTED])")
    }
}

/// Generate a new random key at `path`.
///
/// The file is created exclusively (`create_new`), so an existing key is never
/// overwritten. On Unix it is created with mode `0600`. On failure the partial
/// file is removed.
///
/// # Errors
/// Returns [`io::ErrorKind::AlreadyExists`] if `path` exists, an error from the
/// OS RNG, or an I/O error while creating, writing or syncing the file.
pub fn generate_key(path: &Path) -> io::Result<()> {
    let mut key = [0u8; KEY_LEN];
    getrandom::fill(&mut key).map_err(|error| io::Error::other(error.to_string()))?;

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options.open(path)?;
    if let Err(error) = write_and_sync(&mut file, &key) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(error);
    }
    Ok(())
}

/// Load a 32-byte key from `path`.
///
/// On Unix a key file with any group or world permission bits is refused, so a
/// key that another local account could read is never used.
///
/// # Windows
/// This implementation does **not** inspect the file ACL yet. Until it does, a
/// key file placed in a directory readable by other users is not rejected on
/// Windows. See the `TODO(windows-acl)` in the platform check below.
///
/// # Errors
/// Returns [`io::ErrorKind::PermissionDenied`] for a loosely permissioned Unix
/// key, [`io::ErrorKind::InvalidData`] if the file is not exactly 32 bytes, or a
/// filesystem error while reading it.
pub fn load_key(path: &Path) -> io::Result<Key> {
    // Open first, then inspect the opened file, so a path swap between the
    // permission check and the read cannot substitute a different key file.
    let mut file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "audit key path is not a regular file",
        ));
    }
    check_key_permissions(path, &metadata)?;

    let mut key = [0u8; KEY_LEN];
    file.read_exact(&mut key)?;
    let mut extra = [0u8; 1];
    if file.read(&mut extra)? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "audit key file must contain exactly 32 bytes",
        ));
    }
    Ok(Key(key))
}

fn write_and_sync(file: &mut File, bytes: &[u8]) -> io::Result<()> {
    file.write_all(bytes)?;
    file.flush()?;
    file.sync_all()
}

#[cfg(unix)]
fn check_key_permissions(path: &Path, metadata: &fs::Metadata) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "audit key {} is accessible by group or others (mode {mode:03o}); expected 0600",
                path.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn check_key_permissions(_path: &Path, _metadata: &fs::Metadata) -> io::Result<()> {
    // TODO(windows-acl): validate the file's DACL so that only the logger's
    // identity (and SYSTEM/Administrators) can read the key. Deliberately not
    // implemented here rather than writing untested ACL code; until then the
    // Unix 0600 guarantee has no Windows equivalent.
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn check_key_permissions(_path: &Path, _metadata: &fs::Metadata) -> io::Result<()> {
    Ok(())
}

/// Payload of an [`LogRecord::Event`] variant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogEntryBody {
    #[serde(with = "rfc3339_millis")]
    pub timestamp: DateTime<Utc>,
    pub event: ClassifiedEvent,
    pub decision: Decision,
    /// Tags that are not part of the event's [`grabe_events::ThreatTags`].
    pub extra_tags: Vec<String>,
    pub suppressed_by: Option<String>,
}

/// One audit-log record. Every variant carries a timestamp.
//
// The log schema stores the event inline; `LogEntryBody` embeds the
// fixed-capacity `RawEvent` and is inherently large. Boxing it would allocate
// on every append and change the public schema type for no on-disk benefit.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum LogRecord {
    /// A classified event plus the policy decision.
    Event(LogEntryBody),
    /// The interceptor dropped `count` events (ring-buffer overflow).
    EventLoss {
        #[serde(with = "rfc3339_millis")]
        timestamp: DateTime<Utc>,
        count: u64,
    },
    /// The daemon was respawned after being down for `gap_secs`.
    DaemonRestarted {
        #[serde(with = "rfc3339_millis")]
        timestamp: DateTime<Utc>,
        gap_secs: u64,
    },
    /// The kernel-side hook heartbeat was missing.
    HookHeartbeatLost {
        #[serde(with = "rfc3339_millis")]
        timestamp: DateTime<Utc>,
    },
    /// The NLP model was missing or corrupt; analysis continued without it.
    NlpUnavailable {
        #[serde(with = "rfc3339_millis")]
        timestamp: DateTime<Utc>,
    },
    /// A threat list (re)loaded successfully.
    ThreatListLoaded {
        #[serde(with = "rfc3339_millis")]
        timestamp: DateTime<Utc>,
        files: Vec<ThreatListFile>,
    },
    /// A threat-list reload failed; the previous set stays active.
    ThreatListRejected {
        #[serde(with = "rfc3339_millis")]
        timestamp: DateTime<Utc>,
        error: String,
        files: Vec<ThreatListFile>,
    },
    /// Result of a requested process containment action.
    ContainmentAction {
        #[serde(with = "rfc3339_millis")]
        timestamp: DateTime<Utc>,
        event_id: u64,
        pid: u32,
        mode: grabe_contain::Mode,
        outcome: grabe_contain::Outcome,
        latency_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<ContainmentReason>,
    },
    /// A process action reported by the CLI; the daemon does not verify it.
    ManualActionReported {
        #[serde(with = "rfc3339_millis")]
        timestamp: DateTime<Utc>,
        pid: u32,
        action: ManualAction,
        outcome: grabe_contain::Outcome,
    },
}

/// Why the daemon requested a containment action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentReason {
    Direct,
    DescendantOfContained,
}

/// Closed action vocabulary for CLI reported manual actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManualAction {
    Kill,
    Resume,
}

impl LogRecord {
    /// True for an event whose decision is [`Decision::Alert`]; those entries
    /// are `fsync`ed individually.
    pub fn is_alert(&self) -> bool {
        matches!(self, Self::Event(body) if matches!(body.decision, Decision::Alert(_)))
    }

    /// Timestamp carried by this record.
    pub fn timestamp(&self) -> DateTime<Utc> {
        match self {
            Self::Event(body) => body.timestamp,
            Self::EventLoss { timestamp, .. }
            | Self::DaemonRestarted { timestamp, .. }
            | Self::HookHeartbeatLost { timestamp }
            | Self::NlpUnavailable { timestamp }
            | Self::ThreatListLoaded { timestamp, .. }
            | Self::ThreatListRejected { timestamp, .. } => *timestamp,
            Self::ContainmentAction { timestamp, .. }
            | Self::ManualActionReported { timestamp, .. } => *timestamp,
        }
    }
}

/// One file in a threat-list load report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreatListFile {
    pub name: String,
    /// Lowercase hex SHA-256 of the file contents.
    pub sha256: String,
    pub bytes: u64,
}

/// One line of the audit log as stored on disk.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogLine {
    pub seq: u64,
    pub record: LogRecord,
    /// Hex-encoded HMAC of the previous line (or the chain anchor).
    pub prev_hmac: String,
    /// Hex-encoded HMAC-SHA256 of this line.
    pub hmac: String,
}

/// Serialized form of the line *without* the `hmac` field. The field order is
/// fixed and shared by the writer and verifier, which is what makes the signed
/// bytes canonical.
#[derive(Serialize)]
struct CanonicalLine<'a> {
    seq: u64,
    record: &'a LogRecord,
    prev_hmac: &'a str,
}

/// Serialized form of a complete log line.
#[derive(Serialize)]
struct SignedLine<'a> {
    seq: u64,
    record: &'a LogRecord,
    prev_hmac: &'a str,
    hmac: &'a str,
}

/// Rotation and retention settings for a directory-backed logger.
///
/// Build one from the `[logger]` config values with
/// [`LoggerOptions::from_config`], or use [`LoggerOptions::default`] for the
/// documented defaults (50 MiB, 24 hours, 30 days).
#[derive(Debug, Clone, Copy)]
pub struct LoggerOptions {
    /// Rotate once the current file reaches this many bytes.
    pub rotate_bytes: u64,
    /// Rotate once the current file is this old.
    pub rotate_after: Duration,
    /// Delete whole segments older than this.
    pub retention: Duration,
}

impl Default for LoggerOptions {
    fn default() -> Self {
        Self {
            rotate_bytes: 50 * 1024 * 1024,
            rotate_after: Duration::hours(24),
            retention: Duration::days(30),
        }
    }
}

impl LoggerOptions {
    /// Translate the `[logger]` config values (`rotate_mb`, `rotate_hours`,
    /// `retention_days`) into logger options.
    pub fn from_config(rotate_mb: u32, rotate_hours: u32, retention_days: u32) -> Self {
        Self {
            rotate_bytes: u64::from(rotate_mb).saturating_mul(1024 * 1024),
            rotate_after: Duration::hours(i64::from(rotate_hours)),
            retention: Duration::days(i64::from(retention_days)),
        }
    }
}

/// What happened while opening a log directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenReport {
    /// The file new records will be appended to.
    pub file: PathBuf,
    /// Sequence number the next [`Logger::append`] will use.
    pub next_seq: u64,
    /// True when the newest file could not be continued and a new segment was
    /// created. The new segment starts with a [`LogRecord::DaemonRestarted`].
    pub restarted: bool,
    /// Human-readable description of a startup problem, if any.
    pub problem: Option<String>,
    /// Gap recorded in the [`LogRecord::DaemonRestarted`] entry, if any.
    pub gap_secs: u64,
    /// Segments removed by retention during startup.
    pub removed: Vec<PathBuf>,
}

/// An append-only, hash-chained audit log writer.
pub struct Logger {
    file: File,
    key: Key,
    prev_hmac: [u8; KEY_LEN],
    next_seq: u64,
    /// Set after an I/O error. Appending more lines could splice a partial line
    /// into the chain, so the writer refuses to continue instead of corrupting
    /// the log silently.
    broken: bool,
    /// `Some` for a directory-backed logger; enables rotation and retention.
    dir: Option<PathBuf>,
    path: Option<PathBuf>,
    current_size: u64,
    opened_at: DateTime<Utc>,
    options: LoggerOptions,
    last_record_at: Option<DateTime<Utc>>,
}

impl Logger {
    /// Flush any buffered audit-log data to the operating system.
    pub fn flush(&mut self) -> Result<(), LogError> {
        self.file.flush().map_err(LogError::Io)
    }

    /// Create a logger writing to `file`, starting a new chain at sequence 1
    /// with the default all-zero anchor.
    ///
    /// This single-file constructor has no directory, so it neither rotates nor
    /// applies retention. Use [`Logger::open_dir`] for the managed log.
    pub fn new(file: File, key: Key) -> Self {
        Self::with_anchor(file, key, DEFAULT_ANCHOR)
    }

    /// Like [`Logger::new`] but with a caller-supplied chain anchor.
    pub fn with_anchor(file: File, key: Key, anchor: [u8; KEY_LEN]) -> Self {
        let current_size = file.metadata().map(|metadata| metadata.len()).unwrap_or(0);
        Self {
            file,
            key,
            prev_hmac: anchor,
            next_seq: 1,
            broken: false,
            dir: None,
            path: None,
            current_size,
            opened_at: Utc::now(),
            options: LoggerOptions::default(),
            last_record_at: None,
        }
    }

    /// Open (or create) the managed audit log in `dir`.
    ///
    /// The newest segment is verified before it is appended to. If it is empty,
    /// truncated, corrupt or unreadable, the logger never rewrites or truncates
    /// it: it starts a new segment, chains that segment from the last verified
    /// HMAC it could find, writes a [`LogRecord::DaemonRestarted`] record with
    /// the observed gap, and returns the problem in [`OpenReport::problem`].
    ///
    /// The sequence number is recovered from the newest segment, so event ids
    /// continue to increase across daemon restarts.
    ///
    /// # Errors
    /// Returns [`LogError::Io`] if the directory cannot be created or a new or
    /// existing file cannot be opened, and [`LogError::SequenceExhausted`] if
    /// the persisted ids have reached [`MAX_EVENT_ID`].
    pub fn open_dir<P: AsRef<Path>>(
        dir: P,
        key: Key,
        options: LoggerOptions,
    ) -> Result<(Self, OpenReport), LogError> {
        let dir = dir.as_ref();
        fs::create_dir_all(dir)?;
        let files = list_log_files(dir)?;
        let now = Utc::now();

        let Some(newest) = files.last() else {
            let (path, file) = create_log_file(dir, now)?;
            let logger = Self {
                file,
                key,
                prev_hmac: DEFAULT_ANCHOR,
                next_seq: 1,
                broken: false,
                dir: Some(dir.to_path_buf()),
                path: Some(path.clone()),
                current_size: 0,
                opened_at: now,
                options,
                last_record_at: None,
            };
            let removed =
                remove_expired(dir, options.retention, now, Some(&path)).unwrap_or_else(|error| {
                    warn!(
                        dir = %dir.display(),
                        %error,
                        "failed to apply audit-log retention"
                    );
                    Vec::new()
                });
            let report = OpenReport {
                file: path,
                next_seq: 1,
                restarted: false,
                problem: None,
                gap_secs: 0,
                removed,
            };
            return Ok((logger, report));
        };

        match scan_file(newest, &key) {
            Ok(scan) if scan.ok && scan.lines > 0 => {
                let next_seq = next_seq_after(scan.last_seq, scan.max_event_id);
                if next_seq > MAX_EVENT_ID {
                    return Err(LogError::SequenceExhausted);
                }
                let opened_at = parse_file_timestamp(newest).unwrap_or(now);
                let file = OpenOptions::new().append(true).open(newest)?;
                let current_size = file.metadata()?.len();
                let logger = Self {
                    file,
                    key,
                    prev_hmac: scan.last_hmac.unwrap_or(DEFAULT_ANCHOR),
                    next_seq,
                    broken: false,
                    dir: Some(dir.to_path_buf()),
                    path: Some(newest.clone()),
                    current_size,
                    opened_at,
                    options,
                    last_record_at: scan.last_timestamp,
                };
                let removed = remove_expired(dir, options.retention, now, Some(newest))
                    .unwrap_or_else(|error| {
                        warn!(
                            dir = %dir.display(),
                            %error,
                            "failed to apply audit-log retention"
                        );
                        Vec::new()
                    });
                let report = OpenReport {
                    file: newest.clone(),
                    next_seq: logger.next_seq,
                    restarted: false,
                    problem: None,
                    gap_secs: 0,
                    removed,
                };
                Ok((logger, report))
            }
            scan_result => {
                let (mut problem, recovered) = match scan_result {
                    Ok(scan) => {
                        let problem = scan.problem.unwrap_or_else(|| {
                            if scan.lines == 0 {
                                "newest audit log segment is empty".to_owned()
                            } else {
                                "newest audit log segment failed verification".to_owned()
                            }
                        });
                        let recovered = Recovery {
                            last_seq: scan.last_seq,
                            last_hmac: scan.last_hmac,
                            last_timestamp: scan.last_timestamp,
                            max_event_id: scan.max_event_id,
                        };
                        (problem, recovered)
                    }
                    Err(error) => (
                        format!("newest audit log segment is unreadable: {error}"),
                        Recovery::default(),
                    ),
                };

                let recovered = if recovered.last_seq.is_some() {
                    recovered
                } else {
                    recover_previous(&files[..files.len() - 1], &key)
                };

                if recovered.last_seq.is_none() {
                    problem.push_str("; no recoverable records, starting a new chain");
                } else {
                    problem.push_str("; continuing from the last verified record");
                }

                let next_seq = next_seq_after(recovered.last_seq, recovered.max_event_id);
                if next_seq > MAX_EVENT_ID {
                    return Err(LogError::SequenceExhausted);
                }
                let gap_secs = recovered.last_timestamp.map_or(0, |timestamp| {
                    u64::try_from((now - timestamp).num_seconds().max(0)).unwrap_or(u64::MAX)
                });
                // Retention runs before the new segment exists, so the segment
                // that triggered recovery is never the file retention removes.
                let removed = remove_expired(dir, options.retention, now, Some(newest))
                    .unwrap_or_else(|error| {
                        warn!(
                            dir = %dir.display(),
                            %error,
                            "failed to apply audit-log retention"
                        );
                        Vec::new()
                    });
                let (path, file) = create_log_file(dir, now)?;
                let mut logger = Self {
                    file,
                    key,
                    prev_hmac: recovered.last_hmac.unwrap_or(DEFAULT_ANCHOR),
                    next_seq,
                    broken: false,
                    dir: Some(dir.to_path_buf()),
                    path: Some(path.clone()),
                    current_size: 0,
                    opened_at: now,
                    options,
                    last_record_at: recovered.last_timestamp,
                };
                logger.append(LogRecord::DaemonRestarted {
                    timestamp: now,
                    gap_secs,
                })?;
                warn!(
                    file = %path.display(),
                    problem = %problem,
                    gap_secs,
                    "audit log started a new segment after a problem"
                );
                let report = OpenReport {
                    file: path,
                    next_seq: logger.next_seq,
                    restarted: true,
                    problem: Some(problem),
                    gap_secs,
                    removed,
                };
                Ok((logger, report))
            }
        }
    }

    /// Directory backing this logger, if it was opened with [`Logger::open_dir`].
    pub fn dir(&self) -> Option<&Path> {
        self.dir.as_deref()
    }

    /// File currently being appended to, if known.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Sequence number the next append will use.
    ///
    /// The same counter is exposed because it is also a valid event id: it is
    /// unique across all records and continues from the newest file on restart.
    pub fn next_event_id(&self) -> u64 {
        self.next_seq
    }

    /// Serialize `record`, append it as one JSON line, and flush it.
    ///
    /// Entries with an [`Decision::Alert`] decision additionally `fsync` the
    /// file before returning. On any I/O error the error is returned and the
    /// logger is marked broken; it never panics and never drops a record
    /// silently. The caller (the daemon) is expected to keep an in-memory ring
    /// and surface the failure.
    ///
    /// # Errors
    /// Returns [`LogError::Io`] if the line cannot be written, flushed or
    /// synced, [`LogError::Serialize`] if the record cannot be encoded,
    /// [`LogError::Broken`] on any later append after an I/O failure, and
    /// [`LogError::SequenceExhausted`] once ids reach [`MAX_EVENT_ID`].
    pub fn append(&mut self, record: LogRecord) -> Result<u64, LogError> {
        if self.broken {
            return Err(LogError::Broken);
        }
        if self.next_seq > MAX_EVENT_ID {
            return Err(LogError::SequenceExhausted);
        }

        let now = Utc::now();
        if self.should_rotate(now) {
            self.rotate(now)?;
        }

        let seq = self.next_seq;
        let next_seq = seq.checked_add(1).ok_or(LogError::SequenceExhausted)?;
        let record_timestamp = record.timestamp();

        let prev_hmac_hex = hex::encode(self.prev_hmac);
        let canonical = serde_json::to_vec(&CanonicalLine {
            seq,
            record: &record,
            prev_hmac: &prev_hmac_hex,
        })?;
        let hmac = compute_hmac(&self.key, &self.prev_hmac, &canonical)?;
        let hmac_hex = hex::encode(hmac);

        let mut line = serde_json::to_vec(&SignedLine {
            seq,
            record: &record,
            prev_hmac: &prev_hmac_hex,
            hmac: &hmac_hex,
        })?;
        line.push(b'\n');

        if let Err(error) = write_line(&mut self.file, &line) {
            self.broken = true;
            return Err(error.into());
        }

        self.next_seq = next_seq;
        self.prev_hmac = hmac;
        self.current_size = self
            .current_size
            .saturating_add(u64::try_from(line.len()).unwrap_or(u64::MAX));
        self.last_record_at = Some(record_timestamp);

        if record.is_alert() {
            match self.file.sync_all() {
                Ok(()) => {}
                Err(error) => {
                    self.broken = true;
                    return Err(error.into());
                }
            }
        }

        Ok(seq)
    }

    fn should_rotate(&self, now: DateTime<Utc>) -> bool {
        self.dir.is_some()
            && self.current_size > 0
            && (self.current_size >= self.options.rotate_bytes
                || now - self.opened_at >= self.options.rotate_after)
    }

    fn rotate(&mut self, now: DateTime<Utc>) -> Result<(), LogError> {
        let Some(dir) = self.dir.as_deref() else {
            return Ok(());
        };

        // Make the closed segment durable before moving the chain to a new one.
        self.file.sync_all()?;
        let (path, file) = create_log_file(dir, now)?;
        self.file = file;
        self.path = Some(path);
        self.current_size = 0;
        self.opened_at = now;

        if let Err(error) = remove_expired(dir, self.options.retention, now, self.path.as_deref()) {
            warn!(
                dir = %dir.display(),
                %error,
                "failed to apply audit-log retention after rotation"
            );
        }
        Ok(())
    }
}

/// Untrusted recovery result used when the newest segment is unusable.
#[derive(Debug, Default)]
struct Recovery {
    last_seq: Option<u64>,
    last_hmac: Option<[u8; KEY_LEN]>,
    last_timestamp: Option<DateTime<Utc>>,
    max_event_id: u64,
}

/// Scan the previous segments newest-first and take the last verified record.
fn recover_previous(files: &[PathBuf], key: &Key) -> Recovery {
    for path in files.iter().rev() {
        match scan_file(path, key) {
            Ok(scan) if scan.lines > 0 => {
                return Recovery {
                    last_seq: scan.last_seq,
                    last_hmac: scan.last_hmac,
                    last_timestamp: scan.last_timestamp,
                    max_event_id: scan.max_event_id,
                };
            }
            Ok(_) => {}
            Err(error) => {
                warn!(
                    file = %path.display(),
                    %error,
                    "failed to scan an older audit-log segment during recovery"
                );
            }
        }
    }
    Recovery::default()
}

fn next_seq_after(last_seq: Option<u64>, max_event_id: u64) -> u64 {
    last_seq.unwrap_or(0).max(max_event_id).saturating_add(1)
}

fn write_line(file: &mut File, line: &[u8]) -> io::Result<()> {
    file.write_all(line)?;
    file.flush()
}

fn compute_hmac(key: &Key, prev_hmac: &[u8], canonical: &[u8]) -> Result<[u8; KEY_LEN], LogError> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key.as_bytes()).map_err(|_| LogError::InvalidKey)?;
    mac.update(prev_hmac);
    mac.update(canonical);
    let tag = mac.finalize().into_bytes();

    let mut out = [0u8; KEY_LEN];
    out.copy_from_slice(&tag);
    Ok(out)
}

fn hmac_matches(key: &Key, prev_hmac: &[u8], canonical: &[u8], expected: &[u8]) -> bool {
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(key.as_bytes()) else {
        return false;
    };
    mac.update(prev_hmac);
    mac.update(canonical);
    mac.verify_slice(expected).is_ok()
}

#[derive(Debug, Error)]
pub enum LogError {
    #[error("failed to encode audit-log record: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("failed to write audit-log record: {0}")]
    Io(#[from] io::Error),
    #[error("audit logger is broken after an earlier I/O error; reopen the log file")]
    Broken,
    #[error("audit-log sequence ids must stay below 2^53 and are exhausted")]
    SequenceExhausted,
    #[error("invalid HMAC key")]
    InvalidKey,
}

/// Result of verifying a log stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    /// Number of lines that parsed as a [`LogLine`].
    pub lines: u64,
    /// False if any line was modified, missing, reordered, malformed or
    /// truncated.
    pub ok: bool,
    /// Lowest sequence number implicated in the first problem found.
    pub first_bad_seq: Option<u64>,
    /// Number of sequence numbers missing between consecutive lines.
    pub gaps: u64,
    /// True if any line's sequence number was not greater than the previous.
    pub reordered: bool,
    /// Hex HMAC of the last parsed line, suitable as the anchor for the next
    /// file in a rotated chain.
    pub last_hmac: Option<String>,
    /// Sequence number of the first parsed line.
    pub first_seq: Option<u64>,
    /// Sequence number of the last parsed line.
    pub last_seq: Option<u64>,
    /// Timestamp of the last parsed record.
    pub last_timestamp: Option<DateTime<Utc>>,
}

impl Default for VerifyReport {
    fn default() -> Self {
        Self {
            lines: 0,
            ok: true,
            first_bad_seq: None,
            gaps: 0,
            reordered: false,
            last_hmac: None,
            first_seq: None,
            last_seq: None,
            last_timestamp: None,
        }
    }
}

/// Verify a log stream against `key` using [`DEFAULT_ANCHOR`].
pub fn verify<R: BufRead>(reader: R, key: &Key) -> VerifyReport {
    verify_with_anchor(reader, key, DEFAULT_ANCHOR)
}

/// Verify a log stream against `key` and a specific chain anchor.
///
/// Detects modified lines (HMAC or `prev_hmac` mismatch), deleted lines
/// (sequence gaps), reordered lines, malformed lines, and a final line without
/// its terminating newline (treated as a truncated tail). I/O errors while
/// reading are reported as `ok = false`.
pub fn verify_with_anchor<R: BufRead>(
    mut reader: R,
    key: &Key,
    anchor: [u8; KEY_LEN],
) -> VerifyReport {
    let mut report = VerifyReport::default();
    let mut expected_prev = anchor;
    let mut prev_seq: Option<u64> = None;
    let mut buffer = Vec::new();

    loop {
        buffer.clear();
        let read = match reader.read_until(b'\n', &mut buffer) {
            Ok(read) => read,
            Err(_) => {
                mark_bad(&mut report, next_seq(prev_seq));
                break;
            }
        };
        if read == 0 {
            break;
        }

        let terminated = buffer.last() == Some(&b'\n');
        if terminated {
            buffer.pop();
        }
        if buffer.last() == Some(&b'\r') {
            buffer.pop();
        }
        if buffer.is_empty() {
            mark_bad(&mut report, next_seq(prev_seq));
            continue;
        }

        let line: LogLine = match serde_json::from_slice(&buffer) {
            Ok(line) => line,
            Err(_) => {
                mark_bad(&mut report, next_seq(prev_seq));
                break;
            }
        };
        report.lines = report.lines.saturating_add(1);
        if report.first_seq.is_none() {
            report.first_seq = Some(line.seq);
        }
        report.last_seq = Some(line.seq);
        report.last_timestamp = Some(line.record.timestamp());

        if let Some(previous) = prev_seq {
            if line.seq <= previous {
                report.reordered = true;
                mark_bad(&mut report, line.seq);
            } else if line.seq > previous.saturating_add(1) {
                report.gaps = report.gaps.saturating_add(line.seq - previous - 1);
                mark_bad(&mut report, previous.saturating_add(1));
            }
        }
        prev_seq = Some(line.seq);

        if line.prev_hmac != hex::encode(expected_prev) {
            mark_bad(&mut report, line.seq);
        }

        let Some(line_hmac) = decode_hmac(&line.hmac) else {
            mark_bad(&mut report, line.seq);
            report.last_hmac = Some(line.hmac);
            break;
        };

        let canonical = CanonicalLine {
            seq: line.seq,
            record: &line.record,
            prev_hmac: &line.prev_hmac,
        };
        let Ok(canonical) = serde_json::to_vec(&canonical) else {
            mark_bad(&mut report, line.seq);
            report.last_hmac = Some(line.hmac);
            break;
        };

        if !hmac_matches(key, &expected_prev, &canonical, &line_hmac) {
            mark_bad(&mut report, line.seq);
        }
        if !terminated {
            mark_bad(&mut report, line.seq);
        }

        expected_prev = line_hmac;
        report.last_hmac = Some(line.hmac);
    }

    report
}

/// Result of verifying one segment as part of [`verify_dir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileVerifyReport {
    pub path: PathBuf,
    pub report: VerifyReport,
    /// Set when the file could not be opened or parsed at all.
    pub problem: Option<String>,
}

/// Result of verifying every segment in a log directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirVerifyReport {
    /// Number of segment files found.
    pub files: u64,
    /// Number of parsed lines across all files.
    pub lines: u64,
    /// False if any file failed or any link between files was broken.
    pub ok: bool,
    /// Lowest sequence number implicated in the first problem found.
    pub first_bad_seq: Option<u64>,
    /// File in which the first problem was observed.
    pub first_bad_file: Option<PathBuf>,
    /// Sequence numbers missing across the whole directory.
    pub gaps: u64,
    /// True if any file's sequence numbers went backwards.
    pub reordered: bool,
    /// Hex `prev_hmac` of the oldest remaining segment, accepted as the trusted
    /// anchor after retention has removed older whole segments.
    pub trusted_anchor: Option<String>,
    /// Per-file detail, in chain order.
    pub per_file: Vec<FileVerifyReport>,
}

/// Verify every audit-log segment in `dir`, in timestamp order, across file
/// boundaries.
///
/// The first line of the oldest remaining file is trusted as the chain anchor:
/// this is what keeps retention (which only deletes whole oldest segments) from
/// being reported as tampering. Every subsequent file must start with the last
/// HMAC of the file before it, and sequence numbers must stay contiguous.
///
/// Returns an empty, successful report for an existing directory with no log
/// files. A missing directory or an unreadable directory entry is an I/O error;
/// an unreadable *file* is reported as `ok = false` with a `problem`.
pub fn verify_dir(dir: &Path, key: &Key) -> io::Result<DirVerifyReport> {
    let files = list_log_files(dir)?;
    let mut report = DirVerifyReport {
        files: 0,
        lines: 0,
        ok: true,
        first_bad_seq: None,
        first_bad_file: None,
        gaps: 0,
        reordered: false,
        trusted_anchor: None,
        per_file: Vec::with_capacity(files.len()),
    };
    let mut expected: Option<[u8; KEY_LEN]> = None;
    let mut prev_last_seq: Option<u64> = None;

    for (index, path) in files.iter().enumerate() {
        let first = index == 0;
        let mut problem = None;
        let anchor = if first {
            match first_line_anchor(path) {
                Ok(Some(anchor)) => {
                    report.trusted_anchor = Some(hex::encode(anchor));
                    anchor
                }
                Ok(None) => {
                    problem = Some("oldest audit-log segment has no valid first line".to_owned());
                    DEFAULT_ANCHOR
                }
                Err(error) => {
                    problem = Some(format!("failed to read audit-log segment: {error}"));
                    DEFAULT_ANCHOR
                }
            }
        } else {
            expected.unwrap_or(DEFAULT_ANCHOR)
        };

        let file_report = match File::open(path) {
            Ok(file) => verify_with_anchor(BufReader::new(file), key, anchor),
            Err(error) => {
                problem = Some(format!("failed to open audit-log segment: {error}"));
                VerifyReport {
                    ok: false,
                    first_bad_seq: Some(next_seq(prev_last_seq)),
                    ..VerifyReport::default()
                }
            }
        };

        if !file_report.ok && problem.is_none() {
            problem = Some(format!(
                "audit-log segment failed verification at sequence {}",
                file_report.first_bad_seq.unwrap_or_default()
            ));
        }
        if file_report.lines == 0 {
            problem.get_or_insert_with(|| "audit-log segment is empty".to_owned());
            mark_dir_bad(&mut report, path, next_seq(prev_last_seq));
        }

        report.files = report.files.saturating_add(1);
        report.lines = report.lines.saturating_add(file_report.lines);
        report.gaps = report.gaps.saturating_add(file_report.gaps);
        report.reordered |= file_report.reordered;

        if !file_report.ok {
            mark_dir_bad(
                &mut report,
                path,
                file_report
                    .first_bad_seq
                    .unwrap_or_else(|| next_seq(prev_last_seq)),
            );
        }

        if let Some(previous) = prev_last_seq
            && let Some(first_seq) = file_report.first_seq
        {
            if first_seq <= previous {
                report.reordered = true;
                mark_dir_bad(&mut report, path, first_seq);
            } else if first_seq > previous.saturating_add(1) {
                report.gaps = report.gaps.saturating_add(first_seq - previous - 1);
                mark_dir_bad(&mut report, path, previous.saturating_add(1));
            }
        }

        expected = file_report.last_hmac.as_deref().and_then(decode_hmac);
        if let Some(last_seq) = file_report.last_seq {
            prev_last_seq = Some(last_seq);
        }
        report.per_file.push(FileVerifyReport {
            path: path.clone(),
            report: file_report,
            problem,
        });
    }

    Ok(report)
}

fn mark_dir_bad(report: &mut DirVerifyReport, path: &Path, seq: u64) {
    report.ok = false;
    if report.first_bad_seq.is_none_or(|first| seq < first) {
        report.first_bad_seq = Some(seq);
        report.first_bad_file = Some(path.to_path_buf());
    }
}

fn first_line_anchor(path: &Path) -> io::Result<Option<[u8; KEY_LEN]>> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut buffer = Vec::new();
    if reader.read_until(b'\n', &mut buffer)? == 0 {
        return Ok(None);
    }
    if buffer.last() == Some(&b'\n') {
        buffer.pop();
    }
    if buffer.last() == Some(&b'\r') {
        buffer.pop();
    }
    let Ok(line) = serde_json::from_slice::<LogLine>(&buffer) else {
        return Ok(None);
    };
    Ok(decode_hmac(&line.prev_hmac))
}

/// Result of scanning a segment while opening or recovering it.
#[derive(Debug)]
struct FileScan {
    ok: bool,
    lines: u64,
    last_seq: Option<u64>,
    last_hmac: Option<[u8; KEY_LEN]>,
    max_event_id: u64,
    last_timestamp: Option<DateTime<Utc>>,
    problem: Option<String>,
}

impl Default for FileScan {
    fn default() -> Self {
        Self {
            ok: true,
            lines: 0,
            last_seq: None,
            last_hmac: None,
            max_event_id: 0,
            last_timestamp: None,
            problem: None,
        }
    }
}

/// Verify one segment against its own first line as a trusted anchor, stopping
/// at the first unusable line. Returns the last verified prefix.
fn scan_file(path: &Path, key: &Key) -> io::Result<FileScan> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut buffer = Vec::new();
    let mut scan = FileScan::default();
    let mut expected_prev = DEFAULT_ANCHOR;
    let mut have_anchor = false;

    loop {
        buffer.clear();
        let read = reader.read_until(b'\n', &mut buffer)?;
        if read == 0 {
            break;
        }

        let terminated = buffer.last() == Some(&b'\n');
        if terminated {
            buffer.pop();
        }
        if buffer.last() == Some(&b'\r') {
            buffer.pop();
        }
        if buffer.is_empty() {
            scan.ok = false;
            scan.problem = Some("audit-log segment contains an empty line".to_owned());
            break;
        }

        let line: LogLine = match serde_json::from_slice(&buffer) {
            Ok(line) => line,
            Err(error) => {
                scan.ok = false;
                scan.problem = Some(format!("malformed audit-log line: {error}"));
                break;
            }
        };

        if !have_anchor {
            expected_prev = decode_hmac(&line.prev_hmac).unwrap_or(DEFAULT_ANCHOR);
            have_anchor = true;
        }

        if let Some(previous) = scan.last_seq {
            if line.seq <= previous {
                scan.ok = false;
                scan.problem = Some(format!(
                    "sequence {} is not greater than {previous}",
                    line.seq
                ));
                break;
            }
            if line.seq > previous.saturating_add(1) {
                scan.ok = false;
                scan.problem = Some(format!("sequence gap after {previous}"));
                break;
            }
        }

        if line.prev_hmac != hex::encode(expected_prev) {
            scan.ok = false;
            scan.problem = Some(format!("previous HMAC mismatch at sequence {}", line.seq));
            break;
        }

        let Some(line_hmac) = decode_hmac(&line.hmac) else {
            scan.ok = false;
            scan.problem = Some(format!("invalid HMAC encoding at sequence {}", line.seq));
            break;
        };
        let canonical = CanonicalLine {
            seq: line.seq,
            record: &line.record,
            prev_hmac: &line.prev_hmac,
        };
        let Ok(canonical) = serde_json::to_vec(&canonical) else {
            scan.ok = false;
            scan.problem = Some(format!("failed to encode sequence {}", line.seq));
            break;
        };
        if !hmac_matches(key, &expected_prev, &canonical, &line_hmac) {
            scan.ok = false;
            scan.problem = Some(format!("HMAC mismatch at sequence {}", line.seq));
            break;
        }
        if !terminated {
            scan.ok = false;
            scan.problem = Some(format!(
                "audit-log line {} is not newline-terminated",
                line.seq
            ));
            break;
        }

        scan.lines = scan.lines.saturating_add(1);
        scan.last_seq = Some(line.seq);
        scan.last_hmac = Some(line_hmac);
        if let LogRecord::Event(body) = &line.record {
            scan.max_event_id = scan.max_event_id.max(body.event.id);
        }
        scan.last_timestamp = Some(line.record.timestamp());
        expected_prev = line_hmac;
    }

    Ok(scan)
}

fn next_seq(prev_seq: Option<u64>) -> u64 {
    prev_seq.map_or(1, |seq| seq.saturating_add(1))
}

fn mark_bad(report: &mut VerifyReport, seq: u64) {
    report.ok = false;
    report.first_bad_seq = Some(report.first_bad_seq.map_or(seq, |first| first.min(seq)));
}

fn decode_hmac(hex_hmac: &str) -> Option<[u8; KEY_LEN]> {
    let bytes = hex::decode(hex_hmac).ok()?;
    if bytes.len() != KEY_LEN {
        return None;
    }
    let mut out = [0u8; KEY_LEN];
    out.copy_from_slice(&bytes);
    Some(out)
}

fn log_file_name(timestamp: DateTime<Utc>) -> String {
    format!(
        "{LOG_FILE_PREFIX}{}{LOG_FILE_SUFFIX}",
        timestamp.format("%Y%m%dT%H%M%S%.9fZ")
    )
}

fn parse_file_timestamp(path: &Path) -> Option<DateTime<Utc>> {
    let name = path.file_name()?.to_str()?;
    let stem = name
        .strip_prefix(LOG_FILE_PREFIX)?
        .strip_suffix(LOG_FILE_SUFFIX)?;
    let naive = NaiveDateTime::parse_from_str(stem, "%Y%m%dT%H%M%S%.9fZ").ok()?;
    Some(naive.and_utc())
}

fn list_log_files(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let path = entry.path();
        if let Some(timestamp) = parse_file_timestamp(&path) {
            files.push((timestamp, path));
        }
    }
    files.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
    Ok(files.into_iter().map(|(_, path)| path).collect())
}

fn create_log_file(dir: &Path, mut timestamp: DateTime<Utc>) -> io::Result<(PathBuf, File)> {
    loop {
        let path = dir.join(log_file_name(timestamp));
        let mut options = OpenOptions::new();
        options.append(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                timestamp = timestamp
                    .checked_add_signed(Duration::nanoseconds(1))
                    .ok_or_else(|| io::Error::other("audit-log timestamp overflow"))?;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Delete whole oldest segments older than `retention`, keeping the newest
/// segment and preserving the chain.
///
/// `apply_retention` is also called automatically by [`Logger::open_dir`] and
/// after every rotation. Exposing it lets tests and administration apply the
/// same policy at a chosen instant.
pub fn apply_retention(
    dir: &Path,
    retention: Duration,
    now: DateTime<Utc>,
) -> io::Result<Vec<PathBuf>> {
    let files = list_log_files(dir)?;
    let protect = files.last().map(PathBuf::as_path);
    remove_expired(dir, retention, now, protect)
}

fn remove_expired(
    dir: &Path,
    retention: Duration,
    now: DateTime<Utc>,
    protect: Option<&Path>,
) -> io::Result<Vec<PathBuf>> {
    let mut removed = Vec::new();
    for path in list_log_files(dir)? {
        if protect.is_some_and(|protected| protected == path.as_path()) {
            break;
        }
        let Some(timestamp) = parse_file_timestamp(&path) else {
            break;
        };
        if now - timestamp < retention {
            break;
        }
        match fs::remove_file(&path) {
            Ok(()) => removed.push(path),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(removed)
}

mod rfc3339_millis {
    use chrono::{DateTime, SecondsFormat, Utc};
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S>(value: &DateTime<Utc>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&value.to_rfc3339_opts(SecondsFormat::Millis, true))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<DateTime<Utc>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let text = String::deserialize(deserializer)?;
        text.parse::<DateTime<Utc>>()
            .map_err(|error| D::Error::custom(format!("invalid RFC 3339 timestamp: {error}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grabe_events::{AlertLevel, EventKind, RawEvent, ThreatTags};
    use tempfile::tempdir;

    fn test_key() -> Key {
        Key::from_bytes([0x42; KEY_LEN])
    }

    fn timestamp(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).unwrap()
    }

    fn event_record(id: u64, secs: i64, score: f32, decision: Decision) -> LogRecord {
        let mut raw = RawEvent::new(
            100 + u32::try_from(id).unwrap(),
            1,
            1000,
            u64::try_from(secs).unwrap() * 1_000_000_000,
            EventKind::ProcessSpawn,
        );
        raw.set_exe_path("/opt/tor-browser/Browser/firefox");
        raw.set_cmdline(&format!("event-{id}"));

        let mut event = ClassifiedEvent::new(id, raw);
        event.score = score;
        event.tags = ThreatTags::RECON;

        LogRecord::Event(LogEntryBody {
            timestamp: timestamp(secs),
            event,
            decision,
            extra_tags: vec![format!("tag-{id}")],
            suppressed_by: None,
        })
    }

    fn sample_records() -> Vec<LogRecord> {
        vec![
            event_record(1, 1_700_000_000, 0.1, Decision::Allow),
            event_record(2, 1_700_000_001, 0.2, Decision::Alert(AlertLevel::High)),
            LogRecord::EventLoss {
                timestamp: timestamp(1_700_000_002),
                count: 7,
            },
            LogRecord::DaemonRestarted {
                timestamp: timestamp(1_700_000_003),
                gap_secs: 42,
            },
        ]
    }

    fn write_log(path: &Path, key: &Key, records: Vec<LogRecord>) -> Vec<u8> {
        let file = File::create(path).unwrap();
        let mut logger = Logger::new(file, key.clone());
        for record in records {
            logger.append(record).unwrap();
        }
        drop(logger);
        fs::read(path).unwrap()
    }

    fn find(bytes: &[u8], needle: &[u8]) -> usize {
        bytes
            .windows(needle.len())
            .position(|window| window == needle)
            .unwrap()
    }

    fn rotate_every_line() -> LoggerOptions {
        LoggerOptions {
            rotate_bytes: 1,
            rotate_after: Duration::hours(24),
            retention: Duration::days(30),
        }
    }

    fn no_rotation() -> LoggerOptions {
        LoggerOptions {
            rotate_bytes: u64::MAX,
            rotate_after: Duration::days(365),
            retention: Duration::days(30),
        }
    }

    fn open(dir: &Path, options: LoggerOptions) -> (Logger, OpenReport) {
        Logger::open_dir(dir, test_key(), options).unwrap()
    }

    /// Parse only complete (newline-terminated) lines, so a deliberately
    /// truncated tail is skipped instead of panicking.
    fn read_complete_log_lines(path: &Path) -> Vec<LogLine> {
        let bytes = fs::read(path).unwrap();
        let mut lines = Vec::new();
        for chunk in bytes.split_inclusive(|&byte| byte == b'\n') {
            if chunk.last() != Some(&b'\n') {
                continue;
            }
            let text = &chunk[..chunk.len() - 1];
            let text = text.strip_suffix(b"\r").unwrap_or(text);
            if text.is_empty() {
                continue;
            }
            lines.push(serde_json::from_slice(text).unwrap());
        }
        lines
    }

    #[test]
    fn append_then_verify_ok() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let key = test_key();
        let bytes = write_log(&path, &key, sample_records());

        let report = verify(bytes.as_slice(), &key);

        assert!(report.ok, "{report:?}");
        assert_eq!(report.lines, 4);
        assert_eq!(report.gaps, 0);
        assert!(!report.reordered);
        assert_eq!(report.first_bad_seq, None);
        assert!(report.last_hmac.is_some());
        assert_eq!(report.first_seq, Some(1));
        assert_eq!(report.last_seq, Some(4));
        assert!(bytes.ends_with(b"\n"));
    }

    #[test]
    fn containment_action_verifies_in_existing_chain() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("containment.jsonl");
        let key = test_key();
        let bytes = write_log(
            &path,
            &key,
            vec![
                event_record(1, 1_700_000_000, 0.1, Decision::Allow),
                LogRecord::ContainmentAction {
                    timestamp: timestamp(1_700_000_001),
                    event_id: 1,
                    pid: 42,
                    mode: grabe_contain::Mode::Terminate,
                    outcome: grabe_contain::Outcome::Contained { partial: false },
                    latency_ms: 17,
                    reason: None,
                },
            ],
        );
        let report = verify(bytes.as_slice(), &key);
        assert!(report.ok, "{report:?}");
        assert_eq!(report.lines, 2);
    }

    #[test]
    fn containment_action_without_reason_keeps_legacy_json_and_verifies() {
        let record = LogRecord::ContainmentAction {
            timestamp: timestamp(1_700_000_001),
            event_id: 1,
            pid: 42,
            mode: grabe_contain::Mode::Terminate,
            outcome: grabe_contain::Outcome::Contained { partial: false },
            latency_ms: 17,
            reason: None,
        };
        let serialized = serde_json::to_string(&record).unwrap();
        assert_eq!(
            serialized,
            r#"{"kind":"ContainmentAction","timestamp":"2023-11-14T22:13:21.000Z","event_id":1,"pid":42,"mode":"terminate","outcome":"contained","latency_ms":17}"#
        );

        let dir = tempdir().unwrap();
        let path = dir.path().join("old-shape.jsonl");
        let key = test_key();
        write_log(&path, &key, vec![record]);
        assert!(verify_dir(path.parent().unwrap(), &key).unwrap().ok);
    }

    #[test]
    fn manual_action_reported_has_stable_golden_json_and_verifies() {
        let record = LogRecord::ManualActionReported {
            timestamp: timestamp(1_700_000_001),
            pid: 42,
            action: ManualAction::Kill,
            outcome: grabe_contain::Outcome::Refused("protected pid".into()),
        };
        assert_eq!(
            serde_json::to_string(&record).unwrap(),
            r#"{"kind":"ManualActionReported","timestamp":"2023-11-14T22:13:21.000Z","pid":42,"action":"kill","outcome":{"refused":"protected pid"}}"#
        );
        let dir = tempdir().unwrap();
        let key = test_key();
        let path = dir.path().join("manual.jsonl");
        write_log(&path, &key, vec![record]);
        assert!(verify_dir(dir.path(), &key).unwrap().ok);
    }

    #[test]
    fn every_legacy_record_variant_has_golden_json() {
        let records = vec![
            event_record(1, 1_700_000_000, 0.1, Decision::Allow),
            LogRecord::EventLoss {
                timestamp: timestamp(1_700_000_002),
                count: 7,
            },
            LogRecord::DaemonRestarted {
                timestamp: timestamp(1_700_000_003),
                gap_secs: 42,
            },
            LogRecord::HookHeartbeatLost {
                timestamp: timestamp(1_700_000_004),
            },
            LogRecord::NlpUnavailable {
                timestamp: timestamp(1_700_000_005),
            },
            LogRecord::ThreatListLoaded {
                timestamp: timestamp(1_700_000_006),
                files: vec![],
            },
            LogRecord::ThreatListRejected {
                timestamp: timestamp(1_700_000_007),
                error: "bad list".into(),
                files: vec![],
            },
            LogRecord::ContainmentAction {
                timestamp: timestamp(1_700_000_008),
                event_id: 1,
                pid: 42,
                mode: grabe_contain::Mode::Terminate,
                outcome: grabe_contain::Outcome::Contained { partial: false },
                latency_ms: 17,
                reason: None,
            },
        ];
        let actual = records
            .iter()
            .map(|record| serde_json::to_string(record).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            actual[1],
            r#"{"kind":"EventLoss","timestamp":"2023-11-14T22:13:22.000Z","count":7}"#
        );
        assert_eq!(
            actual[2],
            r#"{"kind":"DaemonRestarted","timestamp":"2023-11-14T22:13:23.000Z","gap_secs":42}"#
        );
        assert_eq!(
            actual[3],
            r#"{"kind":"HookHeartbeatLost","timestamp":"2023-11-14T22:13:24.000Z"}"#
        );
        assert_eq!(
            actual[4],
            r#"{"kind":"NlpUnavailable","timestamp":"2023-11-14T22:13:25.000Z"}"#
        );
        assert_eq!(
            actual[5],
            r#"{"kind":"ThreatListLoaded","timestamp":"2023-11-14T22:13:26.000Z","files":[]}"#
        );
        assert_eq!(
            actual[6],
            r#"{"kind":"ThreatListRejected","timestamp":"2023-11-14T22:13:27.000Z","error":"bad list","files":[]}"#
        );
        assert_eq!(
            actual[7],
            r#"{"kind":"ContainmentAction","timestamp":"2023-11-14T22:13:28.000Z","event_id":1,"pid":42,"mode":"terminate","outcome":"contained","latency_ms":17}"#
        );
        assert_eq!(
            actual[0],
            r#"{"kind":"Event","timestamp":"2023-11-14T22:13:20.000Z","event":{"id":1,"event":{"pid":101,"ppid":1,"uid":1000,"timestamp_ns":1700000000000000000,"cgroup_id":0,"session_id":0,"event_kind":"ProcessSpawn","exe_path":"/opt/tor-browser/Browser/firefox","parent_exe":"","cmdline":"event-1","cwd":"","calling_address":0,"flags":0},"score":0.1,"tags":16,"matched_rules":[]},"decision":"Allow","extra_tags":["tag-1"],"suppressed_by":null}"#
        );
    }

    #[test]
    fn flipped_byte_is_detected() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let key = test_key();
        let mut bytes = write_log(&path, &key, sample_records());

        let position = find(&bytes, b"event-2");
        bytes[position] = b'j'; // event-2 -> jvent-2

        let report = verify(bytes.as_slice(), &key);

        assert!(!report.ok);
        assert_eq!(report.first_bad_seq, Some(2));
        assert_eq!(report.lines, 4);
    }

    #[test]
    fn deleted_middle_line_reports_gap() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let key = test_key();
        let bytes = write_log(&path, &key, sample_records());

        let text = String::from_utf8(bytes).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        lines.remove(1); // delete sequence 2
        let tampered = format!("{}\n", lines.join("\n"));

        let report = verify(tampered.as_bytes(), &key);

        assert!(!report.ok);
        assert_eq!(report.gaps, 1);
        assert!(!report.reordered);
        assert_eq!(report.first_bad_seq, Some(2));
        assert_eq!(report.lines, 3);
    }

    #[test]
    fn swapped_lines_are_reported_as_reordered() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let key = test_key();
        let bytes = write_log(&path, &key, sample_records());

        let text = String::from_utf8(bytes).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        lines.swap(1, 2); // sequence 2 <-> 3
        let tampered = format!("{}\n", lines.join("\n"));

        let report = verify(tampered.as_bytes(), &key);

        assert!(!report.ok);
        assert!(report.reordered);
        assert_eq!(report.first_bad_seq, Some(2));
    }

    #[test]
    fn truncated_tail_is_detected() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let key = test_key();
        let mut bytes = write_log(&path, &key, sample_records());

        bytes.truncate(bytes.len() - 20); // cut into the middle of line 4

        let report = verify(bytes.as_slice(), &key);

        assert!(!report.ok);
        assert_eq!(report.lines, 3);
        assert_eq!(report.first_bad_seq, Some(4));
    }

    #[test]
    fn missing_final_newline_is_detected() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let key = test_key();
        let mut bytes = write_log(&path, &key, sample_records());

        bytes.pop(); // drop the final newline

        let report = verify(bytes.as_slice(), &key);

        assert!(!report.ok);
        assert_eq!(report.lines, 4);
        assert_eq!(report.first_bad_seq, Some(4));
    }

    #[test]
    fn wrong_key_is_detected() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let key = test_key();
        let bytes = write_log(&path, &key, sample_records());

        let wrong = Key::from_bytes([0x99; KEY_LEN]);
        let report = verify(bytes.as_slice(), &wrong);

        assert!(!report.ok);
        assert_eq!(report.first_bad_seq, Some(1));
    }

    #[test]
    fn awkward_floats_survive_canonical_round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let key = test_key();

        let mut clamped =
            ClassifiedEvent::new(2, RawEvent::new(2, 1, 1000, 2, EventKind::FileWrite));
        clamped.bump(0.6, ThreatTags::RECON);
        clamped.bump(0.5, ThreatTags::DATA_EXFIL);
        assert_eq!(clamped.score, 1.0);

        let records = vec![
            event_record(1, 1_700_000_000, 0.1, Decision::Allow),
            LogRecord::Event(LogEntryBody {
                timestamp: timestamp(1_700_000_001),
                event: clamped,
                decision: Decision::Detonate,
                extra_tags: Vec::new(),
                suppressed_by: None,
            }),
            event_record(3, 1_700_000_002, 0.2, Decision::Detonate),
        ];
        let bytes = write_log(&path, &key, records);

        let report = verify(bytes.as_slice(), &key);
        assert!(report.ok, "{report:?}");
        assert_eq!(report.lines, 3);

        let scores: Vec<f32> = bytes
            .split(|&byte| byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| {
                let parsed: LogLine = serde_json::from_slice(line).unwrap();
                let LogRecord::Event(body) = parsed.record else {
                    panic!("expected an event record");
                };
                body.event.score
            })
            .collect();
        assert_eq!(scores, vec![0.1, 1.0, 0.2]);
    }

    #[test]
    fn key_generation_refuses_to_overwrite() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("audit.key");

        generate_key(&path).unwrap();
        let original = fs::read(&path).unwrap();
        assert_eq!(original.len(), KEY_LEN);

        let error = generate_key(&path).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&path).unwrap(), original);

        let loaded = load_key(&path).unwrap();
        assert_eq!(loaded.as_bytes().as_slice(), original.as_slice());
    }

    #[cfg(unix)]
    #[test]
    fn key_file_is_0600_and_loose_permissions_are_rejected() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let path = dir.path().join("audit.key");

        generate_key(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(load_key(&path).is_ok());

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let error = load_key(&path).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn rotates_by_size_and_chains_across_files() {
        let dir = tempdir().unwrap();
        let (mut logger, report) = open(dir.path(), rotate_every_line());
        assert!(!report.restarted);
        assert_eq!(report.next_seq, 1);

        for id in 1..=5 {
            logger
                .append(event_record(
                    id,
                    1_700_000_000 + i64::try_from(id).unwrap(),
                    0.1,
                    Decision::Allow,
                ))
                .unwrap();
        }
        let current = logger.path().unwrap().to_path_buf();
        drop(logger);

        let files = list_log_files(dir.path()).unwrap();
        assert_eq!(files.len(), 5);
        assert_eq!(files.last(), Some(&current));

        let mut previous_hmac: Option<String> = None;
        for (index, path) in files.iter().enumerate() {
            let lines = read_complete_log_lines(path);
            assert_eq!(lines.len(), 1);
            assert_eq!(lines[0].seq, u64::try_from(index + 1).unwrap());
            if let Some(previous) = &previous_hmac {
                assert_eq!(&lines[0].prev_hmac, previous);
            }
            previous_hmac = Some(lines[0].hmac.clone());
        }

        let report = verify_dir(dir.path(), &test_key()).unwrap();
        assert!(report.ok, "{report:?}");
        assert_eq!(report.files, 5);
        assert_eq!(report.lines, 5);
        assert_eq!(report.gaps, 0);
        assert!(!report.reordered);
    }

    #[test]
    fn deleting_a_whole_file_is_detected() {
        let dir = tempdir().unwrap();
        let (mut logger, _) = open(dir.path(), rotate_every_line());
        for id in 1..=5 {
            logger
                .append(event_record(
                    id,
                    1_700_000_000 + i64::try_from(id).unwrap(),
                    0.1,
                    Decision::Allow,
                ))
                .unwrap();
        }
        drop(logger);

        let files = list_log_files(dir.path()).unwrap();
        assert_eq!(files.len(), 5);
        fs::remove_file(&files[2]).unwrap(); // remove the middle segment

        let report = verify_dir(dir.path(), &test_key()).unwrap();
        assert!(!report.ok, "{report:?}");
        assert_eq!(report.files, 4);
        assert_eq!(report.gaps, 1);
        assert_eq!(report.first_bad_seq, Some(3));
        assert_eq!(report.first_bad_file.as_ref(), Some(&files[3]));
    }

    #[test]
    fn retention_keeps_the_remaining_chain_verifiable() {
        let now = Utc::now();
        let dir = tempdir().unwrap();
        let (mut logger, _) = open(dir.path(), rotate_every_line());
        for id in 1..=4 {
            logger
                .append(event_record(
                    id,
                    1_700_000_000 + i64::try_from(id).unwrap(),
                    0.1,
                    Decision::Allow,
                ))
                .unwrap();
        }
        drop(logger);

        let files = list_log_files(dir.path()).unwrap();
        assert_eq!(files.len(), 4);

        // Age the two oldest segments by renaming them; contents, and therefore
        // the chain, are untouched.
        let oldest = dir.path().join(log_file_name(now - Duration::days(10)));
        let second = dir.path().join(log_file_name(now - Duration::days(9)));
        fs::rename(&files[0], &oldest).unwrap();
        fs::rename(&files[1], &second).unwrap();

        let removed = apply_retention(dir.path(), Duration::days(1), now).unwrap();
        assert_eq!(removed.len(), 2);

        let remaining = list_log_files(dir.path()).unwrap();
        assert_eq!(remaining.len(), 2);

        let expected_anchor = read_complete_log_lines(&remaining[0])[0].prev_hmac.clone();
        let report = verify_dir(dir.path(), &test_key()).unwrap();
        assert!(report.ok, "{report:?}");
        assert_eq!(report.files, 2);
        assert_eq!(report.gaps, 0);
        assert_eq!(
            report.trusted_anchor.as_deref(),
            Some(expected_anchor.as_str())
        );
    }

    #[test]
    fn sequence_ids_continue_after_reopening() {
        let dir = tempdir().unwrap();
        let (mut logger, _) = open(dir.path(), no_rotation());
        assert_eq!(logger.next_event_id(), 1);
        for id in 1..=3 {
            logger
                .append(event_record(
                    id,
                    1_700_000_000 + i64::try_from(id).unwrap(),
                    0.1,
                    Decision::Allow,
                ))
                .unwrap();
        }
        assert_eq!(logger.next_event_id(), 4);
        drop(logger);

        let (mut logger, report) = open(dir.path(), no_rotation());
        assert!(!report.restarted);
        assert_eq!(report.next_seq, 4);
        assert_eq!(logger.next_event_id(), 4);

        let seq = logger
            .append(event_record(4, 1_700_000_004, 0.1, Decision::Allow))
            .unwrap();
        assert_eq!(seq, 4);
        assert_eq!(logger.next_event_id(), 5);
    }

    #[test]
    fn corrupt_tail_starts_a_new_chained_file() {
        let dir = tempdir().unwrap();
        let (mut logger, _) = open(dir.path(), no_rotation());
        for id in 1..=3 {
            logger
                .append(event_record(
                    id,
                    1_700_000_000 + i64::try_from(id).unwrap(),
                    0.1,
                    Decision::Allow,
                ))
                .unwrap();
        }
        drop(logger);

        let files = list_log_files(dir.path()).unwrap();
        assert_eq!(files.len(), 1);
        let newest = files[0].clone();

        let length = fs::metadata(&newest).unwrap().len();
        OpenOptions::new()
            .write(true)
            .open(&newest)
            .unwrap()
            .set_len(length - 15)
            .unwrap();
        let truncated = fs::read(&newest).unwrap();

        let last_good = read_complete_log_lines(&newest).pop().unwrap();
        let last_good_hmac = last_good.hmac.clone();
        let last_good_seq = last_good.seq;

        let (mut logger, report) = open(dir.path(), no_rotation());
        assert!(report.restarted, "{report:?}");
        assert!(report.problem.is_some(), "{report:?}");
        assert_eq!(logger.next_event_id(), last_good_seq + 2);

        let appended = logger
            .append(event_record(99, 1_700_000_100, 0.1, Decision::Allow))
            .unwrap();
        assert_eq!(appended, last_good_seq + 2);
        drop(logger);

        let files = list_log_files(dir.path()).unwrap();
        assert_eq!(files.len(), 2);
        let new_file = files.last().unwrap();
        assert_ne!(new_file, &newest);

        // The corrupt segment is never overwritten or truncated.
        assert_eq!(fs::read(&newest).unwrap(), truncated);

        let new_lines = read_complete_log_lines(new_file);
        assert_eq!(new_lines[0].seq, last_good_seq + 1);
        assert_eq!(new_lines[0].prev_hmac, last_good_hmac);
        assert!(matches!(
            new_lines[0].record,
            LogRecord::DaemonRestarted { .. }
        ));

        let anchor = decode_hmac(&last_good_hmac).unwrap();
        let bytes = fs::read(new_file).unwrap();
        let report = verify_with_anchor(bytes.as_slice(), &test_key(), anchor);
        assert!(report.ok, "{report:?}");

        // The corrupt old segment is still reported, not silently accepted.
        let dir_report = verify_dir(dir.path(), &test_key()).unwrap();
        assert!(!dir_report.ok, "{dir_report:?}");
    }

    #[cfg(unix)]
    #[test]
    fn log_files_are_created_0600() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let (mut logger, _) = open(dir.path(), rotate_every_line());
        for id in 1..=3 {
            logger
                .append(event_record(
                    id,
                    1_700_000_000 + i64::try_from(id).unwrap(),
                    0.1,
                    Decision::Allow,
                ))
                .unwrap();
        }
        drop(logger);

        let files = list_log_files(dir.path()).unwrap();
        assert_eq!(files.len(), 3);
        for path in files {
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{} is not 0600", path.display());
        }
    }
}
