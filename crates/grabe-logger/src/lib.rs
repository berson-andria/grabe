//! Tamper-evident audit logger for grabe.
//!
//! Every record is written as one JSON line. Lines are hash-chained: the HMAC of
//! each line covers the previous line's HMAC, so deleting, reordering or editing
//! lines is detectable by [`verify`].
//!
//! The HMAC key is 32 random bytes generated at install time by
//! [`generate_key`]. It is deliberately **not** derived from the machine id,
//! hostname, or any other world-readable value: such a key could be recomputed
//! by an attacker and would void the tamper evidence.
//!
//! On Unix the key file is created mode `0600` and [`load_key`] refuses a key
//! file that grants any group or world permissions. On Windows there is no
//! permission check yet; see the note on [`load_key`].

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::path::Path;

use chrono::{DateTime, Utc};
use grabe_events::{ClassifiedEvent, Decision};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;

/// Length of the audit-log HMAC key and of HMAC-SHA256 tags, in bytes.
pub const KEY_LEN: usize = 32;

/// Anchor used for the first line of a chain: 32 zero bytes.
pub const DEFAULT_ANCHOR: [u8; KEY_LEN] = [0; KEY_LEN];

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
}

impl LogRecord {
    /// True for an event whose decision is [`Decision::Alert`]; those entries
    /// are `fsync`ed individually.
    pub fn is_alert(&self) -> bool {
        matches!(self, Self::Event(body) if matches!(body.decision, Decision::Alert(_)))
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
}

impl Logger {
    /// Create a logger writing to `file`, starting a new chain at sequence 1
    /// with the default all-zero anchor.
    pub fn new(file: File, key: Key) -> Self {
        Self::with_anchor(file, key, DEFAULT_ANCHOR)
    }

    /// Like [`Logger::new`] but with a caller-supplied chain anchor.
    pub fn with_anchor(file: File, key: Key, anchor: [u8; KEY_LEN]) -> Self {
        Self {
            file,
            key,
            prev_hmac: anchor,
            next_seq: 1,
            broken: false,
        }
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
    /// synced, [`LogError::Serialize`] if the record cannot be encoded, and
    /// [`LogError::Broken`] on any later append after an I/O failure.
    pub fn append(&mut self, record: LogRecord) -> Result<u64, LogError> {
        if self.broken {
            return Err(LogError::Broken);
        }
        let seq = self.next_seq;
        let next_seq = seq.checked_add(1).ok_or(LogError::SequenceExhausted)?;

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
    #[error("audit-log sequence number exhausted")]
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
    let mut report = VerifyReport {
        lines: 0,
        ok: true,
        first_bad_seq: None,
        gaps: 0,
        reordered: false,
        last_hmac: None,
    };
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
        assert!(bytes.ends_with(b"\n"));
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
}
