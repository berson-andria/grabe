//! Exact, expiring suppressions for false-positive feedback.
//!
//! A suppression is deliberately narrow: it only matches when the executable,
//! the full command line hash and the parent executable all match exactly. It
//! never changes the event or its score, and it is only consulted by
//! [`crate::Policy`] when the event is not a critical L0 hit and does not carry
//! the `SANDBOX_EVASION` tag.
//!
//! A suppression must never apply when any matched field may have been
//! truncated, because two different originals can share the same truncated
//! prefix (and therefore the same command-line hash). A field counts as
//! truncated when its [`grabe_events::RawEventFlags`] truncation marker is set,
//! or when its length has reached its capacity ([`grabe_events::CMDLINE_CAP`]
//! for `cmdline`, [`grabe_events::EXE_PATH_CAP`] for `exe_path` and
//! `parent_exe`). The capacity check is the only signal for `parent_exe`, which
//! has no marker. When any matched field is truncated the lookup returns no
//! match, so [`crate::Policy::decide`] keeps its normal (unsuppressed) decision
//! and the score is untouched.
//!
//! The file is shared between the CLI and the daemon, so writes go through a
//! temporary file in the same directory followed by a rename. The watcher
//! mirrors the analyzer's `ThreatWatcher`: reloads are debounced and a rejected
//! file leaves the previous, valid set in place.

use std::{
    collections::HashSet,
    ffi::OsString,
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, RecvTimeoutError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use grabe_events::{CMDLINE_CAP, ClassifiedEvent, EXE_PATH_CAP, RawEventFlags};
use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize, Serializer, de::Deserializer};
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, watch};

/// Default lifetime for a suppression created from an event.
pub const DEFAULT_SUPPRESSION_DAYS: i64 = 30;
/// Hard maximum lifetime accepted for any suppression.
pub const MAX_SUPPRESSION_DAYS: i64 = 90;

const RELOAD_DEBOUNCE: Duration = Duration::from_millis(500);
const WATCH_POLL: Duration = Duration::from_millis(100);

/// A single exact, expiring suppression.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Suppression {
    pub id: String,
    pub event_id: u64,
    pub exe_path: String,
    pub cmdline_sha256: String,
    pub parent_exe: String,
    #[serde(with = "rfc3339")]
    pub created: DateTime<Utc>,
    #[serde(with = "rfc3339")]
    pub expires: DateTime<Utc>,
    #[serde(default)]
    pub note: String,
}

impl Suppression {
    /// Create a 30-day suppression from the event that prompted it.
    pub fn for_event(
        id: impl Into<String>,
        event: &ClassifiedEvent,
        created: DateTime<Utc>,
    ) -> Result<Self, SuppressionError> {
        Self::for_event_with_note(id, event, String::new(), created, DEFAULT_SUPPRESSION_DAYS)
    }

    /// Create a suppression from an event with an explicit note and lifetime.
    ///
    /// `days` must be between 1 and [`MAX_SUPPRESSION_DAYS`] inclusive.
    pub fn for_event_with_note(
        id: impl Into<String>,
        event: &ClassifiedEvent,
        note: impl Into<String>,
        created: DateTime<Utc>,
        days: i64,
    ) -> Result<Self, SuppressionError> {
        let id = id.into();
        if !(1..=MAX_SUPPRESSION_DAYS).contains(&days) {
            return Err(SuppressionError::new(format!(
                "suppression '{id}': lifetime must be between 1 and {MAX_SUPPRESSION_DAYS} days"
            )));
        }

        let created = whole_seconds(created);
        let lifetime = TimeDelta::try_days(days).ok_or_else(|| {
            SuppressionError::new(format!("suppression '{id}': invalid lifetime {days} days"))
        })?;
        let expires = created.checked_add_signed(lifetime).ok_or_else(|| {
            SuppressionError::new(format!("suppression '{id}': expiry is out of range"))
        })?;

        let suppression = Self {
            id,
            event_id: event.id,
            exe_path: event.event.exe_path.to_string(),
            cmdline_sha256: cmdline_sha256(event.event.cmdline.as_str()),
            parent_exe: event.event.parent_exe.to_string(),
            created,
            expires,
            note: note.into(),
        };
        suppression.validate()?;
        Ok(suppression)
    }

    fn validate(&self) -> Result<(), SuppressionError> {
        if self.id.trim().is_empty() {
            return Err(SuppressionError::new("suppression id must not be empty"));
        }
        if self.cmdline_sha256.len() != 64
            || !self
                .cmdline_sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(SuppressionError::new(format!(
                "suppression '{}': cmdline_sha256 must be exactly 64 lowercase hexadecimal characters",
                self.id
            )));
        }
        if self.exe_path.is_empty() {
            return Err(SuppressionError::new(format!(
                "suppression '{}': exe_path must not be empty",
                self.id
            )));
        }
        if self.parent_exe.is_empty() {
            return Err(SuppressionError::new(format!(
                "suppression '{}': parent_exe must not be empty or unknown",
                self.id
            )));
        }
        if self.cmdline_sha256 == cmdline_sha256("") {
            return Err(SuppressionError::new(format!(
                "suppression '{}': empty command lines cannot be suppressed",
                self.id
            )));
        }

        let lifetime = self.expires.signed_duration_since(self.created);
        if lifetime <= TimeDelta::zero() {
            return Err(SuppressionError::new(format!(
                "suppression '{}': expires must be after created",
                self.id
            )));
        }
        let maximum = TimeDelta::try_days(MAX_SUPPRESSION_DAYS)
            .ok_or_else(|| SuppressionError::new("invalid maximum suppression lifetime"))?;
        if lifetime > maximum {
            return Err(SuppressionError::new(format!(
                "suppression '{}': lifetime exceeds the maximum of {MAX_SUPPRESSION_DAYS} days",
                self.id
            )));
        }
        Ok(())
    }
}

/// The SHA-256 of the full command line, hex encoded (lowercase).
pub fn cmdline_sha256(cmdline: &str) -> String {
    hex::encode(Sha256::digest(cmdline.as_bytes()))
}

/// Whether a suppression match field may have been truncated.
///
/// `cmdline` and `exe_path` carry explicit markers on [`RawEventFlags`].
/// `parent_exe` has no marker, and a value that exactly fills its buffer is
/// indistinguishable from one that was cut, so any field whose length has
/// reached its capacity is treated as truncated as well.
fn has_truncated_match_field(event: &ClassifiedEvent) -> bool {
    let raw = &event.event;
    let flags = raw.flags();
    flags.contains(RawEventFlags::CMDLINE_TRUNCATED)
        || flags.contains(RawEventFlags::EXE_PATH_TRUNCATED)
        || raw.cmdline.len() >= CMDLINE_CAP
        || raw.exe_path.len() >= EXE_PATH_CAP
        || raw.parent_exe.len() >= EXE_PATH_CAP
}

fn has_unavailable_match_field(event: &ClassifiedEvent) -> bool {
    event.event.cmdline.is_empty()
        || event.event.parent_exe.is_empty()
        || event
            .event
            .flags()
            .contains(RawEventFlags::CMDLINE_UNAVAILABLE)
        || event
            .tags
            .contains(grabe_events::ThreatTags::CMDLINE_UNAVAILABLE)
        || event
            .tags
            .contains(grabe_events::ThreatTags::PARENT_UNKNOWN)
}

/// Summary of one suppression-file load.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SuppressionLoadReport {
    /// Entries that remain active (unexpired) in the loaded set.
    pub loaded: usize,
    /// Expired entries that were dropped while loading.
    pub expired_pruned: usize,
}

/// A validated set of active suppressions.
#[derive(Debug, Clone, Default)]
pub struct SuppressionSet {
    suppressions: Vec<Suppression>,
}

impl SuppressionSet {
    pub fn from_entries(suppressions: Vec<Suppression>) -> Self {
        Self { suppressions }
    }

    pub fn len(&self) -> usize {
        self.suppressions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.suppressions.is_empty()
    }

    pub fn entries(&self) -> &[Suppression] {
        &self.suppressions
    }

    /// Load the file using the current time. A missing file is an empty set.
    pub fn load(path: &Path) -> Result<(Self, SuppressionLoadReport), SuppressionError> {
        Self::load_at(path, Utc::now())
    }

    /// Load the file using an explicit clock (useful for deterministic tests).
    ///
    /// Expired entries are dropped. Any entry whose lifetime exceeds 90 days is
    /// rejected instead of being silently ignored, even if it is already
    /// expired.
    pub fn load_at(
        path: &Path,
        now: DateTime<Utc>,
    ) -> Result<(Self, SuppressionLoadReport), SuppressionError> {
        let content = match fs::read_to_string(path) {
            Ok(content) => content,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok((Self::default(), SuppressionLoadReport::default()));
            }
            Err(error) => {
                return Err(SuppressionError::new(format!(
                    "could not read {}: {error}",
                    path.display()
                )));
            }
        };
        Self::parse_at(&content, now).map_err(|error| {
            SuppressionError::new(format!("could not load {}: {error}", path.display()))
        })
    }

    /// Parse a TOML document and prune expired entries.
    pub fn parse_at(
        content: &str,
        now: DateTime<Utc>,
    ) -> Result<(Self, SuppressionLoadReport), SuppressionError> {
        let file: SuppressionFile = toml::from_str(content).map_err(|error| {
            SuppressionError::new(format!("could not parse suppressions: {error}"))
        })?;

        let total = file.suppression.len();
        let mut ids = HashSet::with_capacity(total);
        let mut active = Vec::with_capacity(total);
        for suppression in file.suppression {
            suppression.validate()?;
            if !ids.insert(suppression.id.clone()) {
                return Err(SuppressionError::new(format!(
                    "duplicate suppression id '{}'",
                    suppression.id
                )));
            }
            if suppression.expires > now {
                active.push(suppression);
            }
        }

        let report = SuppressionLoadReport {
            loaded: active.len(),
            expired_pruned: total - active.len(),
        };
        Ok((
            Self {
                suppressions: active,
            },
            report,
        ))
    }

    /// Find the id of the suppression matching `event` at the current time.
    pub fn find_for_event(&self, event: &ClassifiedEvent) -> Option<&str> {
        self.find_for_event_at(event, Utc::now())
    }

    /// Find the id of the suppression matching `event` at `now`.
    ///
    /// Matching is exact on all three fields. The event id is recorded on the
    /// suppression but is not part of the match key. No match is returned when
    /// any matched field may have been truncated; see the module documentation.
    pub fn find_for_event_at(&self, event: &ClassifiedEvent, now: DateTime<Utc>) -> Option<&str> {
        if self.suppressions.is_empty()
            || has_unavailable_match_field(event)
            || has_truncated_match_field(event)
        {
            return None;
        }
        let hash = cmdline_sha256(event.event.cmdline.as_str());
        self.suppressions
            .iter()
            .find(|suppression| {
                suppression.expires > now
                    && suppression.exe_path.as_str() == event.event.exe_path.as_str()
                    && suppression.cmdline_sha256 == hash
                    && suppression.parent_exe.as_str() == event.event.parent_exe.as_str()
            })
            .map(|suppression| suppression.id.as_str())
    }

    /// Serialize the set after validating it.
    pub fn to_toml(&self) -> Result<String, SuppressionError> {
        let entries = self.suppressions.clone();
        let mut ids = HashSet::with_capacity(entries.len());
        for suppression in &entries {
            suppression.validate()?;
            if !ids.insert(suppression.id.clone()) {
                return Err(SuppressionError::new(format!(
                    "duplicate suppression id '{}'",
                    suppression.id
                )));
            }
        }
        toml::to_string(&SuppressionFile {
            suppression: entries,
        })
        .map_err(|error| {
            SuppressionError::new(format!("could not serialize suppressions: {error}"))
        })
    }

    /// Atomically replace `path` with this set.
    ///
    /// The data is written to a temporary file in the same directory, synced,
    /// and then renamed over the destination. A failure removes the temporary
    /// file and leaves any previous destination untouched.
    pub fn save_atomic(&self, path: &Path) -> Result<(), SuppressionError> {
        let content = self.to_toml()?;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file_name = path.file_name().ok_or_else(|| {
            SuppressionError::new(format!("invalid suppression file path {}", path.display()))
        })?;

        static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
        let (temp_path, mut file) = loop {
            let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!(
                ".{}.tmp.{}.{}",
                file_name.to_string_lossy(),
                std::process::id(),
                counter
            ));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(file) => break (candidate, file),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => {
                    return Err(SuppressionError::new(format!(
                        "could not create a temporary file next to {}: {error}",
                        path.display()
                    )));
                }
            }
        };

        let write_result = file
            .write_all(content.as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);

        let result = match write_result {
            Ok(()) => fs::rename(&temp_path, path),
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            let _ = fs::remove_file(&temp_path);
            return Err(SuppressionError::new(format!(
                "could not write {}: {error}",
                path.display()
            )));
        }
        Ok(())
    }
}

/// Details broadcast when a changed suppression file fails validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuppressionReloadRejected {
    pub error: String,
}

/// Result of a suppression-file reload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuppressionReloadEvent {
    Loaded(SuppressionLoadReport),
    Rejected(SuppressionReloadRejected),
}

/// Debounced filesystem watcher that publishes only fully valid suppression
/// sets. An invalid file leaves the previous set published.
pub struct SuppressionWatcher {
    updates: watch::Receiver<Arc<SuppressionSet>>,
    events: broadcast::Receiver<SuppressionReloadEvent>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl SuppressionWatcher {
    /// Load the initial set and start watching its parent directory.
    pub fn start(path: &Path) -> Result<(Self, SuppressionLoadReport), SuppressionError> {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let parent = parent.canonicalize().map_err(|error| {
            SuppressionError::new(format!(
                "could not resolve suppression directory {}: {error}",
                parent.display()
            ))
        })?;
        let file_name: OsString = path
            .file_name()
            .ok_or_else(|| {
                SuppressionError::new(format!("invalid suppression file path {}", path.display()))
            })?
            .to_owned();
        let target = parent.join(&file_name);

        let (event_tx, event_rx) = mpsc::channel();
        let mut watcher: RecommendedWatcher = notify::recommended_watcher(move |event| {
            let _ = event_tx.send(event);
        })
        .map_err(|error| {
            SuppressionError::new(format!("could not create suppression watcher: {error}"))
        })?;
        watcher
            .watch(&parent, RecursiveMode::NonRecursive)
            .map_err(|error| {
                SuppressionError::new(format!("could not watch {}: {error}", parent.display()))
            })?;

        let (initial, report) = SuppressionSet::load_at(&target, Utc::now())?;
        let (update_tx, updates) = watch::channel(Arc::new(initial));
        let (event_tx, events) = broadcast::channel(16);

        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("grabe-suppression-watcher".to_owned())
            .spawn(move || {
                run_watch_loop(
                    target,
                    file_name,
                    event_rx,
                    update_tx,
                    event_tx,
                    thread_stop,
                    watcher,
                );
            })
            .map_err(|error| {
                SuppressionError::new(format!(
                    "could not start suppression watcher thread: {error}"
                ))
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

    /// Subscribe to updates. Each update is a complete, validated set.
    pub fn subscribe(&self) -> watch::Receiver<Arc<SuppressionSet>> {
        self.updates.clone()
    }

    /// Subscribe to successful and rejected reload notifications.
    pub fn subscribe_events(&self) -> broadcast::Receiver<SuppressionReloadEvent> {
        self.events.resubscribe()
    }

    /// Get the currently published set.
    pub fn current(&self) -> Arc<SuppressionSet> {
        Arc::clone(&self.updates.borrow())
    }
}

impl Drop for SuppressionWatcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn run_watch_loop(
    target: PathBuf,
    file_name: OsString,
    events: mpsc::Receiver<notify::Result<notify::Event>>,
    updates: watch::Sender<Arc<SuppressionSet>>,
    reload_events: broadcast::Sender<SuppressionReloadEvent>,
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
            Ok(Ok(event)) => {
                let targets_file = !matches!(event.kind, notify::EventKind::Access(_))
                    && event
                        .paths
                        .iter()
                        .any(|path| path.file_name() == Some(file_name.as_os_str()));
                if targets_file {
                    reload_at = Some(Instant::now() + RELOAD_DEBOUNCE);
                }
            }
            Ok(Err(error)) => {
                tracing::error!(%error, "suppression file watcher failed");
                let _ = reload_events.send(SuppressionReloadEvent::Rejected(
                    SuppressionReloadRejected {
                        error: format!("filesystem watcher error: {error}"),
                    },
                ));
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }

        if reload_at.is_some_and(|deadline| Instant::now() >= deadline) {
            reload_at = None;
            match SuppressionSet::load_at(&target, Utc::now()) {
                Ok((set, report)) => {
                    tracing::info!(
                        loaded = report.loaded,
                        expired_pruned = report.expired_pruned,
                        "suppressions reloaded"
                    );
                    updates.send_replace(Arc::new(set));
                    let _ = reload_events.send(SuppressionReloadEvent::Loaded(report));
                }
                Err(error) => {
                    tracing::error!(%error, "suppression reload rejected");
                    let _ = reload_events.send(SuppressionReloadEvent::Rejected(
                        SuppressionReloadRejected {
                            error: error.to_string(),
                        },
                    ));
                }
            }
        }
    }
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SuppressionFile {
    #[serde(default)]
    suppression: Vec<Suppression>,
}

fn whole_seconds(value: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp(value.timestamp(), 0).unwrap_or(value)
}

/// Error from loading, validating, or writing suppressions.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct SuppressionError {
    message: String,
}

impl SuppressionError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

mod rfc3339 {
    use super::{DateTime, Deserializer, SecondsFormat, Serializer, Utc};
    use serde::{Deserialize, de::Error};

    pub fn serialize<S>(value: &DateTime<Utc>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&value.to_rfc3339_opts(SecondsFormat::Secs, true))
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
    use grabe_events::{EventKind, RawEvent};
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new() -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "grabe-policy-test-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn event() -> ClassifiedEvent {
        let mut event = ClassifiedEvent::new(1, RawEvent::new(1, 0, 0, 0, EventKind::ProcessSpawn));
        event.event.set_exe_path("/opt/example/helper");
        event.event.set_parent_exe("/opt/example/main");
        event.event.set_cmdline("/opt/example/helper --run");
        event
    }

    fn sample_suppression(id: &str, created: DateTime<Utc>) -> Suppression {
        Suppression::for_event(id, &event(), created).unwrap()
    }

    fn timestamp(value: DateTime<Utc>) -> String {
        value.to_rfc3339_opts(SecondsFormat::Secs, true)
    }

    fn suppression_toml(id: &str, created: DateTime<Utc>, expires: DateTime<Utc>) -> String {
        format!(
            "[[suppression]]\n\
             id = \"{id}\"\n\
             event_id = 1\n\
             exe_path = \"/opt/example/helper\"\n\
             cmdline_sha256 = \"{}\"\n\
             parent_exe = \"/opt/example/main\"\n\
             created = \"{}\"\n\
             expires = \"{}\"\n\
             note = \"test\"\n",
            cmdline_sha256("/opt/example/helper --run"),
            timestamp(created),
            timestamp(expires),
        )
    }

    #[test]
    fn missing_file_loads_as_an_empty_set() {
        let directory = TempDir::new();
        let (set, report) =
            SuppressionSet::load(&directory.path().join("suppressions.toml")).unwrap();
        assert!(set.is_empty());
        assert_eq!(report, SuppressionLoadReport::default());
    }

    #[test]
    fn cmdline_sha256_must_be_exactly_64_lowercase_hex_characters() {
        let now = Utc::now();
        let created = now - TimeDelta::try_days(1).unwrap();
        let expires = created + TimeDelta::try_days(30).unwrap();
        let hash = cmdline_sha256("/opt/example/helper --run");
        let uppercase = hash.to_ascii_uppercase();
        assert_ne!(uppercase, hash, "fixture hash must contain letters");

        let uppercase_toml = suppression_toml("U001", created, expires).replace(&hash, &uppercase);
        let error = SuppressionSet::parse_at(&uppercase_toml, now).unwrap_err();
        assert!(error.to_string().contains("lowercase"), "{error}");

        let short_toml = suppression_toml("U002", created, expires).replace(&hash, &hash[..63]);
        assert!(SuppressionSet::parse_at(&short_toml, now).is_err());
    }

    #[test]
    fn exact_entry_parses_and_matches_only_its_event() {
        let now = Utc::now();
        let created = now - TimeDelta::try_days(1).unwrap();
        let expires = created + TimeDelta::try_days(30).unwrap();
        let (set, report) =
            SuppressionSet::parse_at(&suppression_toml("U001", created, expires), now).unwrap();

        assert_eq!(report.loaded, 1);
        assert_eq!(report.expired_pruned, 0);
        assert_eq!(set.entries()[0].id, "U001");
        assert_eq!(set.find_for_event_at(&event(), now), Some("U001"));
    }

    #[test]
    fn rejects_hand_written_empty_command_line_hash_at_load_time() {
        let now = Utc::now();
        let created = now - TimeDelta::try_days(1).unwrap();
        let expires = created + TimeDelta::try_days(30).unwrap();
        let document = suppression_toml("EMPTY", created, expires).replace(
            &cmdline_sha256("/opt/example/helper --run"),
            &cmdline_sha256(""),
        );
        let error = SuppressionSet::parse_at(&document, now).unwrap_err();
        assert!(error.to_string().contains("empty command lines"), "{error}");
    }

    #[test]
    fn expired_entry_is_pruned_on_load() {
        let now = Utc::now();
        let created = now - TimeDelta::try_days(5).unwrap();
        let expired = now - TimeDelta::try_days(1).unwrap();
        let (set, report) =
            SuppressionSet::parse_at(&suppression_toml("U001", created, expired), now).unwrap();

        assert!(set.is_empty());
        assert_eq!(report.loaded, 0);
        assert_eq!(report.expired_pruned, 1);
        assert_eq!(set.find_for_event_at(&event(), now), None);
    }

    #[test]
    fn rejects_entry_longer_than_90_days_and_accepts_exactly_90() {
        let now = Utc::now();
        let created = now - TimeDelta::try_days(1).unwrap();
        let at_max = created + TimeDelta::try_days(MAX_SUPPRESSION_DAYS).unwrap();
        let too_long = created + TimeDelta::try_days(MAX_SUPPRESSION_DAYS + 1).unwrap();

        let (set, _) =
            SuppressionSet::parse_at(&suppression_toml("U001", created, at_max), now).unwrap();
        assert_eq!(set.len(), 1);

        let error = SuppressionSet::parse_at(&suppression_toml("U002", created, too_long), now)
            .unwrap_err();
        assert!(error.to_string().contains("90"));
    }

    #[test]
    fn default_lifetime_is_30_days_and_longer_creation_is_rejected() {
        let now = Utc::now();
        let suppression = Suppression::for_event("U001", &event(), now).unwrap();
        assert_eq!(
            suppression
                .expires
                .signed_duration_since(suppression.created),
            TimeDelta::try_days(DEFAULT_SUPPRESSION_DAYS).unwrap()
        );

        assert!(
            Suppression::for_event_with_note("U002", &event(), "note", now, MAX_SUPPRESSION_DAYS)
                .is_ok()
        );
        assert!(
            Suppression::for_event_with_note(
                "U003",
                &event(),
                "note",
                now,
                MAX_SUPPRESSION_DAYS + 1
            )
            .is_err()
        );
        assert!(Suppression::for_event_with_note("U004", &event(), "note", now, 0).is_err());
    }

    #[test]
    fn atomic_write_replaces_file_and_leaves_no_partial_file() {
        let directory = TempDir::new();
        let path = directory.path().join("suppressions.toml");

        SuppressionSet::from_entries(vec![sample_suppression("U001", Utc::now())])
            .save_atomic(&path)
            .unwrap();
        SuppressionSet::from_entries(vec![
            sample_suppression("U002", Utc::now()),
            sample_suppression("U003", Utc::now()),
        ])
        .save_atomic(&path)
        .unwrap();

        let names: Vec<_> = fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![OsString::from("suppressions.toml")]);

        let (loaded, report) = SuppressionSet::load_at(&path, Utc::now()).unwrap();
        assert_eq!(report.loaded, 2);
        let ids: Vec<_> = loaded
            .entries()
            .iter()
            .map(|suppression| suppression.id.as_str())
            .collect();
        assert_eq!(ids, vec!["U002", "U003"]);
    }

    #[test]
    fn invalid_save_does_not_touch_the_existing_file() {
        let directory = TempDir::new();
        let path = directory.path().join("suppressions.toml");
        SuppressionSet::from_entries(vec![sample_suppression("U001", Utc::now())])
            .save_atomic(&path)
            .unwrap();
        let before = fs::read_to_string(&path).unwrap();

        let now = Utc::now();
        let mut invalid = sample_suppression("U002", now);
        invalid.expires = now + TimeDelta::try_days(MAX_SUPPRESSION_DAYS + 1).unwrap();
        let result = SuppressionSet::from_entries(vec![invalid]).save_atomic(&path);
        assert!(result.is_err());

        assert_eq!(fs::read_to_string(&path).unwrap(), before);
        let names: Vec<_> = fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![OsString::from("suppressions.toml")]);
    }

    #[test]
    fn failed_rename_removes_the_temporary_file() {
        let directory = TempDir::new();
        let path = directory.path().join("suppressions.toml");
        fs::create_dir(&path).unwrap();

        let result = SuppressionSet::from_entries(vec![sample_suppression("U001", Utc::now())])
            .save_atomic(&path);
        assert!(result.is_err());
        assert!(path.is_dir());

        let names: Vec<_> = fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![OsString::from("suppressions.toml")]);
    }

    #[test]
    fn invalid_reload_keeps_the_previous_set_published() {
        let directory = TempDir::new();
        let path = directory.path().join("suppressions.toml");
        SuppressionSet::from_entries(vec![sample_suppression("U001", Utc::now())])
            .save_atomic(&path)
            .unwrap();

        let (watcher, report) = SuppressionWatcher::start(&path).unwrap();
        assert_eq!(report.loaded, 1);
        let mut events = watcher.subscribe_events();

        let now = Utc::now();
        let created = now - TimeDelta::try_days(1).unwrap();
        let invalid = suppression_toml("U002", created, created + TimeDelta::try_days(30).unwrap())
            .replace(
                &cmdline_sha256("/opt/example/helper --run"),
                &cmdline_sha256(""),
            );
        fs::write(&path, invalid).unwrap();

        match wait_for_event(&mut events) {
            SuppressionReloadEvent::Rejected(rejection) => {
                assert!(rejection.error.contains("empty command lines"));
            }
            SuppressionReloadEvent::Loaded(report) => {
                panic!("invalid reload unexpectedly loaded {report:?}")
            }
        }
        assert_eq!(watcher.current().len(), 1);
        assert_eq!(watcher.current().entries()[0].id, "U001");
    }

    #[test]
    fn valid_reload_publishes_the_new_set() {
        let directory = TempDir::new();
        let path = directory.path().join("suppressions.toml");
        SuppressionSet::from_entries(vec![sample_suppression("U001", Utc::now())])
            .save_atomic(&path)
            .unwrap();

        let (watcher, _) = SuppressionWatcher::start(&path).unwrap();
        let mut events = watcher.subscribe_events();

        SuppressionSet::from_entries(vec![sample_suppression("U002", Utc::now())])
            .save_atomic(&path)
            .unwrap();

        match wait_for_event(&mut events) {
            SuppressionReloadEvent::Loaded(report) => assert_eq!(report.loaded, 1),
            SuppressionReloadEvent::Rejected(rejection) => {
                panic!("valid reload unexpectedly rejected: {}", rejection.error)
            }
        }
        assert_eq!(watcher.current().len(), 1);
        assert_eq!(watcher.current().entries()[0].id, "U002");
    }

    fn wait_for_event(
        receiver: &mut broadcast::Receiver<SuppressionReloadEvent>,
    ) -> SuppressionReloadEvent {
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
                "timed out waiting for suppression reload event"
            );
            thread::sleep(Duration::from_millis(25));
        }
    }
}
