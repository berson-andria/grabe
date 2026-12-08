//! L0 — executable SHA-256 matching for `ProcessSpawn`.
//!
//! Hashing reads the executable from disk, so [`check`] is synchronous and
//! blocking. Callers running on an async runtime must move it to a blocking
//! thread (see `l0::check`, which wraps it in `tokio::task::spawn_blocking`).
//!
//! Linux hashes `/proc/<pid>/exe`, which is the image that actually runs.
//! Windows opens the image path carried by the event. Results are cached by
//! `(path, mtime, size)`; a file that exceeds the size cap is reported as
//! truncated rather than clean, and an unreadable image adds `HASH_UNAVAILABLE`
//! with zero score.

use crate::{
    scorer::Scorer,
    threats::{HashRule, Severity},
};
use grabe_config::Config;
use grabe_events::{EventKind, RawEvent, ThreatTags};
use sha2::{Digest, Sha256};
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{
    collections::HashMap,
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::Mutex,
    time::SystemTime,
};

/// Executables larger than this are not hashed. Hitting the cap adds
/// `CONTENT_TRUNCATED`; it never counts as a clean result.
pub(crate) const MAX_EXECUTABLE_HASH_BYTES: u64 = 64 * 1024 * 1024;

/// Upper bound on cached digests. The cache is cleared before inserting a new
/// entry once it reaches this size.
const MAX_HASH_CACHE_ENTRIES: usize = 4096;

#[derive(Debug, Hash, PartialEq, Eq)]
struct HashCacheKey {
    path: PathBuf,
    modified: SystemTime,
    size: u64,
}

/// Digests keyed by executable path, modification time, and file size.
#[derive(Debug, Default)]
pub(crate) struct HashCache {
    hashes: Mutex<HashMap<HashCacheKey, String>>,
    #[cfg(test)]
    hits: AtomicUsize,
}

impl HashCache {
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.hashes.lock().unwrap().len()
    }

    #[cfg(test)]
    pub(crate) fn hits(&self) -> usize {
        self.hits.load(Ordering::Relaxed)
    }

    fn get(&self, key: &HashCacheKey) -> io::Result<Option<String>> {
        let value = self
            .hashes
            .lock()
            .map(|hashes| hashes.get(key).cloned())
            .map_err(|_| io::Error::other("executable hash cache lock is poisoned"))?;
        #[cfg(test)]
        if value.is_some() {
            self.hits.fetch_add(1, Ordering::Relaxed);
        }
        Ok(value)
    }

    fn insert(&self, key: HashCacheKey, digest: String) -> io::Result<()> {
        let mut hashes = self
            .hashes
            .lock()
            .map_err(|_| io::Error::other("executable hash cache lock is poisoned"))?;
        if hashes.len() >= MAX_HASH_CACHE_ENTRIES {
            hashes.clear();
        }
        hashes.insert(key, digest);
        Ok(())
    }
}

#[derive(Debug)]
enum HashFileResult {
    Digest(String),
    TooLarge,
    Unreadable(io::Error),
}

/// Outcome of hashing and matching one executable. Scoring is applied
/// separately by [`apply`] so the disk-bound work can run on another thread.
#[derive(Debug)]
pub(crate) enum HashVerdict {
    Match { rule_id: String, severity: Severity },
    NoMatch,
    TooLarge,
    Unreadable,
}

/// Synchronously hash the event's executable and compare it to the loaded hash
/// rules. This function blocks on disk I/O and must not run on an async runtime
/// worker thread.
pub(crate) fn check(event: &RawEvent, hashes: &[HashRule], cache: &HashCache) -> HashVerdict {
    if event.event_kind != EventKind::ProcessSpawn || hashes.is_empty() {
        return HashVerdict::NoMatch;
    }

    check_path(&executable_path(event), hashes, cache)
}

fn check_path(path: &Path, hashes: &[HashRule], cache: &HashCache) -> HashVerdict {
    match hash_file(path, cache) {
        HashFileResult::Digest(digest) => {
            let matched = hashes
                .iter()
                .find(|rule| rule.severity == Severity::Critical && digest == rule.sha256)
                .or_else(|| hashes.iter().find(|rule| digest == rule.sha256));
            match matched {
                Some(rule) => HashVerdict::Match {
                    rule_id: rule.id.clone(),
                    severity: rule.severity,
                },
                None => HashVerdict::NoMatch,
            }
        }
        HashFileResult::TooLarge => HashVerdict::TooLarge,
        HashFileResult::Unreadable(error) => {
            tracing::debug!(
                path = %path.display(),
                %error,
                "L0: executable could not be hashed"
            );
            HashVerdict::Unreadable
        }
    }
}

/// Apply a hash verdict to the event's score. Returns `true` when a critical
/// hit requires event-level short-circuiting.
pub(crate) fn apply(verdict: HashVerdict, config: &Config, scorer: &mut Scorer<'_>) -> bool {
    match verdict {
        HashVerdict::Match { rule_id, severity } => {
            tracing::debug!(rule = %rule_id, ?severity, "L0: executable hash matched");
            let delta = match severity {
                Severity::Critical => {
                    return scorer.critical_hit(ThreatTags::KNOWN_THREAT, Some(&rule_id));
                }
                Severity::High => config.weights.high,
                Severity::Medium => config.weights.medium,
            };
            scorer.add(delta, ThreatTags::KNOWN_THREAT, Some(&rule_id));
            false
        }
        HashVerdict::NoMatch => false,
        HashVerdict::TooLarge => {
            tracing::debug!(
                limit = MAX_EXECUTABLE_HASH_BYTES,
                "L0: executable exceeds the hash size cap"
            );
            scorer.add(
                config.weights.content_truncated,
                ThreatTags::CONTENT_TRUNCATED,
                None,
            );
            false
        }
        HashVerdict::Unreadable => {
            scorer.add(0.0, ThreatTags::HASH_UNAVAILABLE, None);
            false
        }
    }
}

fn hash_file(path: &Path, cache: &HashCache) -> HashFileResult {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) => return HashFileResult::Unreadable(error),
    };
    let metadata = match file.metadata() {
        Ok(metadata) => metadata,
        Err(error) => return HashFileResult::Unreadable(error),
    };
    if metadata.len() > MAX_EXECUTABLE_HASH_BYTES {
        return HashFileResult::TooLarge;
    }

    let key = metadata.modified().ok().map(|modified| HashCacheKey {
        path: path.to_path_buf(),
        modified,
        size: metadata.len(),
    });
    if let Some(key) = &key {
        match cache.get(key) {
            Ok(Some(digest)) => return HashFileResult::Digest(digest),
            Ok(None) => {}
            Err(error) => return HashFileResult::Unreadable(error),
        }
    }

    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let read = match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) => return HashFileResult::Unreadable(error),
        };
        total += read as u64;
        if total > MAX_EXECUTABLE_HASH_BYTES {
            return HashFileResult::TooLarge;
        }
        hasher.update(&buffer[..read]);
    }

    let digest = hex::encode(hasher.finalize());
    if let Some(key) = key
        && let Err(error) = cache.insert(key, digest.clone())
    {
        return HashFileResult::Unreadable(error);
    }
    HashFileResult::Digest(digest)
}

#[cfg(target_os = "linux")]
fn executable_path(event: &RawEvent) -> PathBuf {
    PathBuf::from(format!("/proc/{}/exe", event.pid))
}

#[cfg(target_os = "windows")]
fn executable_path(event: &RawEvent) -> PathBuf {
    PathBuf::from(event.exe_path.as_str())
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn executable_path(event: &RawEvent) -> PathBuf {
    PathBuf::from(event.exe_path.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use grabe_events::ClassifiedEvent;

    fn hash_rule(id: &str, sha256: String, severity: Severity) -> HashRule {
        HashRule {
            id: id.to_owned(),
            sha256,
            name: None,
            source: None,
            severity,
        }
    }

    fn threats_with(rule: HashRule) -> Vec<HashRule> {
        vec![rule]
    }

    /// Build an event whose executable can be read on the current OS and
    /// return the bytes that will be hashed.
    fn image_event(directory: &Path, _bytes: &[u8]) -> (RawEvent, Vec<u8>) {
        #[cfg(target_os = "linux")]
        {
            let _ = directory;
            let pid = std::process::id();
            let contents = std::fs::read(format!("/proc/{pid}/exe")).unwrap();
            (
                RawEvent::new(pid, 1, 1000, 0, EventKind::ProcessSpawn),
                contents,
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            let path = directory.join("image");
            std::fs::write(&path, _bytes).unwrap();
            let mut event = RawEvent::new(1234, 1, 1000, 0, EventKind::ProcessSpawn);
            event.set_exe_path(&path.to_string_lossy());
            (event, _bytes.to_vec())
        }
    }

    fn digest_of(path: &Path, cache: &HashCache) -> String {
        match hash_file(path, cache) {
            HashFileResult::Digest(digest) => digest,
            other => panic!("expected a digest, got {other:?}"),
        }
    }

    fn evaluate(verdict: HashVerdict, config: &Config) -> (f32, ThreatTags, Vec<String>) {
        let event = RawEvent::new(1, 0, 0, 0, EventKind::ProcessSpawn);
        let mut classified = ClassifiedEvent::new(1, event);
        {
            let mut scorer = Scorer::new(&mut classified, config);
            apply(verdict, config, &mut scorer);
        }
        (
            classified.score,
            classified.tags,
            classified
                .matched_rules
                .iter()
                .map(|id| id.as_str().to_owned())
                .collect(),
        )
    }

    #[test]
    fn matching_critical_hash_sets_score_one_and_stops() {
        let directory = tempfile::tempdir().unwrap();
        let (event, bytes) = image_event(directory.path(), b"critical image");
        let digest = hex::encode(Sha256::digest(&bytes));
        let hashes = threats_with(hash_rule("H-critical", digest, Severity::Critical));
        let mut config = Config::default();
        config.weights.critical = 0.21;

        let verdict = check(&event, &hashes, &HashCache::default());
        let (score, tags, rules) = evaluate(verdict, &config);

        assert_eq!(score, 1.0);
        assert!(tags.contains(ThreatTags::KNOWN_THREAT));
        assert_eq!(rules, vec!["H-critical"]);
    }

    #[test]
    fn matching_medium_hash_uses_the_configured_weight() {
        let directory = tempfile::tempdir().unwrap();
        let (event, bytes) = image_event(directory.path(), b"medium image");
        let digest = hex::encode(Sha256::digest(&bytes));
        let hashes = threats_with(hash_rule("H-medium", digest, Severity::Medium));
        let mut config = Config::default();
        config.weights.medium = 0.37;

        let verdict = check(&event, &hashes, &HashCache::default());
        let (score, tags, rules) = evaluate(verdict, &config);

        assert_eq!(score, 0.37);
        assert!(tags.contains(ThreatTags::KNOWN_THREAT));
        assert_eq!(rules, vec!["H-medium"]);
    }

    #[test]
    fn non_matching_hash_adds_nothing() {
        let directory = tempfile::tempdir().unwrap();
        let (event, bytes) = image_event(directory.path(), b"unlisted image");
        let digest = hex::encode(Sha256::digest(&bytes));
        let mut rule = hash_rule("H-other", "0".repeat(64), Severity::High);
        if rule.sha256 == digest {
            rule.sha256 = "1".repeat(64);
        }
        let hashes = threats_with(rule);

        let verdict = check(&event, &hashes, &HashCache::default());
        let (score, tags, rules) = evaluate(verdict, &Config::default());

        assert_eq!(score, 0.0);
        assert!(tags.is_empty());
        assert!(rules.is_empty());
    }

    #[test]
    fn unreadable_image_adds_hash_unavailable_without_weight() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("missing-image");
        let hashes = threats_with(hash_rule("H001", "0".repeat(64), Severity::High));

        let verdict = check_path(&path, &hashes, &HashCache::default());
        assert!(matches!(verdict, HashVerdict::Unreadable));

        let event = RawEvent::new(1, 0, 0, 0, EventKind::ProcessSpawn);
        let mut classified = ClassifiedEvent::new(1, event);
        classified.score = 0.4;
        {
            let mut scorer = Scorer::new(&mut classified, &Config::default());
            apply(verdict, &Config::default(), &mut scorer);
        }

        assert_eq!(classified.score, 0.4);
        assert!(classified.tags.contains(ThreatTags::HASH_UNAVAILABLE));
        assert!(!classified.tags.contains(ThreatTags::UNRESOLVED));
        assert!(!classified.tags.contains(ThreatTags::KNOWN_THREAT));
        assert!(classified.matched_rules.is_empty());
    }

    #[test]
    fn file_over_the_cap_is_truncated_and_not_clean() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("oversized");
        std::fs::File::create(&path)
            .unwrap()
            .set_len(MAX_EXECUTABLE_HASH_BYTES + 1)
            .unwrap();
        let hashes = threats_with(hash_rule("H001", "0".repeat(64), Severity::High));
        let mut config = Config::default();
        config.weights.content_truncated = 0.23;

        let verdict = check_path(&path, &hashes, &HashCache::default());
        assert!(matches!(verdict, HashVerdict::TooLarge));
        let (score, tags, rules) = evaluate(verdict, &config);

        assert_eq!(score, 0.23);
        assert!(tags.contains(ThreatTags::CONTENT_TRUNCATED));
        assert!(!tags.contains(ThreatTags::KNOWN_THREAT));
        assert!(rules.is_empty());
    }

    #[test]
    fn cache_hit_when_the_file_is_unchanged() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("executable");
        std::fs::write(&path, b"unchanged image").unwrap();
        let cache = HashCache::default();

        let first = digest_of(&path, &cache);
        let second = digest_of(&path, &cache);

        assert_eq!(first, hex::encode(Sha256::digest(b"unchanged image")));
        assert_eq!(first, second);
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.hits(), 1);
    }

    #[test]
    fn cache_miss_after_the_file_changes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("executable");
        std::fs::write(&path, b"first image").unwrap();
        let cache = HashCache::default();

        let first = digest_of(&path, &cache);
        std::fs::write(&path, b"second, longer image").unwrap();
        let second = digest_of(&path, &cache);

        assert_ne!(first, second);
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.hits(), 0);
    }
}
