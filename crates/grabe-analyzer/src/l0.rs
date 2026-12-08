//! L0 — known-threat hashes and structural process-spawn rules.
//!
//! Hashes are checked only for `ProcessSpawn`; the executable is opened on a
//! blocking thread. File-write rules and socket IOCs remain loaded but are
//! not evaluated: `RawEvent` does not yet carry a file-write target or socket
//! destination.

use crate::{
    scorer::Scorer,
    threats::{CompiledStructuralRule, EventKindFilter, Severity, ThreatSet},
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
    sync::{Arc, Mutex},
    time::SystemTime,
};

/// Executables larger than this are not read into the hash pipeline.
pub(crate) const MAX_EXECUTABLE_HASH_BYTES: u64 = 128 * 1024 * 1024;
const MAX_HASH_CACHE_ENTRIES: usize = 4096;

#[derive(Debug, Hash, PartialEq, Eq)]
struct HashCacheKey {
    path: PathBuf,
    modified: SystemTime,
    size: u64,
}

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

enum HashResult {
    Digest(String),
    TooLarge,
    Unreadable(io::Error),
}

/// Evaluate L0. Returns `true` when a critical hit requires event-level
/// short-circuiting.
pub(crate) async fn check(
    event: &RawEvent,
    threats: &ThreatSet,
    config: &Config,
    cache: Arc<HashCache>,
    scorer: &mut Scorer<'_>,
) -> Result<bool, tokio::task::JoinError> {
    if event.event_kind == EventKind::ProcessSpawn && !threats.hashes.is_empty() {
        let path = executable_path(event);
        let result = tokio::task::spawn_blocking(move || hash_executable(&path, &cache)).await?;
        match result {
            HashResult::Digest(digest) => {
                for rule in &threats.hashes {
                    if digest == rule.sha256 {
                        tracing::debug!(pid = event.pid, rule = %rule.id, "L0: executable hash matched");
                        if add_hit(
                            rule.severity,
                            config,
                            scorer,
                            &rule.id,
                            ThreatTags::empty(),
                            None,
                        ) {
                            return Ok(true);
                        }
                    }
                }
            }
            HashResult::TooLarge => {
                tracing::debug!(pid = event.pid, "L0: executable exceeds the hash size cap");
                scorer.add(
                    config.weights.content_truncated,
                    ThreatTags::CONTENT_TRUNCATED,
                    None,
                );
            }
            HashResult::Unreadable(error) => {
                tracing::warn!(pid = event.pid, %error, "L0: executable could not be hashed");
                scorer.add(0.0, ThreatTags::UNRESOLVED, None);
            }
        }
    }

    if event.event_kind != EventKind::ProcessSpawn {
        return Ok(false);
    }

    for compiled in threats.structural_with_regex() {
        if compiled.rule.kind != EventKindFilter::ProcessSpawn {
            continue;
        }
        if !compiled.rule.parent_exe.is_empty() && event.parent_exe.is_empty() {
            scorer.add(0.0, ThreatTags::PARENT_UNKNOWN, None);
            continue;
        }
        if !matches_process_spawn(compiled, event) {
            continue;
        }

        tracing::debug!(
            pid = event.pid,
            rule = %compiled.rule.id,
            score_delta = compiled.rule.weight,
            "L0: structural rule matched"
        );
        if add_hit(
            compiled.rule.severity,
            config,
            scorer,
            &compiled.rule.id,
            structural_tags(&compiled.rule.tags),
            Some(compiled.rule.weight),
        ) {
            return Ok(true);
        }
    }

    Ok(false)
}

fn add_hit(
    severity: Severity,
    config: &Config,
    scorer: &mut Scorer<'_>,
    rule_id: &str,
    extra_tags: ThreatTags,
    structural_weight: Option<f32>,
) -> bool {
    let tags = ThreatTags::KNOWN_THREAT | extra_tags;
    if severity == Severity::Critical {
        return scorer.critical_hit(tags, Some(rule_id));
    }

    let delta = structural_weight.unwrap_or(match severity {
        Severity::Critical => config.weights.critical,
        Severity::High => config.weights.high,
        Severity::Medium => config.weights.medium,
    });
    scorer.add(delta, tags, Some(rule_id));
    false
}

fn matches_process_spawn(rule: &CompiledStructuralRule, event: &RawEvent) -> bool {
    (rule.parent_exe.is_empty() || matches_any_path(&rule.parent_exe, event.parent_exe.as_str()))
        && (rule.exe.is_empty() || matches_any_path(&rule.exe, event.exe_path.as_str()))
}

fn matches_any_path(regexes: &[regex::Regex], value: &str) -> bool {
    regexes.iter().any(|regex| {
        regex.is_match(value)
            || regex.is_match(&value.replace('/', "\\"))
            || regex.is_match(&value.replace('\\', "/"))
    })
}

fn structural_tags(names: &[String]) -> ThreatTags {
    names.iter().fold(ThreatTags::empty(), |mut tags, name| {
        tags |= match name.as_str() {
            "REVERSE_SHELL" => ThreatTags::REVERSE_SHELL,
            "DATA_EXFIL" => ThreatTags::DATA_EXFIL,
            "DOWNLOAD_EXEC" => ThreatTags::DOWNLOAD_EXEC,
            "PERSISTENCE" => ThreatTags::PERSISTENCE,
            "RECON" => ThreatTags::RECON,
            "OBFUSCATED" => ThreatTags::OBFUSCATED,
            "PRIV_ESC" => ThreatTags::PRIV_ESC,
            "SANDBOX_EVASION" => ThreatTags::SANDBOX_EVASION,
            "KNOWN_THREAT" => ThreatTags::KNOWN_THREAT,
            _ => ThreatTags::empty(),
        };
        tags
    })
}

fn executable_path(event: &RawEvent) -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        PathBuf::from(format!("/proc/{}/exe", event.pid))
    }
    #[cfg(not(target_os = "linux"))]
    {
        PathBuf::from(event.exe_path.as_str())
    }
}

fn hash_executable(path: &Path, cache: &HashCache) -> HashResult {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) => return HashResult::Unreadable(error),
    };
    let metadata = match file.metadata() {
        Ok(metadata) => metadata,
        Err(error) => return HashResult::Unreadable(error),
    };
    if metadata.len() > MAX_EXECUTABLE_HASH_BYTES {
        return HashResult::TooLarge;
    }

    let key = metadata.modified().ok().map(|modified| HashCacheKey {
        path: path.to_path_buf(),
        modified,
        size: metadata.len(),
    });
    if let Some(key) = &key {
        match cache.get(key) {
            Ok(Some(digest)) => return HashResult::Digest(digest),
            Ok(None) => {}
            Err(error) => return HashResult::Unreadable(error),
        }
    }

    let mut contents = Vec::new();
    if let Err(error) = file
        .by_ref()
        .take(MAX_EXECUTABLE_HASH_BYTES + 1)
        .read_to_end(&mut contents)
    {
        return HashResult::Unreadable(error);
    }
    if contents.len() as u64 > MAX_EXECUTABLE_HASH_BYTES {
        return HashResult::TooLarge;
    }

    let digest = hex::encode(Sha256::digest(&contents));
    if let Some(key) = key
        && let Err(error) = cache.insert(key, digest.clone())
    {
        return HashResult::Unreadable(error);
    }
    HashResult::Digest(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn executable_hash_cache_reuses_path_mtime_size_entry() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("executable");
        fs::write(&path, b"binary").unwrap();
        let cache = HashCache::default();

        let first = match hash_executable(&path, &cache) {
            HashResult::Digest(digest) => digest,
            _ => panic!("expected successful hash"),
        };
        let second = match hash_executable(&path, &cache) {
            HashResult::Digest(digest) => digest,
            _ => panic!("expected cached hash"),
        };

        assert_eq!(first, hex::encode(Sha256::digest(b"binary")));
        assert_eq!(first, second);
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn executable_over_hash_cap_is_not_hashed() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("oversized");
        let file = File::create(&path).unwrap();
        file.set_len(MAX_EXECUTABLE_HASH_BYTES + 1).unwrap();

        assert!(matches!(
            hash_executable(&path, &HashCache::default()),
            HashResult::TooLarge
        ));
    }

    #[test]
    fn missing_executable_reports_unreadable() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("missing");

        assert!(matches!(
            hash_executable(&path, &HashCache::default()),
            HashResult::Unreadable(_)
        ));
    }
}
