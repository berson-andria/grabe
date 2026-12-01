//! # L1 — Binary Identity Check
//!
//! Compares the SHA-256 hash of the spawned executable against the version-pinned
//! allowlist supplied by `grabe-watcher`.
//!
//! ## Scoring logic
//!
//! | Situation | Score delta | Tags |
//! |-----------|------------|------|
//! | Exe path matches an allowlist entry **and** hash matches | 0.0 (benign — no bump) | — |
//! | Exe path matches an allowlist entry **but** hash differs | +0.90 | `INJECTED_CODE` |
//! | Exe path is not in the allowlist at all | 0.0 (not L1's job — handled by policy) | — |
//! | Allowlist has no `[[binary]]` entries (generic list) | 0.0 (skip hash check) | — |
//! | File cannot be read for hashing | +0.15 | — (logged as warning) |
//!
//! ## Why only flag hash *mismatches*, not absences?
//!
//! The generic allowlist has no `[[binary]]` entries (hashes differ per version).
//! Flagging every unlisted binary would cause constant false-positives under the
//! generic list. The Policy Engine handles unlisted-but-unexpected binaries via its
//! `allowed_exe` logic.
//!
//! ## Why `INJECTED_CODE` on hash mismatch?
//!
//! An attacker who renames a malicious binary to `firefox` or `tor` to pass the name
//! check is exactly what this layer is designed to catch. The hash not matching a known
//! Tor binary at that path is strong evidence of impersonation.

use grabe_events::{ClassifiedEvent, ThreatTag, ThreatTags};
use grabe_watcher::{Allowlist, BinaryEntry};
use sha2::{Digest, Sha256};
use std::io;
use std::path::Path;

/// L1-specific error type.
#[derive(Debug, thiserror::Error)]
pub enum L1Error {
    #[error("could not read executable for hashing ({path}): {source}")]
    ReadExe {
        path: String,
        #[source]
        source: io::Error,
    },
}

/// Hash the file at `path` with SHA-256 and return the lowercase hex digest.
fn sha256_file(path: &Path) -> Result<String, L1Error> {
    let bytes = std::fs::read(path).map_err(|e| L1Error::ReadExe {
        path: path.display().to_string(),
        source: e,
    })?;
    let digest = Sha256::digest(&bytes);
    Ok(hex::encode(digest))
}

/// Find the allowlist entry whose `path` basename matches the exe basename,
/// or whose `path` matches the exe path exactly (absolute path in allowlist).
fn find_entry<'a>(exe: &Path, entries: &'a [BinaryEntry]) -> Option<&'a BinaryEntry> {
    let exe_name = exe.file_name()?.to_string_lossy();
    entries.iter().find(|e| {
        let ep = Path::new(&e.path);
        // Exact path match first; then basename-only match.
        ep == exe || ep.file_name().map_or(false, |n| n.to_string_lossy() == exe_name)
    })
}

/// Run the L1 check and mutate `ce` in place.
///
/// Does nothing if the allowlist has no `[[binary]]` entries (generic allowlist).
pub fn check(event: &grabe_events::RawEvent, allowlist: &Allowlist, ce: &mut ClassifiedEvent) {
    if allowlist.binary.is_empty() {
        // Generic allowlist — no hashes to compare against.
        return;
    }

    let exe = Path::new(event.exe_path.as_str());
    let Some(entry) = find_entry(exe, &allowlist.binary) else {
        // Binary is not in the allowlist → not L1's concern.
        return;
    };

    // We have a matching entry — verify the hash.
    match sha256_file(exe) {
        Ok(actual) => {
            if actual.to_ascii_lowercase() != entry.sha256.to_ascii_lowercase() {
                tracing::warn!(
                    pid = event.pid,
                    exe  = %exe.display(),
                    expected = %entry.sha256,
                    actual   = %actual,
                    "L1: hash mismatch — possible binary impersonation"
                );
                ce.bump(0.90, ThreatTag::InjectedCode.flag());
            } else {
                tracing::debug!(pid = event.pid, exe = %exe.display(), "L1: hash OK");
            }
        }
        Err(e) => {
            // Could not read the file (permissions, race condition after exec).
            // Assign a low suspicion score — not conclusive, but worth logging.
            tracing::warn!("L1: {e}");
            ce.bump(0.15, ThreatTags::empty());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grabe_events::{EventKind, RawEvent};
    use grabe_watcher::BinaryEntry;

    fn make_event(exe: &str) -> RawEvent {
        let mut e = RawEvent::new(1, 0, 0, 0, EventKind::ProcessSpawn);
        e.set_exe_path(exe);
        e
    }

    fn allowlist_with_entry(path: &str, sha256: &str) -> Allowlist {
        let mut a = Allowlist::default();
        a.binary.push(BinaryEntry { path: path.to_string(), sha256: sha256.to_string() });
        a
    }

    #[test]
    fn no_entries_does_nothing() {
        let list = Allowlist::default(); // empty binary vec
        let ev = make_event("/opt/tor-browser/Browser/firefox");
        let mut ce = ClassifiedEvent::new(1, ev.clone());
        check(&ev, &list, &mut ce);
        assert_eq!(ce.score, 0.0);
    }

    #[test]
    fn unrecognized_exe_is_skipped() {
        // Entry for "tor" but event exe is "firefox" — L1 stays silent.
        let list = allowlist_with_entry("tor", "a".repeat(64).as_str());
        let ev = make_event("/opt/tor-browser/Browser/firefox");
        let mut ce = ClassifiedEvent::new(1, ev.clone());
        check(&ev, &list, &mut ce);
        assert_eq!(ce.score, 0.0);
    }

    #[test]
    fn hash_mismatch_bumps_score_and_sets_tag() {
        // Write a real temp file, then give the allowlist a *wrong* hash.
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), b"fake binary content").unwrap();

        let correct_hash = hex::encode(Sha256::digest(b"fake binary content"));
        let wrong_hash = "00".repeat(32); // 64 hex chars, guaranteed wrong

        let list = allowlist_with_entry(
            tmp.path().file_name().unwrap().to_str().unwrap(),
            &wrong_hash,
        );

        let ev = make_event(tmp.path().to_str().unwrap());
        let mut ce = ClassifiedEvent::new(1, ev.clone());
        check(&ev, &list, &mut ce);

        assert!(ce.score >= 0.90, "expected high score, got {}", ce.score);
        assert!(ce.tags.contains(ThreatTags::INJECTED_CODE));
        let _ = correct_hash; // silence unused warning
    }

    #[test]
    fn correct_hash_keeps_zero_score() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), b"real firefox binary").unwrap();
        let hash = hex::encode(Sha256::digest(b"real firefox binary"));

        let list = allowlist_with_entry(
            tmp.path().file_name().unwrap().to_str().unwrap(),
            &hash,
        );

        let ev = make_event(tmp.path().to_str().unwrap());
        let mut ce = ClassifiedEvent::new(1, ev.clone());
        check(&ev, &list, &mut ce);

        assert_eq!(ce.score, 0.0);
        assert!(ce.tags.is_empty());
    }
}

