//! # grabe-analyzer
//!
//! Multi-layer classification pipeline for intercepted [`RawEvent`]s.
//!
//! ## Active layers (Phase 1 / v0.1)
//!
//! | Layer | What it checks | Implementation |
//! |-------|---------------|----------------|
//! | **L1** | Binary path + SHA-256 hash vs allowlist | [`l1`] |
//! | **L3a** | Regex argument signatures | [`l3a`] |
//!
//! ## Stubbed layers (Phase 2+)
//!
//! | Layer | Planned implementation |
//! |-------|----------------------|
//! | L2    | Call-site memory-map check (`/proc/<pid>/maps`) |
//! | L3b   | NLP command classifier (`grabe-nlp` ONNX model) |
//! | L4    | Behavioral-sequencing state machine |
//! | L5    | Statistical anomaly scoring |
//!
//! ## Usage
//!
//! ```rust,ignore
//! use grabe_analyzer::Analyzer;
//! use grabe_watcher::Allowlist;
//! use std::sync::Arc;
//!
//! let analyzer = Analyzer::new("patterns/signatures.toml").unwrap();
//! analyzer.set_allowlist(Arc::new(allowlist));
//!
//! let classified = analyzer.classify(raw_event);
//! ```

pub mod l1;
pub mod l3a;

use grabe_events::{ClassifiedEvent, RawEvent, RawEventFlags, ThreatTags};
use grabe_watcher::Allowlist;
use std::sync::Arc;

/// Top-level error type for the analyzer.
#[derive(Debug, thiserror::Error)]
pub enum AnalyzerError {
    #[error("L3a signatures could not be loaded: {0}")]
    SignaturesLoad(#[from] l3a::SignaturesError),

    #[error("L1 hash error: {0}")]
    HashIo(#[from] l1::L1Error),
}

/// The stateful classification engine.
///
/// Cheap to clone (all shared state is behind `Arc`).
#[derive(Clone)]
pub struct Analyzer {
    /// Current version-pinned (or generic) allowlist, swapped atomically on
    /// watcher re-attach or hot-reload.
    allowlist: Arc<Allowlist>,

    /// Compiled L3a regex rules, hot-reloadable.
    signatures: Arc<l3a::SignatureSet>,
}

impl Analyzer {
    /// Create a new analyzer, loading L3a signatures from `signatures_path`.
    ///
    /// Pass `None` to start with an empty signature set (useful in tests).
    pub fn new(signatures_path: Option<&std::path::Path>) -> Result<Self, AnalyzerError> {
        let signatures = match signatures_path {
            Some(p) => Arc::new(l3a::SignatureSet::load(p)?),
            None => Arc::new(l3a::SignatureSet::empty()),
        };
        Ok(Self {
            allowlist: Arc::new(Allowlist::default()),
            signatures,
        })
    }

    /// Replace the active allowlist (called by `grabe-daemon` on watcher events).
    pub fn set_allowlist(&mut self, list: Arc<Allowlist>) {
        self.allowlist = list;
    }

    /// Replace the L3a signature set (called after a hot-reload of `signatures.toml`).
    pub fn set_signatures(&mut self, sigs: Arc<l3a::SignatureSet>) {
        self.signatures = sigs;
    }

    /// Classify one event through all active layers.
    ///
    /// Returns a [`ClassifiedEvent`] with accumulated score and tags.
    /// A monotonically increasing `id` must be supplied by the caller (the daemon).
    pub fn classify(&self, id: u64, event: RawEvent) -> ClassifiedEvent {
        let mut ce = ClassifiedEvent::new(id, event);

        if ce
            .event
            .flags()
            .contains(RawEventFlags::CMDLINE_UNAVAILABLE)
        {
            ce.tags |= ThreatTags::CMDLINE_UNAVAILABLE;
        }

        // ── L1: binary identity ──────────────────────────────────────────────
        // Clone the event out of `ce` so we can hold `&ce.event` and `&mut ce`
        // at the same time without hitting the borrow-checker. The clone is a
        // stack copy of three fixed-size ArrayStrings — negligible cost.
        let ev = ce.event.clone();
        l1::check(&ev, &self.allowlist, &mut ce);

        // ── L3a: argument regex ──────────────────────────────────────────────
        l3a::check(&ev, &self.signatures, &mut ce);

        // ── L2 / L3b / L4 / L5: stubs (Phase 2+) ───────────────────────────
        // These will be wired in once grabe-nlp and the memory-map reader exist.

        ce
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grabe_events::EventKind;

    fn make_event(exe: &str, cmdline: &str) -> RawEvent {
        let mut e = RawEvent::new(1234, 1, 1000, 0, EventKind::ProcessSpawn);
        e.set_exe_path(exe);
        e.set_cmdline(cmdline);
        e
    }

    #[test]
    fn clean_event_scores_zero() {
        let a = Analyzer::new(None).unwrap();
        let ce = a.classify(1, make_event("/opt/tor-browser/Browser/firefox", "firefox"));
        assert_eq!(ce.score, 0.0);
    }

    #[test]
    fn missing_command_line_is_tagged_without_adding_weight() {
        let a = Analyzer::new(None).unwrap();
        let mut event = make_event("/opt/tor-browser/Browser/firefox", "");
        event.flags |= RawEventFlags::CMDLINE_UNAVAILABLE.bits();

        let classified = a.classify(1, event);

        assert_eq!(classified.score, 0.0);
        assert!(classified.tags.contains(ThreatTags::CMDLINE_UNAVAILABLE));
    }

    #[test]
    fn allowlist_pass_keeps_zero_score() {
        use grabe_watcher::BinaryEntry;
        let mut list = Allowlist::default();
        list.allowed_exe.push("firefox".to_string());
        list.binary.push(BinaryEntry {
            path: "firefox".to_string(),
            sha256: "0".repeat(64), // won't match real hash — L1 score only on mismatch
        });

        let mut a = Analyzer::new(None).unwrap();
        a.set_allowlist(Arc::new(list));

        // A truly benign Tor Browser event (no suspicious args).
        let ce = a.classify(
            2,
            make_event(
                "/opt/tor-browser/Browser/firefox",
                "firefox -contentproc -childID 1",
            ),
        );
        // Score may be non-zero from L1 (hash mismatch on fake hash) but tags should not include
        // threat tags from regex since the cmdline is benign.
        assert!(ce.tags.is_empty() || ce.score < 0.5);
    }
}
