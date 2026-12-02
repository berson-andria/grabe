//! Multi-layer classification pipeline for intercepted [`RawEvent`]s.
//!
//! Scoring is raise-only: active layers add evidence and do not subtract scores
//! or treat an event as known-good.

pub mod l1;
pub mod l3a;
pub mod scorer;
pub mod threats;

use grabe_config::Config;
use grabe_events::{ClassifiedEvent, EventKind, RawEvent, RawEventFlags, ThreatTags};
use std::path::PathBuf;
use std::sync::Arc;

/// Context supplied by the process-monitoring integration.
#[derive(Debug, Clone, Default)]
pub struct AnalyzerContext {
    pub bundle_dir: Option<PathBuf>,
}

/// The stateful classification engine.
#[derive(Clone)]
pub struct Analyzer {
    config: Arc<Config>,
    ctx: AnalyzerContext,
    threats: Arc<threats::ThreatSet>,
}

impl Analyzer {
    /// Create an analyzer with the supplied configuration and process context.
    pub fn new(
        config: Arc<Config>,
        ctx: AnalyzerContext,
        threats: Arc<threats::ThreatSet>,
    ) -> Self {
        Self {
            config,
            ctx,
            threats,
        }
    }

    /// Replace the active threat rules after loading or hot-reloading them.
    pub fn set_threats(&mut self, threats: Arc<threats::ThreatSet>) {
        self.threats = threats;
    }

    /// Classify one event and return its accumulated score and tags.
    pub fn classify(&self, id: u64, event: RawEvent) -> ClassifiedEvent {
        let mut classified = ClassifiedEvent::new(id, event);

        match classified.event.event_kind {
            EventKind::EventLoss { .. } | EventKind::HookHeartbeat => return classified,
            EventKind::ProcessSpawn => {}
            EventKind::FileWrite | EventKind::SocketConnect => return classified,
        }

        let event = classified.event.clone();
        {
            let mut scorer = scorer::Scorer::new(&mut classified, &self.config);
            if event.flags().contains(RawEventFlags::CMDLINE_UNAVAILABLE) {
                scorer.add(0.0, ThreatTags::CMDLINE_UNAVAILABLE, None);
            }
            l1::check(&event, &self.config, &self.ctx, &mut scorer);
            l3a::check(&event, &self.threats, &mut scorer);
        }
        classified
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grabe_events::EventKind;

    fn analyzer(bundle_dir: Option<PathBuf>) -> Analyzer {
        Analyzer::new(
            Arc::new(Config::default()),
            AnalyzerContext { bundle_dir },
            Arc::new(threats::ThreatSet::default()),
        )
    }

    fn make_event(exe: &str, cmdline: &str) -> RawEvent {
        let mut event = RawEvent::new(1234, 1, 1000, 0, EventKind::ProcessSpawn);
        event.set_exe_path(exe);
        event.set_cmdline(cmdline);
        event
    }

    #[test]
    fn clean_event_scores_zero() {
        let bundle = tempfile::tempdir().unwrap();
        let exe = bundle.path().join("not-created.exe");
        let classified = analyzer(Some(bundle.path().to_path_buf()))
            .classify(1, make_event(&exe.to_string_lossy(), "firefox"));
        assert_eq!(classified.score, 0.0);
    }

    #[test]
    fn missing_command_line_is_tagged_without_adding_weight() {
        let bundle = tempfile::tempdir().unwrap();
        let exe = bundle.path().join("not-created.exe");
        let mut event = make_event(&exe.to_string_lossy(), "");
        event.flags |= RawEventFlags::CMDLINE_UNAVAILABLE.bits();

        let classified = analyzer(Some(bundle.path().to_path_buf())).classify(1, event);

        assert_eq!(classified.score, 0.0);
        assert!(classified.tags.contains(ThreatTags::CMDLINE_UNAVAILABLE));
    }

    #[test]
    fn process_spawn_l3a_match_accumulates_and_records_rule_id() {
        let bundle = tempfile::tempdir().unwrap();
        let signatures_path = bundle.path().join("patterns.toml");
        std::fs::write(
            &signatures_path,
            "[[pattern]]\nid = 'P001'\ncategory = 'reverse_shell'\nweight = 0.25\nregex = 'bash'\n",
        )
        .unwrap();
        let threats = threats::ThreatSet::load_dir(bundle.path()).unwrap().0;
        let analyzer = Analyzer::new(
            Arc::new(Config::default()),
            AnalyzerContext {
                bundle_dir: Some(bundle.path().to_path_buf()),
            },
            Arc::new(threats),
        );

        let classified = analyzer.classify(
            1,
            make_event(&bundle.path().join("child.exe").to_string_lossy(), "bash"),
        );

        assert_eq!(classified.score, 0.25);
        assert!(classified.tags.contains(ThreatTags::REVERSE_SHELL));
        assert_eq!(classified.matched_rules[0].as_str(), "P001");
    }

    #[test]
    fn meta_events_are_returned_without_layer_scoring_or_tags() {
        for kind in [EventKind::EventLoss { count: 3 }, EventKind::HookHeartbeat] {
            let mut event = RawEvent::new(1, 0, 0, 0, kind);
            event.set_exe_path("outside.exe");
            event.flags |= RawEventFlags::CMDLINE_UNAVAILABLE.bits();

            let classified = analyzer(Some(PathBuf::from("bundle"))).classify(1, event);

            assert_eq!(classified.score, 0.0);
            assert!(classified.tags.is_empty());
        }
    }

    #[test]
    fn file_and_socket_events_do_not_run_process_layers() {
        for kind in [EventKind::FileWrite, EventKind::SocketConnect] {
            let mut event = RawEvent::new(1, 0, 0, 0, kind);
            event.set_exe_path("outside.exe");

            let classified = analyzer(Some(PathBuf::from("bundle"))).classify(1, event);

            assert_eq!(classified.score, 0.0);
            assert!(classified.tags.is_empty());
        }
    }
}
