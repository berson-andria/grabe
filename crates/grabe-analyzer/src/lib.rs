//! Multi-layer classification pipeline for intercepted [`RawEvent`]s.
//!
//! Scoring is raise-only: active layers add evidence and do not subtract scores
//! or treat an event as known-good.

pub mod l0;
pub mod l0_hash;
pub mod l0_structural;
pub mod l1;
pub mod l3a;
pub mod scorer;
pub mod threats;

use grabe_config::Config;
use grabe_events::{ClassifiedEvent, EventKind, RawEvent, RawEventFlags, ThreatTags};
use std::{
    path::PathBuf,
    sync::{Arc, RwLock},
};

/// Context supplied by the process-monitoring integration.
#[derive(Debug, Clone, Default)]
pub struct AnalyzerContext {
    pub bundle_dir: Option<PathBuf>,
}

/// Optional analyzer signals that may touch the local filesystem.
#[derive(Debug, Clone, Copy)]
pub struct AnalyzerOptions {
    pub filesystem_signals: bool,
}

impl Default for AnalyzerOptions {
    fn default() -> Self {
        Self {
            filesystem_signals: true,
        }
    }
}

/// The stateful classification engine.
#[derive(Clone)]
pub struct Analyzer {
    config: Arc<Config>,
    ctx: Arc<RwLock<AnalyzerContext>>,
    threats: Arc<threats::ThreatSet>,
    hash_cache: Arc<l0_hash::HashCache>,
    options: AnalyzerOptions,
}

/// Errors raised while evaluating an event.
#[derive(Debug, thiserror::Error)]
pub enum AnalyzerError {
    #[error("the executable hashing task failed: {0}")]
    HashTask(#[from] tokio::task::JoinError),
}

impl Analyzer {
    /// Create an analyzer with the supplied configuration and process context.
    pub fn new(
        config: Arc<Config>,
        ctx: AnalyzerContext,
        threats: Arc<threats::ThreatSet>,
    ) -> Self {
        Self::with_options(config, ctx, threats, AnalyzerOptions::default())
    }

    /// Create an analyzer with explicit filesystem signal settings.
    pub fn with_options(
        config: Arc<Config>,
        ctx: AnalyzerContext,
        threats: Arc<threats::ThreatSet>,
        options: AnalyzerOptions,
    ) -> Self {
        Self {
            config,
            ctx: Arc::new(RwLock::new(ctx)),
            threats,
            hash_cache: Arc::new(l0_hash::HashCache::default()),
            options,
        }
    }

    /// Replace the process context after the watcher attaches or detaches.
    ///
    /// The context is shared by all clones of this analyzer, so a daemon can
    /// keep a clone for classification while updating it from the watcher loop.
    pub fn set_context(&self, ctx: AnalyzerContext) {
        let mut current = self
            .ctx
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *current = ctx;
    }

    /// Replace the active threat rules after loading or hot-reloading them.
    pub fn set_threats(&mut self, threats: Arc<threats::ThreatSet>) {
        self.threats = threats;
    }

    /// Classify one event and return its accumulated score and tags.
    pub async fn classify(
        &self,
        id: u64,
        event: RawEvent,
    ) -> Result<ClassifiedEvent, AnalyzerError> {
        let mut classified = ClassifiedEvent::new(id, event);

        match classified.event.event_kind {
            EventKind::EventLoss { .. } | EventKind::HookHeartbeat => return Ok(classified),
            EventKind::ProcessSpawn => {}
            EventKind::FileWrite | EventKind::SocketConnect => {}
        }

        let event = classified.event.clone();
        {
            let mut scorer = scorer::Scorer::new(&mut classified, &self.config);
            let mut critical = if self.options.filesystem_signals {
                l0::check(
                    &event,
                    Arc::clone(&self.threats),
                    &self.config,
                    Arc::clone(&self.hash_cache),
                    &mut scorer,
                )
                .await
                .map_err(AnalyzerError::from)?
            } else {
                false
            };
            if !critical && event.event_kind == EventKind::ProcessSpawn {
                critical = l0_structural::check(&event, &self.threats, &mut scorer);
            }
            if !critical && event.event_kind == EventKind::ProcessSpawn {
                if event.flags().contains(RawEventFlags::CMDLINE_UNAVAILABLE) {
                    scorer.add(0.0, ThreatTags::CMDLINE_UNAVAILABLE, None);
                }
                let ctx = self
                    .ctx
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                l1::check_with_filesystem(
                    &event,
                    &self.config,
                    &ctx,
                    &mut scorer,
                    self.options.filesystem_signals,
                );
                l3a::check(&event, &self.threats, &mut scorer);
            }
        }
        Ok(classified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grabe_events::EventKind;
    use sha2::Digest;
    use std::path::Path;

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

    #[tokio::test]
    async fn clean_event_scores_zero() {
        let bundle = tempfile::tempdir().unwrap();
        let exe = bundle.path().join("not-created.exe");
        let classified = analyzer(Some(bundle.path().to_path_buf()))
            .classify(1, make_event(&exe.to_string_lossy(), "firefox"))
            .await
            .unwrap();
        assert_eq!(classified.score, 0.0);
    }

    #[tokio::test]
    async fn missing_command_line_is_tagged_without_adding_weight() {
        let bundle = tempfile::tempdir().unwrap();
        let exe = bundle.path().join("not-created.exe");
        let mut event = make_event(&exe.to_string_lossy(), "");
        event.flags |= RawEventFlags::CMDLINE_UNAVAILABLE.bits();

        let classified = analyzer(Some(bundle.path().to_path_buf()))
            .classify(1, event)
            .await
            .unwrap();

        assert_eq!(classified.score, 0.0);
        assert!(classified.tags.contains(ThreatTags::CMDLINE_UNAVAILABLE));
    }

    #[tokio::test]
    async fn set_context_changes_l1_outside_bundle_signal() {
        let bundle = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let exe = outside.path().join("not-created.exe");
        let analyzer = analyzer(None);
        let event = || make_event(&exe.to_string_lossy(), "payload");

        let before = analyzer.classify(1, event()).await.unwrap();
        assert_eq!(before.score, 0.0);

        analyzer.set_context(AnalyzerContext {
            bundle_dir: Some(bundle.path().to_path_buf()),
        });
        let after = analyzer.classify(2, event()).await.unwrap();

        assert_eq!(after.score, Config::default().weights.l1_exe_outside_bundle);
    }

    #[tokio::test]
    async fn process_spawn_l3a_match_accumulates_and_records_rule_id() {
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

        let classified = analyzer
            .classify(
                1,
                make_event(&bundle.path().join("child.exe").to_string_lossy(), "bash"),
            )
            .await
            .unwrap();

        assert_eq!(classified.score, 0.25);
        assert!(classified.tags.contains(ThreatTags::REVERSE_SHELL));
        assert_eq!(classified.matched_rules[0].as_str(), "P001");
    }

    #[tokio::test]
    async fn meta_events_are_returned_without_layer_scoring_or_tags() {
        for kind in [EventKind::EventLoss { count: 3 }, EventKind::HookHeartbeat] {
            let mut event = RawEvent::new(1, 0, 0, 0, kind);
            event.set_exe_path("outside.exe");
            event.flags |= RawEventFlags::CMDLINE_UNAVAILABLE.bits();

            let classified = analyzer(Some(PathBuf::from("bundle")))
                .classify(1, event)
                .await
                .unwrap();

            assert_eq!(classified.score, 0.0);
            assert!(classified.tags.is_empty());
        }
    }

    #[tokio::test]
    async fn file_and_socket_events_do_not_run_process_layers() {
        for kind in [EventKind::FileWrite, EventKind::SocketConnect] {
            let mut event = RawEvent::new(1, 0, 0, 0, kind);
            event.set_exe_path("outside.exe");

            let classified = analyzer(Some(PathBuf::from("bundle")))
                .classify(1, event)
                .await
                .unwrap();

            assert_eq!(classified.score, 0.0);
            assert!(classified.tags.is_empty());
        }
    }

    fn l0_test_threats() -> threats::ThreatSet {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(
            directory.path().join("iocs.toml"),
            "[[ioc]]\nid='I001'\nkind='ip'\nvalue='203.0.113.7'\nseverity='high'\n",
        )
        .unwrap();
        std::fs::write(
            directory.path().join("structural.toml"),
            include_str!("../../../threats/structural.toml"),
        )
        .unwrap();
        threats::ThreatSet::load_dir(directory.path()).unwrap().0
    }

    fn structural_rule_weight(threats: &threats::ThreatSet, id: &str) -> f32 {
        threats
            .structural
            .iter()
            .find(|rule| rule.id == id)
            .unwrap()
            .weight
    }

    fn process_event(parent_exe: &str, exe: &str) -> RawEvent {
        let mut event = RawEvent::new(1234, 1, 1000, 0, EventKind::ProcessSpawn);
        event.set_parent_exe(parent_exe);
        event.set_exe_path(exe);
        event
    }

    fn hash_fixture(path: &Path, _file_bytes: &[u8]) -> (RawEvent, Vec<u8>) {
        #[cfg(target_os = "linux")]
        {
            let pid = std::process::id();
            let executable = PathBuf::from(format!("/proc/{pid}/exe"));
            let bytes = std::fs::read(executable).unwrap();
            let mut event = process_event("", &path.to_string_lossy());
            event.pid = pid;
            (event, bytes)
        }
        #[cfg(not(target_os = "linux"))]
        {
            std::fs::write(path, _file_bytes).unwrap();
            (
                process_event("", &path.to_string_lossy()),
                _file_bytes.to_vec(),
            )
        }
    }

    #[tokio::test]
    async fn s001_matches_known_browser_parent_and_shell_child() {
        let threats = Arc::new(l0_test_threats());
        let expected_score = structural_rule_weight(&threats, "S001");
        let analyzer = Analyzer::new(
            Arc::new(Config::default()),
            AnalyzerContext::default(),
            threats,
        );

        let classified = analyzer
            .classify(
                1,
                process_event(r"C:\Browser\firefox.exe", r"C:\Windows\System32\cmd.exe"),
            )
            .await
            .unwrap();

        assert!(classified.tags.contains(ThreatTags::KNOWN_THREAT));
        assert!(
            classified
                .matched_rules
                .iter()
                .any(|id| id.as_str() == "S001")
        );
        assert_eq!(classified.score, expected_score);
    }

    #[tokio::test]
    async fn s001_does_not_match_unrelated_parent_or_child() {
        let threats = Arc::new(l0_test_threats());
        let analyzer = Analyzer::new(
            Arc::new(Config::default()),
            AnalyzerContext::default(),
            threats,
        );

        let child_miss = analyzer
            .classify(
                1,
                process_event(r"C:\Browser\firefox.exe", r"C:\Windows\notepad.exe"),
            )
            .await
            .unwrap();
        let parent_miss = analyzer
            .classify(
                2,
                process_event(r"C:\Browser\chrome.exe", r"C:\Windows\System32\cmd.exe"),
            )
            .await
            .unwrap();

        for classified in [child_miss, parent_miss] {
            assert!(!classified.tags.contains(ThreatTags::KNOWN_THREAT));
            assert!(classified.matched_rules.is_empty());
            assert_eq!(classified.score, 0.0);
        }
    }

    #[tokio::test]
    async fn s002_matches_temp_executable_and_rejects_normal_location() {
        let threats = Arc::new(l0_test_threats());
        let analyzer = Analyzer::new(
            Arc::new(Config::default()),
            AnalyzerContext::default(),
            threats,
        );

        let positive = analyzer
            .classify(
                1,
                process_event("", r"C:\Users\user\AppData\Local\Temp\payload.exe"),
            )
            .await
            .unwrap();
        let negative = analyzer
            .classify(2, process_event("", r"C:\Program Files\payload.exe"))
            .await
            .unwrap();

        assert!(
            positive
                .matched_rules
                .iter()
                .any(|id| id.as_str() == "S002")
        );
        assert!(
            !negative
                .matched_rules
                .iter()
                .any(|id| id.as_str() == "S002")
        );
        assert_eq!(positive.score, 0.5);
        assert_eq!(negative.score, 0.0);
    }

    #[tokio::test]
    async fn s001_with_empty_parent_is_not_matched_and_marks_parent_unknown() {
        let threats = Arc::new(l0_test_threats());
        let analyzer = Analyzer::new(
            Arc::new(Config::default()),
            AnalyzerContext::default(),
            threats,
        );

        let classified = analyzer
            .classify(1, process_event("", r"C:\Windows\System32\cmd.exe"))
            .await
            .unwrap();

        assert!(classified.tags.contains(ThreatTags::PARENT_UNKNOWN));
        assert!(!classified.tags.contains(ThreatTags::KNOWN_THREAT));
        assert!(
            !classified
                .matched_rules
                .iter()
                .any(|id| id.as_str() == "S001")
        );
        assert_eq!(classified.score, 0.0);
    }

    #[tokio::test]
    async fn s001_with_known_parent_matches_forward_slash_paths() {
        let threats = Arc::new(l0_test_threats());
        let analyzer = Analyzer::new(
            Arc::new(Config::default()),
            AnalyzerContext::default(),
            threats,
        );

        let classified = analyzer
            .classify(1, process_event("/Browser/firefox.exe", "/usr/bin/bash"))
            .await
            .unwrap();

        assert!(
            classified
                .matched_rules
                .iter()
                .any(|id| id.as_str() == "S001")
        );
    }

    #[tokio::test]
    async fn critical_l0_hit_short_circuits_later_matching_layers() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(
                directory.path().join("structural.toml"),
                "[[rule]]\nid='S-critical'\nkind='process_spawn'\nexe=['cmd']\nweight=0.2\nseverity='critical'\ntags=['KNOWN_THREAT']\n",
            )
            .unwrap();
        std::fs::write(
            directory.path().join("patterns.toml"),
            "[[pattern]]\nid='P-later'\ncategory='reverse_shell'\nweight=0.4\nregex='cmd'\n",
        )
        .unwrap();
        let threats = threats::ThreatSet::load_dir(directory.path()).unwrap().0;
        let mut config = Config::default();
        config.weights.l1_recent_exe = 0.0;
        let analyzer = Analyzer::new(
            Arc::new(config),
            AnalyzerContext::default(),
            Arc::new(threats),
        );

        let classified = analyzer
            .classify(1, process_event("", "cmd"))
            .await
            .unwrap();

        assert_eq!(classified.score, 1.0);
        assert_eq!(classified.matched_rules.len(), 1);
        assert_eq!(classified.matched_rules[0].as_str(), "S-critical");
        assert!(!classified.tags.contains(ThreatTags::REVERSE_SHELL));
    }

    #[tokio::test]
    async fn structural_weight_accumulates_and_clamps_through_scorer() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(
                directory.path().join("structural.toml"),
                "[[rule]]\nid='S-high'\nkind='process_spawn'\nexe=['payload']\nweight=0.7\nseverity='high'\ntags=['PERSISTENCE']\n[[rule]]\nid='S-medium'\nkind='process_spawn'\nexe=['payload']\nweight=0.6\nseverity='medium'\n",
            )
            .unwrap();
        let threats = threats::ThreatSet::load_dir(directory.path()).unwrap().0;
        let mut config = Config::default();
        config.weights.high = 0.01;
        config.weights.medium = 0.02;
        let analyzer = Analyzer::new(
            Arc::new(config),
            AnalyzerContext::default(),
            Arc::new(threats),
        );

        let classified = analyzer
            .classify(1, process_event("", "payload"))
            .await
            .unwrap();

        assert_eq!(classified.score, 1.0);
        assert!(classified.tags.contains(ThreatTags::PERSISTENCE));
        assert!(classified.tags.contains(ThreatTags::KNOWN_THREAT));
        assert_eq!(classified.matched_rules.len(), 2);
    }

    #[tokio::test]
    async fn hash_severity_uses_configured_weight_and_cache() {
        let directory = tempfile::tempdir().unwrap();
        let exe = directory.path().join("image");
        let (event, bytes) = hash_fixture(&exe, b"known image");
        let digest = hex::encode(sha2::Sha256::digest(&bytes));
        std::fs::write(
            directory.path().join("hashes.toml"),
            format!("[[hash]]\nid='H001'\nsha256='{digest}'\nseverity='high'\n"),
        )
        .unwrap();
        let threats = threats::ThreatSet::load_dir(directory.path()).unwrap().0;
        let mut config = Config::default();
        config.weights.high = 0.37;
        config.weights.l1_recent_exe = 0.0;
        let analyzer = Analyzer::new(
            Arc::new(config),
            AnalyzerContext::default(),
            Arc::new(threats),
        );
        let first = analyzer.classify(1, event.clone()).await.unwrap();
        let second = analyzer.classify(2, event).await.unwrap();

        assert_eq!(first.score, 0.37);
        assert_eq!(second.score, 0.37);
        assert!(first.tags.contains(ThreatTags::KNOWN_THREAT));
        assert!(first.matched_rules.iter().any(|id| id.as_str() == "H001"));
        assert_eq!(analyzer.hash_cache.len(), 1);
        assert_eq!(analyzer.hash_cache.hits(), 1);
    }

    #[tokio::test]
    async fn hash_rule_rejects_a_different_executable_digest() {
        let directory = tempfile::tempdir().unwrap();
        let exe = directory.path().join("different-image");
        let (event, _) = hash_fixture(&exe, b"not the known image");
        std::fs::write(
            directory.path().join("hashes.toml"),
            format!(
                "[[hash]]\nid='H001'\nsha256='{}'\nseverity='high'\n",
                hex::encode(sha2::Sha256::digest(b"known image"))
            ),
        )
        .unwrap();
        let threats = threats::ThreatSet::load_dir(directory.path()).unwrap().0;
        let mut config = Config::default();
        config.weights.l1_recent_exe = 0.0;
        let analyzer = Analyzer::new(
            Arc::new(config),
            AnalyzerContext::default(),
            Arc::new(threats),
        );

        let classified = analyzer.classify(1, event).await.unwrap();

        assert!(!classified.tags.contains(ThreatTags::KNOWN_THREAT));
        assert!(
            !classified
                .matched_rules
                .iter()
                .any(|id| id.as_str() == "H001")
        );
    }

    #[test]
    fn s003_shipped_path_matchers_have_positive_and_negative_fixtures() {
        let threats = l0_test_threats();
        let rule = threats
            .structural_with_regex()
            .find(|compiled| compiled.rule.id == "S003")
            .unwrap();

        assert!(
            rule.path
                .iter()
                .any(|regex| regex.is_match(r"C:\etc\cron.d\job"))
        );
        assert!(
            !rule
                .path
                .iter()
                .any(|regex| regex.is_match(r"C:\Users\user\Documents\notes.txt"))
        );
    }

    #[tokio::test]
    #[cfg(not(target_os = "linux"))]
    async fn file_over_hash_cap_adds_configured_truncation_signal() {
        let directory = tempfile::tempdir().unwrap();
        let exe = directory.path().join("oversized");
        std::fs::File::create(&exe)
            .unwrap()
            .set_len(l0_hash::MAX_EXECUTABLE_HASH_BYTES + 1)
            .unwrap();
        std::fs::write(
            directory.path().join("hashes.toml"),
            format!(
                "[[hash]]\nid='H001'\nsha256='{}'\nseverity='high'\n",
                "0".repeat(64)
            ),
        )
        .unwrap();
        let threats = threats::ThreatSet::load_dir(directory.path()).unwrap().0;
        let mut config = Config::default();
        config.weights.l1_recent_exe = 0.0;
        let analyzer = Analyzer::new(
            Arc::new(config),
            AnalyzerContext::default(),
            Arc::new(threats),
        );

        let classified = analyzer
            .classify(1, process_event("", &exe.to_string_lossy()))
            .await
            .unwrap();

        assert!(classified.tags.contains(ThreatTags::CONTENT_TRUNCATED));
        assert_eq!(
            classified.score,
            Config::default().weights.content_truncated
        );
        assert!(!classified.tags.contains(ThreatTags::KNOWN_THREAT));
    }

    #[tokio::test]
    async fn unreadable_hash_target_adds_hash_unavailable_without_weight() {
        let directory = tempfile::tempdir().unwrap();
        let exe = directory.path().join("missing-image");
        std::fs::write(
            directory.path().join("hashes.toml"),
            format!(
                "[[hash]]\nid='H001'\nsha256='{}'\nseverity='high'\n",
                "0".repeat(64)
            ),
        )
        .unwrap();
        let threats = threats::ThreatSet::load_dir(directory.path()).unwrap().0;
        let analyzer = Analyzer::new(
            Arc::new(Config::default()),
            AnalyzerContext::default(),
            Arc::new(threats),
        );

        let event = process_event("", &exe.to_string_lossy());
        #[cfg(target_os = "linux")]
        let event = RawEvent {
            pid: u32::MAX,
            ..event
        };
        let classified = analyzer.classify(1, event).await.unwrap();

        assert!(classified.tags.contains(ThreatTags::HASH_UNAVAILABLE));
        assert!(!classified.tags.contains(ThreatTags::UNRESOLVED));
        assert_eq!(classified.score, 0.0);
        assert!(classified.matched_rules.is_empty());
    }

    #[tokio::test]
    async fn filesystem_signals_disabled_skips_hash_and_recent_file_but_keeps_lexical_bundle_check()
    {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(
            directory.path().join("hashes.toml"),
            format!(
                "[[hash]]\nid='H001'\nsha256='{}'\nseverity='high'\n",
                "0".repeat(64)
            ),
        )
        .unwrap();
        let threats = Arc::new(threats::ThreatSet::load_dir(directory.path()).unwrap().0);
        let missing = directory.path().join("missing.exe");
        let disabled = Analyzer::with_options(
            Arc::new(Config::default()),
            AnalyzerContext {
                bundle_dir: Some(directory.path().to_path_buf()),
            },
            Arc::clone(&threats),
            AnalyzerOptions {
                filesystem_signals: false,
            },
        );
        let result = disabled
            .classify(1, process_event("", &missing.to_string_lossy()))
            .await
            .unwrap();
        assert!(!result.tags.contains(ThreatTags::HASH_UNAVAILABLE));
        assert_eq!(result.score, 0.0);

        let outside = tempfile::NamedTempFile::new().unwrap();
        let mut outside_event = process_event("", &outside.path().to_string_lossy());
        outside_event.set_exe_path(&outside.path().to_string_lossy());
        let result = disabled.classify(2, outside_event).await.unwrap();
        assert_eq!(
            result.score,
            Config::default().weights.l1_exe_outside_bundle
        );

        let enabled = Analyzer::with_options(
            Arc::new(Config::default()),
            AnalyzerContext::default(),
            threats,
            AnalyzerOptions {
                filesystem_signals: true,
            },
        );
        let result = enabled
            .classify(3, process_event("", &missing.to_string_lossy()))
            .await
            .unwrap();
        assert!(result.tags.contains(ThreatTags::HASH_UNAVAILABLE));
    }

    #[tokio::test]
    async fn deferred_file_write_rule_is_not_evaluated() {
        let threats = Arc::new(l0_test_threats());
        let analyzer = Analyzer::new(
            Arc::new(Config::default()),
            AnalyzerContext::default(),
            threats,
        );
        let mut event = RawEvent::new(1234, 1, 1000, 0, EventKind::FileWrite);
        event.set_exe_path(r"C:\Browser\firefox.exe");

        let classified = analyzer.classify(1, event).await.unwrap();

        assert_eq!(classified.score, 0.0);
        assert!(classified.tags.is_empty());
        assert!(classified.matched_rules.is_empty());
    }

    #[tokio::test]
    async fn deferred_socket_rule_is_not_evaluated() {
        let threats = Arc::new(l0_test_threats());
        let analyzer = Analyzer::new(
            Arc::new(Config::default()),
            AnalyzerContext::default(),
            threats,
        );
        let mut event = RawEvent::new(1234, 1, 1000, 0, EventKind::SocketConnect);
        event.set_cmdline("203.0.113.7");

        let classified = analyzer.classify(1, event).await.unwrap();

        assert_eq!(classified.score, 0.0);
        assert!(classified.tags.is_empty());
        assert!(classified.matched_rules.is_empty());
    }

    #[tokio::test]
    async fn hostile_path_and_cmdline_are_treated_as_data() {
        let threats = Arc::new(l0_test_threats());
        let analyzer = Analyzer::new(
            Arc::new(Config::default()),
            AnalyzerContext::default(),
            threats,
        );
        let mut event = process_event("", r"..\..\$(whoami)\[payload];C:\Windows\System32\cmd.exe");
        event.set_cmdline("echo $(calc); | whoami");

        let classified = analyzer.classify(1, event).await.unwrap();

        assert_eq!(classified.score, 0.0);
        assert!(classified.matched_rules.is_empty());
    }

    #[tokio::test]
    async fn no_l0_match_adds_nothing_and_never_lowers_score() {
        let threats = Arc::new(l0_test_threats());
        let event = process_event(r"C:\Other\parent.exe", r"C:\Program Files\safe.exe");
        let config = Config::default();
        let mut classified = ClassifiedEvent::new(1, event.clone());
        classified.score = 0.4;
        let before_tags = classified.tags;
        let before_rules = classified.matched_rules.clone();
        {
            let mut scorer = scorer::Scorer::new(&mut classified, &config);
            assert!(
                !l0::check(
                    &event,
                    Arc::clone(&threats),
                    &config,
                    Arc::new(l0_hash::HashCache::default()),
                    &mut scorer,
                )
                .await
                .unwrap()
            );
        }

        assert_eq!(classified.score, 0.4);
        assert_eq!(classified.tags, before_tags);
        assert_eq!(classified.matched_rules, before_rules);
    }
}
