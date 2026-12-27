//! Policy engine: turns a classified event (plus an optional sandbox verdict)
//! into a final [`Decision`].
//!
//! `Allow` means "no evidence of badness was found", never "trusted". Routing
//! bands are computed only by [`grabe_events::score_band_with_thresholds`] using
//! the thresholds from `grabe-config`; this crate hard-codes no thresholds or
//! weights.

use std::sync::Arc;

use grabe_config::Config;
use grabe_events::{
    AlertLevel, Band, ClassifiedEvent, Decision, SandboxVerdict, ThreatTags, Thresholds,
    score_band_with_thresholds,
};

mod suppressions;
pub use suppressions::{
    DEFAULT_SUPPRESSION_DAYS, MAX_SUPPRESSION_DAYS, Suppression, SuppressionError,
    SuppressionLoadReport, SuppressionReloadEvent, SuppressionReloadRejected, SuppressionSet,
    SuppressionWatcher, cmdline_sha256,
};

/// Runtime switches that influence policy without changing the configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PolicyOptions {
    /// Whether gray-zone events may be sent to the sandbox.
    pub sandbox_enabled: bool,
    /// Whether an alert-band (or lockdown gray-zone) decision may actively block.
    pub block_mode: bool,
    /// Stricter routing: the alert threshold drops to
    /// `routing.lockdown_alert_above` and the gray zone becomes a block when
    /// `block_mode` is enabled.
    pub lockdown: bool,
}

/// A policy decision plus any tags the logger must record on top of the
/// event's own tags. The input event is never mutated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionInfo {
    pub decision: Decision,
    /// Tags the logger should add to the logged record (for example
    /// `UNRESOLVED` after a sandbox detonation that did not prove dirty).
    pub extra_tags: ThreatTags,
    /// The suppression id that turned this decision into `Allow`, if any.
    pub suppressed_by: Option<String>,
}

impl DecisionInfo {
    fn plain(decision: Decision) -> Self {
        Self {
            decision,
            extra_tags: ThreatTags::empty(),
            suppressed_by: None,
        }
    }

    fn unresolved(decision: Decision) -> Self {
        Self {
            decision,
            extra_tags: ThreatTags::UNRESOLVED,
            suppressed_by: None,
        }
    }
}

/// The policy engine. Holds the shared configuration and runtime options.
#[derive(Debug, Clone)]
pub struct Policy {
    config: Arc<Config>,
    opts: PolicyOptions,
    suppressions: Option<Arc<SuppressionSet>>,
}

impl Policy {
    pub fn new(config: Arc<Config>, opts: PolicyOptions) -> Self {
        Self {
            config,
            opts,
            suppressions: None,
        }
    }

    /// Attach a set of exact suppressions. Call again (or build a new policy)
    /// when a watcher publishes a new set.
    pub fn with_suppressions(mut self, suppressions: Arc<SuppressionSet>) -> Self {
        self.suppressions = Some(suppressions);
        self
    }

    /// Replace the active suppression set without rebuilding the policy.
    pub fn set_suppressions(&mut self, suppressions: Arc<SuppressionSet>) {
        self.suppressions = Some(suppressions);
    }

    /// Decide what to do with `event`. `verdict` is the result of a sandbox
    /// detonation, when one happened.
    ///
    /// A detonation path never returns [`Decision::Allow`] unless a valid
    /// suppression matched. A critical L0 hit or an event tagged
    /// `SANDBOX_EVASION` is never suppressed.
    pub fn decide(&self, event: &ClassifiedEvent, verdict: Option<SandboxVerdict>) -> DecisionInfo {
        let info = self.decide_unsuppressed(event, verdict);
        self.apply_suppressions(event, info)
    }

    fn decide_unsuppressed(
        &self,
        event: &ClassifiedEvent,
        verdict: Option<SandboxVerdict>,
    ) -> DecisionInfo {
        // A critical L0 hit is always an alert, never a detonation and never a
        // silent allow, regardless of the configured bands or lockdown mode.
        if is_critical_hit(event) {
            return DecisionInfo::plain(Decision::Alert(AlertLevel::High));
        }

        let thresholds = self.thresholds();
        let band = score_band_with_thresholds(
            event.score,
            thresholds.allow_below,
            thresholds.detonate_up_to,
        );

        match band {
            Band::Allow => DecisionInfo::plain(Decision::Allow),
            Band::Alert => self.alert_band_decision(),
            Band::Detonate => self.detonate_band_decision(verdict),
        }
    }

    fn apply_suppressions(&self, event: &ClassifiedEvent, info: DecisionInfo) -> DecisionInfo {
        // A suppression records an override; an event the engine already allows
        // is not reported as suppressed.
        if info.decision == Decision::Allow {
            return info;
        }
        // These events must never become Allow, even with an exact match.
        if is_critical_hit(event) || event.tags.contains(ThreatTags::SANDBOX_EVASION) {
            return info;
        }
        let Some(suppressions) = &self.suppressions else {
            return info;
        };
        match suppressions.find_for_event(event) {
            Some(id) => DecisionInfo {
                decision: Decision::Allow,
                extra_tags: info.extra_tags,
                suppressed_by: Some(id.to_owned()),
            },
            None => info,
        }
    }

    /// Routing thresholds for the current mode. In lockdown the alert threshold
    /// drops to `routing.lockdown_alert_above`, shrinking the gray zone.
    fn thresholds(&self) -> Thresholds {
        if self.opts.lockdown {
            Thresholds {
                allow_below: self.config.routing.allow_below,
                detonate_up_to: self.config.routing.lockdown_alert_above,
            }
        } else {
            Thresholds::from(&self.config.routing)
        }
    }

    fn alert_band_decision(&self) -> DecisionInfo {
        if self.opts.block_mode {
            DecisionInfo::plain(Decision::Block)
        } else {
            DecisionInfo::plain(Decision::Alert(AlertLevel::High))
        }
    }

    fn detonate_band_decision(&self, verdict: Option<SandboxVerdict>) -> DecisionInfo {
        // In lockdown the gray zone is blocked outright, but only when active
        // blocking is enabled; otherwise the normal detonation path applies.
        if self.opts.lockdown && self.opts.block_mode {
            return DecisionInfo::plain(Decision::Block);
        }

        match verdict {
            Some(SandboxVerdict::Dirty) => DecisionInfo::plain(Decision::Alert(AlertLevel::High)),
            Some(SandboxVerdict::Clean | SandboxVerdict::Timeout | SandboxVerdict::Error) => {
                DecisionInfo::unresolved(Decision::Alert(AlertLevel::Low))
            }
            None if self.opts.sandbox_enabled => DecisionInfo::plain(Decision::Detonate),
            None => DecisionInfo::unresolved(Decision::Alert(AlertLevel::Low)),
        }
    }
}

/// A critical L0 hit is signalled by the analyzer's `CRITICAL_HIT` tag.
///
/// The score is deliberately not consulted: summing non-critical evidence can
/// reach 1.0 without ever being a critical hit.
fn is_critical_hit(event: &ClassifiedEvent) -> bool {
    event.tags.contains(ThreatTags::CRITICAL_HIT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeDelta, Utc};
    use grabe_events::{CMDLINE_CAP, EXE_PATH_CAP, EventKind, RawEvent};

    fn options(sandbox_enabled: bool, block_mode: bool, lockdown: bool) -> PolicyOptions {
        PolicyOptions {
            sandbox_enabled,
            block_mode,
            lockdown,
        }
    }

    fn policy(opts: PolicyOptions) -> Policy {
        Policy::new(Arc::new(Config::default()), opts)
    }

    fn enable_all() -> PolicyOptions {
        options(true, false, false)
    }

    fn event(score: f32, tags: ThreatTags) -> ClassifiedEvent {
        let mut event = ClassifiedEvent::new(1, RawEvent::new(1, 0, 0, 0, EventKind::ProcessSpawn));
        event.score = score;
        event.tags = tags;
        event
    }

    fn critical_event() -> ClassifiedEvent {
        let mut event = event(1.0, ThreatTags::KNOWN_THREAT | ThreatTags::CRITICAL_HIT);
        event.matched_rules.push(Default::default());
        event.matched_rules[0].push_str("known_hash_critical");
        event
    }

    fn decide(policy: &Policy, score: f32) -> DecisionInfo {
        policy.decide(&event(score, ThreatTags::empty()), None)
    }

    #[test]
    fn allow_band_is_allow_not_trusted() {
        assert_eq!(
            decide(&policy(enable_all()), 0.1),
            DecisionInfo::plain(Decision::Allow)
        );
    }

    #[test]
    fn detonate_band_without_a_verdict_detonates() {
        assert_eq!(
            decide(&policy(enable_all()), 0.5),
            DecisionInfo::plain(Decision::Detonate)
        );
    }

    #[test]
    fn alert_band_alerts_high() {
        assert_eq!(
            decide(&policy(enable_all()), 0.9),
            DecisionInfo::plain(Decision::Alert(AlertLevel::High))
        );
    }

    #[test]
    fn configured_band_boundaries() {
        let policy = policy(enable_all());
        for (score, expected) in [
            (0.199, Decision::Allow),
            (0.2, Decision::Detonate),
            (0.8, Decision::Detonate),
            (0.801, Decision::Alert(AlertLevel::High)),
        ] {
            assert_eq!(decide(&policy, score).decision, expected, "score {score}");
        }
    }

    #[test]
    fn dirty_verdict_alerts_high() {
        let info = policy(enable_all()).decide(
            &event(0.5, ThreatTags::empty()),
            Some(SandboxVerdict::Dirty),
        );
        assert_eq!(info, DecisionInfo::plain(Decision::Alert(AlertLevel::High)));
    }

    #[test]
    fn non_dirty_verdicts_alert_low_and_are_unresolved() {
        for verdict in [
            SandboxVerdict::Clean,
            SandboxVerdict::Timeout,
            SandboxVerdict::Error,
        ] {
            let info = policy(enable_all()).decide(&event(0.5, ThreatTags::empty()), Some(verdict));
            assert_eq!(
                info,
                DecisionInfo::unresolved(Decision::Alert(AlertLevel::Low)),
                "verdict {verdict:?}"
            );
            assert!(info.extra_tags.contains(ThreatTags::UNRESOLVED));
            assert_ne!(info.decision, Decision::Allow);
        }
    }

    #[test]
    fn critical_hit_never_detonates() {
        let critical = critical_event();
        for sandbox_enabled in [false, true] {
            for block_mode in [false, true] {
                for lockdown in [false, true] {
                    let info = policy(options(sandbox_enabled, block_mode, lockdown))
                        .decide(&critical, None);
                    assert_eq!(info.decision, Decision::Alert(AlertLevel::High));
                    assert_ne!(info.decision, Decision::Detonate);
                }
            }
        }
    }

    #[test]
    fn full_score_from_non_critical_hits_is_not_critical() {
        // Reaching 1.0 by summing non-critical evidence must not be mistaken
        // for a critical L0 hit.
        let summed = event(1.0, ThreatTags::KNOWN_THREAT);
        assert!(!summed.tags.contains(ThreatTags::CRITICAL_HIT));

        let block_mode = policy(options(false, true, false));
        assert_eq!(block_mode.decide(&summed, None).decision, Decision::Block);
        assert_eq!(
            block_mode.decide(&critical_event(), None).decision,
            Decision::Alert(AlertLevel::High)
        );
    }

    #[test]
    fn detonation_path_never_allows() {
        let verdicts = [
            None,
            Some(SandboxVerdict::Dirty),
            Some(SandboxVerdict::Clean),
            Some(SandboxVerdict::Timeout),
            Some(SandboxVerdict::Error),
        ];
        for sandbox_enabled in [false, true] {
            for block_mode in [false, true] {
                for lockdown in [false, true] {
                    let policy = policy(options(sandbox_enabled, block_mode, lockdown));
                    for verdict in verdicts {
                        let info = policy.decide(&event(0.5, ThreatTags::empty()), verdict);
                        assert_ne!(info.decision, Decision::Allow, "verdict {verdict:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn sandbox_disabled_in_gray_zone_alerts_low_as_unresolved() {
        let info =
            policy(options(false, false, false)).decide(&event(0.5, ThreatTags::empty()), None);
        assert_eq!(
            info,
            DecisionInfo::unresolved(Decision::Alert(AlertLevel::Low))
        );
        assert_ne!(info.decision, Decision::Allow);
    }

    #[test]
    fn lockdown_moves_the_alert_threshold() {
        let lockdown = policy(options(true, false, true));

        // 0.5 is still the detonate band with the default lockdown threshold.
        assert_eq!(decide(&lockdown, 0.5).decision, Decision::Detonate);
        // Above the lockdown alert threshold it is an alert, not a detonation.
        assert_eq!(
            decide(&lockdown, 0.501).decision,
            Decision::Alert(AlertLevel::High)
        );
        // Below allow_below it stays an allow.
        assert_eq!(decide(&lockdown, 0.199).decision, Decision::Allow);
    }

    #[test]
    fn lockdown_turns_the_detonate_band_into_block_with_block_mode() {
        let lockdown = policy(options(true, true, true));
        assert_eq!(decide(&lockdown, 0.5).decision, Decision::Block);
        assert_eq!(decide(&lockdown, 0.2).decision, Decision::Block);
        assert_eq!(decide(&lockdown, 0.501).decision, Decision::Block);
        assert_eq!(decide(&lockdown, 0.199).decision, Decision::Allow);
    }

    #[test]
    fn lockdown_without_block_mode_still_detonates() {
        let lockdown = policy(options(true, false, true));
        assert_eq!(decide(&lockdown, 0.5).decision, Decision::Detonate);
    }

    #[test]
    fn block_mode_off_never_blocks() {
        let verdicts = [
            None,
            Some(SandboxVerdict::Dirty),
            Some(SandboxVerdict::Clean),
            Some(SandboxVerdict::Timeout),
            Some(SandboxVerdict::Error),
        ];
        for sandbox_enabled in [false, true] {
            for lockdown in [false, true] {
                let policy = policy(options(sandbox_enabled, false, lockdown));
                for score in [0.0, 0.199, 0.2, 0.5, 0.8, 0.801, 1.0] {
                    for verdict in verdicts {
                        let info = policy.decide(&event(score, ThreatTags::empty()), verdict);
                        assert_ne!(
                            info.decision,
                            Decision::Block,
                            "score {score}, verdict {verdict:?}, sandbox {sandbox_enabled}, lockdown {lockdown}"
                        );
                    }
                }
                let info = policy.decide(&critical_event(), None);
                assert_ne!(info.decision, Decision::Block);
            }
        }
    }

    #[test]
    fn alert_band_blocks_with_block_mode() {
        let info =
            policy(options(true, true, false)).decide(&event(0.9, ThreatTags::empty()), None);
        assert_eq!(info.decision, Decision::Block);
    }

    #[test]
    fn decide_does_not_mutate_the_event() {
        let event = critical_event();
        let before = event.clone();
        let _ = policy(enable_all()).decide(&event, Some(SandboxVerdict::Dirty));
        assert_eq!(event, before);
    }

    #[test]
    fn unresolved_tag_is_only_extra_information() {
        let info = policy(enable_all()).decide(
            &event(0.5, ThreatTags::empty()),
            Some(SandboxVerdict::Clean),
        );
        assert_eq!(info.extra_tags, ThreatTags::UNRESOLVED);
    }

    fn identifiable(mut event: ClassifiedEvent) -> ClassifiedEvent {
        event.event.set_exe_path("/opt/example/helper");
        event.event.set_parent_exe("/opt/example/main");
        event.event.set_cmdline("/opt/example/helper --run");
        event
    }

    fn suppression_event() -> ClassifiedEvent {
        identifiable(event(0.9, ThreatTags::empty()))
    }

    fn long_field_event(field: &str, bytes: usize) -> ClassifiedEvent {
        let mut event = identifiable(event(0.9, ThreatTags::empty()));
        match field {
            "cmdline" => event.event.set_cmdline(&"c".repeat(bytes)),
            "exe_path" => event.event.set_exe_path(&"e".repeat(bytes)),
            "parent_exe" => event.event.set_parent_exe(&"p".repeat(bytes)),
            other => panic!("unknown field {other}"),
        }
        event
    }

    #[test]
    fn fields_at_capacity_are_never_suppressed() {
        for (field, capacity) in [
            ("cmdline", CMDLINE_CAP),
            ("exe_path", EXE_PATH_CAP),
            ("parent_exe", EXE_PATH_CAP),
        ] {
            let full = long_field_event(field, capacity);
            let full_score = full.score;
            let suppression = Suppression::for_event("U001", &full, Utc::now()).unwrap();
            let info = policy(enable_all())
                .with_suppressions(Arc::new(SuppressionSet::from_entries(vec![suppression])))
                .decide(&full, None);

            assert_ne!(
                info.decision,
                Decision::Allow,
                "{field} at capacity must not be suppressed"
            );
            assert_eq!(info.suppressed_by, None, "{field}");
            assert_eq!(full.score, full_score, "{field} score must be unchanged");

            let below = long_field_event(field, capacity - 1);
            let suppression = Suppression::for_event("U002", &below, Utc::now()).unwrap();
            let info = policy(enable_all())
                .with_suppressions(Arc::new(SuppressionSet::from_entries(vec![suppression])))
                .decide(&below, None);

            assert_eq!(
                info.decision,
                Decision::Allow,
                "{field} below capacity should be suppressed"
            );
            assert_eq!(info.suppressed_by.as_deref(), Some("U002"), "{field}");
        }
    }

    #[test]
    fn a_truncation_marker_prevents_matching_even_below_capacity() {
        // A multi-byte character straddling the capacity makes `fill` cut at
        // 4095 bytes while still flagging the command line as truncated.
        let mut event = identifiable(event(0.9, ThreatTags::empty()));
        event
            .event
            .set_cmdline(&format!("{}€", "c".repeat(CMDLINE_CAP - 1)));
        assert!(event.event.cmdline.len() < CMDLINE_CAP);
        assert!(
            event
                .event
                .flags()
                .contains(grabe_events::RawEventFlags::CMDLINE_TRUNCATED)
        );

        let suppression = Suppression::for_event("U001", &event, Utc::now()).unwrap();
        let info = policy(enable_all())
            .with_suppressions(Arc::new(SuppressionSet::from_entries(vec![suppression])))
            .decide(&event, None);

        assert_ne!(info.decision, Decision::Allow);
        assert_eq!(info.suppressed_by, None);
    }

    #[test]
    fn unavailable_or_unknown_match_fields_never_suppress() {
        let base = suppression_event();
        let suppression = Suppression::for_event("U001", &base, Utc::now()).unwrap();
        let set = Arc::new(SuppressionSet::from_entries(vec![suppression]));
        let mut unavailable_cmdline = base.clone();
        unavailable_cmdline.event.flags |= grabe_events::RawEventFlags::CMDLINE_UNAVAILABLE.bits();
        let mut tagged_cmdline = base.clone();
        tagged_cmdline.tags |= ThreatTags::CMDLINE_UNAVAILABLE;
        let mut empty_cmdline = base.clone();
        empty_cmdline.event.set_cmdline("");
        let mut empty_parent = base.clone();
        empty_parent.event.set_parent_exe("");
        let mut unknown_parent = base.clone();
        unknown_parent.tags |= ThreatTags::PARENT_UNKNOWN;

        for (name, candidate) in [
            ("unavailable cmdline flag", unavailable_cmdline),
            ("unavailable cmdline tag", tagged_cmdline),
            ("empty cmdline", empty_cmdline),
            ("empty parent", empty_parent),
            ("unknown parent tag", unknown_parent),
        ] {
            let score = candidate.score;
            let info = policy(enable_all())
                .with_suppressions(Arc::clone(&set))
                .decide(&candidate, None);
            assert_ne!(info.decision, Decision::Allow, "{name}");
            assert_eq!(info.suppressed_by, None, "{name}");
            assert_eq!(candidate.score, score, "{name}");
        }
    }

    #[test]
    fn exact_suppression_changes_only_the_decision() {
        let event = suppression_event();
        let score = event.score;
        let suppression = Suppression::for_event("U001", &event, Utc::now()).unwrap();
        let policy = policy(enable_all())
            .with_suppressions(Arc::new(SuppressionSet::from_entries(vec![suppression])));

        let info = policy.decide(&event, None);

        assert_eq!(info.decision, Decision::Allow);
        assert_eq!(info.suppressed_by.as_deref(), Some("U001"));
        assert_eq!(event.score, score);
    }

    #[test]
    fn suppression_requires_all_three_fields_to_match_exactly() {
        let event = suppression_event();
        let suppression = Suppression::for_event("U001", &event, Utc::now()).unwrap();
        let set = Arc::new(SuppressionSet::from_entries(vec![suppression]));

        let mut wrong_exe = event.clone();
        wrong_exe.event.set_exe_path("/opt/example/other");
        let mut wrong_hash = event.clone();
        wrong_hash.event.set_cmdline("/opt/example/helper --other");
        let mut wrong_parent = event.clone();
        wrong_parent
            .event
            .set_parent_exe("/opt/example/other-parent");

        for (field, mismatched) in [
            ("exe_path", wrong_exe),
            ("cmdline_sha256", wrong_hash),
            ("parent_exe", wrong_parent),
        ] {
            let info = policy(enable_all())
                .with_suppressions(Arc::clone(&set))
                .decide(&mismatched, None);
            assert_ne!(info.decision, Decision::Allow, "{field}");
            assert_eq!(info.suppressed_by, None, "{field}");
        }
    }

    #[test]
    fn expired_suppression_is_pruned_and_never_applied() {
        let event = suppression_event();
        let now = Utc::now();
        let mut suppression =
            Suppression::for_event("U001", &event, now - TimeDelta::try_days(2).unwrap()).unwrap();
        suppression.expires = now - TimeDelta::try_days(1).unwrap();
        let toml = SuppressionSet::from_entries(vec![suppression])
            .to_toml()
            .unwrap();
        let (set, report) = SuppressionSet::parse_at(&toml, now).unwrap();

        assert!(set.is_empty());
        assert_eq!(report.expired_pruned, 1);
        let info = policy(enable_all())
            .with_suppressions(Arc::new(set))
            .decide(&event, None);
        assert_ne!(info.decision, Decision::Allow);
        assert_eq!(info.suppressed_by, None);
    }

    #[test]
    fn critical_l0_hit_is_never_suppressed() {
        let event = identifiable(critical_event());
        let suppression = Suppression::for_event("U001", &event, Utc::now()).unwrap();
        let info = policy(enable_all())
            .with_suppressions(Arc::new(SuppressionSet::from_entries(vec![suppression])))
            .decide(&event, None);

        assert_eq!(info.decision, Decision::Alert(AlertLevel::High));
        assert_eq!(info.suppressed_by, None);
    }

    #[test]
    fn sandbox_evasion_is_never_suppressed() {
        let event = identifiable(event(0.9, ThreatTags::SANDBOX_EVASION));
        let suppression = Suppression::for_event("U001", &event, Utc::now()).unwrap();
        let info = policy(enable_all())
            .with_suppressions(Arc::new(SuppressionSet::from_entries(vec![suppression])))
            .decide(&event, None);

        assert_eq!(info.decision, Decision::Alert(AlertLevel::High));
        assert_eq!(info.suppressed_by, None);
    }
}
