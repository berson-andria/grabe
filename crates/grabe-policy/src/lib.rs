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

/// The analyzer pins a critical L0 hit to the maximum score.
///
/// This mirrors `Scorer::critical_hit` in `grabe-analyzer`; it is not a routing
/// threshold (those come from `grabe-config`).
const CRITICAL_SCORE: f32 = 1.0;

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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecisionInfo {
    pub decision: Decision,
    /// Tags the logger should add to the logged record (for example
    /// `UNRESOLVED` after a sandbox detonation that did not prove dirty).
    pub extra_tags: ThreatTags,
}

impl DecisionInfo {
    fn plain(decision: Decision) -> Self {
        Self {
            decision,
            extra_tags: ThreatTags::empty(),
        }
    }

    fn unresolved(decision: Decision) -> Self {
        Self {
            decision,
            extra_tags: ThreatTags::UNRESOLVED,
        }
    }
}

/// The policy engine. Holds the shared configuration and runtime options.
#[derive(Debug, Clone)]
pub struct Policy {
    config: Arc<Config>,
    opts: PolicyOptions,
}

impl Policy {
    pub fn new(config: Arc<Config>, opts: PolicyOptions) -> Self {
        Self { config, opts }
    }

    /// Decide what to do with `event`. `verdict` is the result of a sandbox
    /// detonation, when one happened.
    ///
    /// A detonation path never returns [`Decision::Allow`].
    pub fn decide(&self, event: &ClassifiedEvent, verdict: Option<SandboxVerdict>) -> DecisionInfo {
        // A critical L0 hit is always an alert, never a detonation and never a
        // silent allow, regardless of the configured bands or lockdown mode.
        if is_critical_l0_hit(event) {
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

/// A critical L0 hit is a maximum-score event tagged `KNOWN_THREAT` with a
/// matched critical rule id.
fn is_critical_l0_hit(event: &ClassifiedEvent) -> bool {
    event.score >= CRITICAL_SCORE
        && event.tags.contains(ThreatTags::KNOWN_THREAT)
        && !event.matched_rules.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use grabe_events::{EventKind, RawEvent};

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
        let mut event = event(CRITICAL_SCORE, ThreatTags::KNOWN_THREAT);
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
}
