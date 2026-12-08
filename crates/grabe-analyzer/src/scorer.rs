use arrayvec::ArrayString;
use grabe_config::{Combine, Config};
use grabe_events::{Band, ClassifiedEvent, ThreatTags, Thresholds, score_band_with_thresholds};

/// Accumulates raise-only score, tags, and matched rule identifiers.
pub struct Scorer<'a> {
    classified: &'a mut ClassifiedEvent,
    combine: Combine,
    thresholds: Thresholds,
}

impl<'a> Scorer<'a> {
    pub fn new(classified: &'a mut ClassifiedEvent, config: &Config) -> Self {
        Self {
            classified,
            combine: config.weights.combine,
            thresholds: Thresholds::from(&config.routing),
        }
    }

    /// Add evidence. Invalid negative and NaN deltas are ignored.
    pub fn add(&mut self, delta: f32, tags: ThreatTags, rule_id: Option<&str>) {
        if delta.is_nan() || delta < 0.0 {
            return;
        }

        let score = self.classified.score;
        self.classified.score = match self.combine {
            Combine::Sum => (score + delta).clamp(0.0, 1.0),
            Combine::NoisyOr => (1.0 - (1.0 - score) * (1.0 - delta.min(1.0))).clamp(0.0, 1.0),
        };
        self.classified.tags |= tags;
        if let Some(rule_id) = rule_id {
            self.append_rule_id(rule_id);
        }
    }

    /// Record a critical detection and signal the layer to stop processing.
    ///
    /// A critical hit always pins the score to 1.0 and adds both `KNOWN_THREAT`
    /// and `CRITICAL_HIT`; downstream policy uses the tag, not the score, to
    /// identify the event as critical.
    pub fn critical_hit(&mut self, tags: ThreatTags, rule_id: Option<&str>) -> bool {
        self.classified.score = 1.0;
        self.classified.tags |= tags | ThreatTags::KNOWN_THREAT | ThreatTags::CRITICAL_HIT;
        if let Some(rule_id) = rule_id {
            self.append_rule_id(rule_id);
        }
        true
    }

    /// Return the configured routing band for the current score.
    pub fn band(&self) -> Band {
        score_band_with_thresholds(
            self.classified.score,
            self.thresholds.allow_below,
            self.thresholds.detonate_up_to,
        )
    }

    fn append_rule_id(&mut self, rule_id: &str) {
        let mut stored_id = ArrayString::<32>::new();
        if stored_id.try_push_str(rule_id).is_err() {
            return;
        }
        let _ = self.classified.matched_rules.try_push(stored_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grabe_config::Config;
    use grabe_events::{EventKind, RawEvent};

    fn classified() -> ClassifiedEvent {
        ClassifiedEvent::new(1, RawEvent::new(1, 0, 0, 0, EventKind::ProcessSpawn))
    }

    fn config(combine: Combine) -> Config {
        let mut config = Config::default();
        config.weights.combine = combine;
        config
    }

    #[test]
    fn sum_scoring_is_monotonic() {
        let config = config(Combine::Sum);
        let mut classified = classified();
        let mut scorer = Scorer::new(&mut classified, &config);
        scorer.add(0.2, ThreatTags::RECON, None);
        let first = scorer.classified.score;
        scorer.add(0.3, ThreatTags::OBFUSCATED, None);
        assert!(scorer.classified.score >= first);
    }

    #[test]
    fn noisy_or_scoring_is_monotonic() {
        let config = config(Combine::NoisyOr);
        let mut classified = classified();
        let mut scorer = Scorer::new(&mut classified, &config);
        scorer.add(0.2, ThreatTags::RECON, None);
        let first = scorer.classified.score;
        scorer.add(0.3, ThreatTags::OBFUSCATED, None);
        assert!(scorer.classified.score >= first);
    }

    #[test]
    fn sum_scoring_clamps_to_one() {
        let config = config(Combine::Sum);
        let mut classified = classified();
        let mut scorer = Scorer::new(&mut classified, &config);
        scorer.add(0.6, ThreatTags::empty(), None);
        scorer.add(0.5, ThreatTags::empty(), None);
        assert_eq!(scorer.classified.score, 1.0);
    }

    #[test]
    fn negative_and_nan_deltas_are_ignored() {
        let config = config(Combine::Sum);
        let mut classified = classified();
        let mut scorer = Scorer::new(&mut classified, &config);
        scorer.add(0.4, ThreatTags::RECON, None);
        scorer.add(-0.2, ThreatTags::OBFUSCATED, Some("negative"));
        scorer.add(f32::NAN, ThreatTags::DATA_EXFIL, Some("nan"));
        assert_eq!(scorer.classified.score, 0.4);
        assert_eq!(scorer.classified.tags, ThreatTags::RECON);
        assert!(scorer.classified.matched_rules.is_empty());
    }

    #[test]
    fn configured_boundaries_use_the_event_band_function() {
        let config = Config::default();
        let mut classified = classified();
        let scorer = Scorer::new(&mut classified, &config);

        for (score, expected) in [
            (0.199, Band::Allow),
            (0.2, Band::Detonate),
            (0.8, Band::Detonate),
            (0.801, Band::Alert),
        ] {
            scorer.classified.score = score;
            assert_eq!(scorer.band(), expected);
        }
    }

    #[test]
    fn a_missing_layer_does_not_lower_the_score() {
        let config = Config::default();
        let mut classified = classified();
        {
            let mut scorer = Scorer::new(&mut classified, &config);
            scorer.add(0.4, ThreatTags::RECON, None);
        }
        let before_missing_layer = classified.score;
        let _missing_layer = Scorer::new(&mut classified, &config);
        assert_eq!(classified.score, before_missing_layer);
    }

    #[test]
    fn matched_rule_overflow_drops_extra_ids_without_panicking() {
        let config = Config::default();
        let mut classified = classified();
        let mut scorer = Scorer::new(&mut classified, &config);
        for index in 0..10 {
            scorer.add(0.0, ThreatTags::empty(), Some(&format!("rule_{index}")));
        }
        scorer.add(0.0, ThreatTags::empty(), Some(&"x".repeat(33)));
        assert_eq!(scorer.classified.matched_rules.len(), 8);
    }

    #[test]
    fn critical_hit_sets_maximum_score_and_signals_stop() {
        let config = Config::default();
        let mut classified = classified();
        let mut scorer = Scorer::new(&mut classified, &config);
        assert!(scorer.critical_hit(ThreatTags::KNOWN_THREAT, Some("known_hash")));
        assert_eq!(scorer.classified.score, 1.0);
        assert!(scorer.classified.tags.contains(ThreatTags::KNOWN_THREAT));
        assert_eq!(scorer.classified.matched_rules[0].as_str(), "known_hash");
    }

    #[test]
    fn critical_hit_always_adds_the_critical_hit_tag() {
        let config = Config::default();
        let mut classified = classified();
        let mut scorer = Scorer::new(&mut classified, &config);
        assert!(scorer.critical_hit(ThreatTags::empty(), Some("rule")));
        assert!(scorer.classified.tags.contains(ThreatTags::CRITICAL_HIT));
        assert!(scorer.classified.tags.contains(ThreatTags::KNOWN_THREAT));
    }
}
