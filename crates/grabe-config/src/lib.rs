use std::fs;
use std::path::{Path, PathBuf};

use grabe_events::Thresholds;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub routing: RoutingConfig,
    #[serde(default)]
    pub weights: WeightsConfig,
    #[serde(default)]
    pub correlator: CorrelatorConfig,
    #[serde(default)]
    pub sandbox: SandboxConfig,
    #[serde(default)]
    pub logger: LoggerConfig,
    #[serde(default)]
    pub daemon: DaemonConfig,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let contents = fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let config: Self = toml::from_str(&contents).map_err(|source| ConfigError::Parse {
            path: path.to_path_buf(),
            source,
        })?;
        config.validate()?;
        Ok(config)
    }

    pub fn check(path: &Path) -> Result<(), ConfigError> {
        Self::load(path).map(|_| ())
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_threshold("routing.allow_below", self.routing.allow_below)?;
        validate_threshold("routing.detonate_up_to", self.routing.detonate_up_to)?;
        if self.routing.allow_below >= self.routing.detonate_up_to {
            return Err(ConfigError::Validation(
                "routing.allow_below must be less than routing.detonate_up_to".to_owned(),
            ));
        }
        validate_threshold(
            "routing.lockdown_alert_above",
            self.routing.lockdown_alert_above,
        )?;
        if self.routing.lockdown_alert_above > self.routing.detonate_up_to {
            return Err(ConfigError::Validation(
                "routing.lockdown_alert_above must not exceed routing.detonate_up_to".to_owned(),
            ));
        }

        for (name, weight) in [
            ("critical", self.weights.critical),
            ("high", self.weights.high),
            ("medium", self.weights.medium),
            ("l1_exe_outside_bundle", self.weights.l1_exe_outside_bundle),
            ("l1_recent_exe", self.weights.l1_recent_exe),
            ("l2_bad_origin", self.weights.l2_bad_origin),
            ("l3b_nlp", self.weights.l3b_nlp),
            ("sandbox_timeout", self.weights.sandbox_timeout),
            ("event_loss", self.weights.event_loss),
            ("content_truncated", self.weights.content_truncated),
        ] {
            if weight.is_nan() || !(0.0..=1.0).contains(&weight) {
                return Err(ConfigError::Validation(format!(
                    "weights.{name} must be in 0.0..=1.0 and not NaN"
                )));
            }
        }

        if self.correlator.windows_secs.is_empty()
            || self.correlator.windows_secs.contains(&0)
            || self
                .correlator
                .windows_secs
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
        {
            return Err(ConfigError::Validation(
                "correlator.windows_secs must be non-empty, positive, and strictly ascending"
                    .to_owned(),
            ));
        }
        if self.correlator.max_events_per_tree == 0 {
            return Err(ConfigError::Validation(
                "correlator.max_events_per_tree must be greater than zero".to_owned(),
            ));
        }
        if self.sandbox.timeout_ms == 0 {
            return Err(ConfigError::Validation(
                "sandbox.timeout_ms must be greater than zero".to_owned(),
            ));
        }
        if self.sandbox.max_detonations_per_min == 0 {
            return Err(ConfigError::Validation(
                "sandbox.max_detonations_per_min must be greater than zero".to_owned(),
            ));
        }
        if self.logger.rotate_hours == 0
            || self.logger.rotate_mb == 0
            || self.logger.retention_days == 0
        {
            return Err(ConfigError::Validation(
                "logger.rotate_hours, logger.rotate_mb, and logger.retention_days must be greater than zero"
                    .to_owned(),
            ));
        }
        if self.daemon.drop_burst_per_min == 0
            || self.daemon.heartbeat_timeout_secs == 0
            || self.daemon.memory_ring_events == 0
        {
            return Err(ConfigError::Validation(
                "daemon.drop_burst_per_min, daemon.heartbeat_timeout_secs, and daemon.memory_ring_events must be greater than zero".to_owned(),
            ));
        }
        Ok(())
    }
}

fn validate_threshold(name: &str, value: f32) -> Result<(), ConfigError> {
    if !(0.0..=1.0).contains(&value) {
        return Err(ConfigError::Validation(format!(
            "{name} must be in 0.0..=1.0"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RoutingConfig {
    pub allow_below: f32,
    pub detonate_up_to: f32,
    pub lockdown_alert_above: f32,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            allow_below: 0.2,
            detonate_up_to: 0.8,
            lockdown_alert_above: 0.5,
        }
    }
}

impl From<&RoutingConfig> for Thresholds {
    fn from(routing: &RoutingConfig) -> Self {
        Self {
            allow_below: routing.allow_below,
            detonate_up_to: routing.detonate_up_to,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WeightsConfig {
    pub critical: f32,
    pub high: f32,
    pub medium: f32,
    pub l1_exe_outside_bundle: f32,
    pub l1_recent_exe: f32,
    pub l2_bad_origin: f32,
    pub l3b_nlp: f32,
    pub sandbox_timeout: f32,
    pub event_loss: f32,
    pub content_truncated: f32,
    pub combine: Combine,
}

impl Default for WeightsConfig {
    fn default() -> Self {
        Self {
            critical: 1.0,
            high: 0.8,
            medium: 0.5,
            // Keep this identical to config/config.toml; shipped_config_matches_defaults enforces it.
            l1_exe_outside_bundle: 0.15,
            l1_recent_exe: 0.2,
            l2_bad_origin: 0.8,
            l3b_nlp: 0.5,
            sandbox_timeout: 0.2,
            event_loss: 0.2,
            content_truncated: 0.1,
            combine: Combine::Sum,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Combine {
    #[default]
    #[serde(rename = "sum")]
    Sum,
    #[serde(rename = "noisy_or")]
    NoisyOr,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CorrelatorConfig {
    pub windows_secs: Vec<u64>,
    pub max_events_per_tree: usize,
}

impl Default for CorrelatorConfig {
    fn default() -> Self {
        Self {
            windows_secs: vec![30, 300, 1800],
            max_events_per_tree: 4096,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SandboxConfig {
    pub timeout_ms: u64,
    pub max_detonations_per_min: u32,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            timeout_ms: 2000,
            max_detonations_per_min: 10,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggerConfig {
    pub rotate_hours: u32,
    pub rotate_mb: u32,
    pub retention_days: u32,
}

impl Default for LoggerConfig {
    fn default() -> Self {
        Self {
            rotate_hours: 24,
            rotate_mb: 50,
            retention_days: 30,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DaemonConfig {
    pub drop_burst_per_min: u64,
    pub heartbeat_timeout_secs: u64,
    pub memory_ring_events: usize,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            drop_burst_per_min: 20,
            heartbeat_timeout_secs: 5,
            memory_ring_events: 4096,
        }
    }
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse config file {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("invalid configuration: {0}")]
    Validation(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use grabe_events::{Band, score_band_with_thresholds};

    #[test]
    fn defaults_parse_and_validate() {
        let config: Config = toml::from_str("").unwrap();
        assert_eq!(config, Config::default());
        config.validate().unwrap();
    }

    #[test]
    fn shipped_config_matches_defaults() {
        let config: Config = toml::from_str(include_str!("../../../config/config.toml")).unwrap();
        assert_eq!(config, Config::default());
        config.validate().unwrap();

        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/config.toml");
        assert_eq!(Config::load(&path).unwrap(), Config::default());
        Config::check(&path).unwrap();
    }

    #[test]
    fn unknown_top_level_key_is_rejected() {
        assert!(toml::from_str::<Config>("unknown = true").is_err());
    }

    #[test]
    fn unknown_nested_key_is_rejected() {
        assert!(toml::from_str::<Config>("[routing]\nunknown = true").is_err());
    }

    #[test]
    fn unknown_daemon_key_is_rejected() {
        assert!(toml::from_str::<Config>("[daemon]\nunknown = true").is_err());
    }

    #[test]
    fn daemon_zero_values_are_rejected() {
        for (field, value) in [
            ("drop_burst_per_min", "0"),
            ("heartbeat_timeout_secs", "0"),
            ("memory_ring_events", "0"),
        ] {
            let config: Config = toml::from_str(&format!("[daemon]\n{field} = {value}")).unwrap();
            assert!(config.validate().is_err(), "{field}");
        }
    }

    #[test]
    fn inverted_thresholds_are_rejected() {
        let mut config = Config::default();
        config.routing.allow_below = 0.9;
        assert!(config.validate().is_err());
    }

    #[test]
    fn equal_thresholds_are_rejected() {
        let mut config = Config::default();
        config.routing.allow_below = config.routing.detonate_up_to;
        assert!(config.validate().is_err());
    }

    #[test]
    fn out_of_range_weight_is_rejected() {
        let mut config = Config::default();
        config.weights.critical = 1.01;
        assert!(config.validate().is_err());
    }

    #[test]
    fn nan_weight_is_rejected() {
        let config: Config = toml::from_str("[weights]\ncritical = nan").unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn non_ascending_windows_are_rejected() {
        let mut config = Config::default();
        config.correlator.windows_secs = vec![30, 30, 10];
        assert!(config.validate().is_err());
    }

    #[test]
    fn zero_timeout_is_rejected() {
        let mut config = Config::default();
        config.sandbox.timeout_ms = 0;
        assert!(config.validate().is_err());
    }

    #[test]
    fn bad_combine_value_is_rejected() {
        assert!(toml::from_str::<Config>("[weights]\ncombine = \"average\"").is_err());
    }

    #[test]
    fn partial_file_fills_defaults() {
        let config: Config = toml::from_str("[routing]\nallow_below = 0.1").unwrap();
        let mut expected = Config::default();
        expected.routing.allow_below = 0.1;
        assert_eq!(config, expected);
    }

    #[test]
    fn routing_threshold_conversion_drives_score_bands() {
        let routing = RoutingConfig::default();
        let thresholds = Thresholds::from(&routing);
        assert_eq!(
            score_band_with_thresholds(0.2, thresholds.allow_below, thresholds.detonate_up_to),
            Band::Detonate
        );
        assert_eq!(
            score_band_with_thresholds(0.8, thresholds.allow_below, thresholds.detonate_up_to),
            Band::Detonate
        );
    }
}
