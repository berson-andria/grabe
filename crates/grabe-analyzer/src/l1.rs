//! L1 executable-provenance signals.
//!
//! The outside-bundle signal assumes every `ProcessSpawn` delivered here is
//! from the monitored process tree. The interceptor's debug "forward everything"
//! mode violates that precondition, so L1 must not be trusted in that mode.

use crate::{AnalyzerContext, scorer::Scorer};
use grabe_config::Config;
use grabe_events::{EventKind, RawEvent, ThreatTags};
use std::path::Path;
use std::sync::Once;
use std::time::{Duration, SystemTime};

// Intended to move to configuration later.
const RECENT_EXE_WINDOW: Duration = Duration::from_secs(10 * 60);
static BUNDLE_DIR_WARNING: Once = Once::new();

/// Add executable provenance signals to the running score.
pub fn check(event: &RawEvent, config: &Config, ctx: &AnalyzerContext, scorer: &mut Scorer<'_>) {
    check_with_filesystem(event, config, ctx, scorer, true);
}

/// Apply lexical bundle containment and optionally the recent-file signal.
pub fn check_with_filesystem(
    event: &RawEvent,
    config: &Config,
    ctx: &AnalyzerContext,
    scorer: &mut Scorer<'_>,
    filesystem_signals: bool,
) {
    check_at(
        event,
        config,
        ctx,
        scorer,
        SystemTime::now(),
        filesystem_signals,
    );
}

fn check_at(
    event: &RawEvent,
    config: &Config,
    ctx: &AnalyzerContext,
    scorer: &mut Scorer<'_>,
    now: SystemTime,
    filesystem_signals: bool,
) {
    if event.event_kind != EventKind::ProcessSpawn {
        return;
    }

    let exe = Path::new(event.exe_path.as_str());
    match ctx.bundle_dir.as_deref() {
        Some(bundle_dir) => {
            if !inside_bundle(exe, bundle_dir) {
                scorer.add(
                    config.weights.l1_exe_outside_bundle,
                    ThreatTags::empty(),
                    None,
                );
            }
        }
        None => {
            BUNDLE_DIR_WARNING.call_once(|| {
                tracing::warn!(
                    "L1 outside-bundle signal is disabled because bundle_dir is not configured"
                );
            });
        }
    }

    if !filesystem_signals {
        return;
    }
    let Ok(metadata) = std::fs::metadata(exe) else {
        return;
    };
    let exe_time = metadata.created().or_else(|_| metadata.modified());
    let Ok(exe_time) = exe_time else {
        return;
    };
    if now
        .duration_since(exe_time)
        .is_ok_and(|age| age <= RECENT_EXE_WINDOW)
    {
        scorer.add(config.weights.l1_recent_exe, ThreatTags::empty(), None);
    }
}

fn inside_bundle(exe: &Path, bundle: &Path) -> bool {
    #[cfg(windows)]
    {
        let exe = lexical_windows_path(&exe.to_string_lossy());
        let bundle = lexical_windows_path(&bundle.to_string_lossy());
        exe.starts_with(&bundle)
    }
    #[cfg(not(windows))]
    {
        exe.starts_with(bundle)
    }
}

#[cfg(windows)]
fn lexical_windows_path(path: &str) -> Vec<String> {
    let path = path.strip_prefix(r"\\?\").unwrap_or(path);
    let normalized = path.replace('/', r"\");
    let mut components = Vec::new();
    for component in normalized.split('\\') {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".." {
            if components.len() > 1 {
                components.pop();
            }
        } else {
            components.push(component.to_lowercase());
        }
    }
    components
}

#[cfg(test)]
mod tests {
    use super::*;
    use grabe_events::ClassifiedEvent;
    use std::path::PathBuf;

    #[cfg(windows)]
    #[test]
    fn windows_bundle_prefix_is_lexical_and_component_wise() {
        let bundle = Path::new(r"C:\Tor Browser\");
        assert!(inside_bundle(
            Path::new(r"C:\Tor Browser\Browser\firefox.exe"),
            bundle
        ));
        assert!(!inside_bundle(
            Path::new(r"C:\Elsewhere\firefox.exe"),
            bundle
        ));
        assert!(inside_bundle(
            Path::new(r"c:\tor browser\browser\firefox.exe"),
            bundle
        ));
        assert!(!inside_bundle(Path::new(r"C:\Tor Browser2\x.exe"), bundle));
        assert!(!inside_bundle(
            Path::new(r"C:\Tor Browser\Browser\..\evil.exe"),
            Path::new(r"C:\Tor Browser\Browser")
        ));
        assert!(inside_bundle(
            Path::new(r"\\?\C:\Tor Browser\Browser\x.exe"),
            bundle
        ));
        assert!(inside_bundle(Path::new(r"C:\Tor Browser\"), bundle));
    }

    fn config() -> Config {
        Config::default()
    }

    fn event(exe: &Path, ppid: u32) -> RawEvent {
        let mut event = RawEvent::new(1, ppid, 0, 0, EventKind::ProcessSpawn);
        event.set_exe_path(&exe.to_string_lossy());
        event
    }

    fn score(
        event: &RawEvent,
        config: &Config,
        bundle_dir: Option<PathBuf>,
        now: SystemTime,
    ) -> f32 {
        let mut classified = ClassifiedEvent::new(1, event.clone());
        let mut scorer = Scorer::new(&mut classified, config);
        check_at(
            event,
            config,
            &AnalyzerContext { bundle_dir },
            &mut scorer,
            now,
            true,
        );
        classified.score
    }

    #[test]
    fn executable_inside_bundle_adds_no_score() {
        let bundle = tempfile::tempdir().unwrap();
        let exe = tempfile::NamedTempFile::new_in(bundle.path()).unwrap();
        let config = config();
        let now = SystemTime::now() + RECENT_EXE_WINDOW + Duration::from_secs(1);

        assert_eq!(
            score(
                &event(exe.path(), 7),
                &config,
                Some(bundle.path().to_path_buf()),
                now,
            ),
            0.0
        );
    }

    #[test]
    fn executable_outside_bundle_adds_configured_weight() {
        let bundle = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let exe = outside.path().join("not-created.exe");
        let config = config();

        assert_eq!(
            score(
                &event(&exe, 7),
                &config,
                Some(bundle.path().to_path_buf()),
                SystemTime::now(),
            ),
            config.weights.l1_exe_outside_bundle
        );
    }

    #[test]
    fn outside_bundle_grandchild_is_scored() {
        let bundle = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let exe = outside.path().join("grandchild.exe");
        let config = config();
        let mut child_event = event(&exe, 9001);
        child_event.ppid = 9001;

        assert_eq!(
            score(
                &child_event,
                &config,
                Some(bundle.path().to_path_buf()),
                SystemTime::now(),
            ),
            config.weights.l1_exe_outside_bundle
        );
    }

    #[test]
    fn recent_executable_adds_configured_weight() {
        let bundle = tempfile::tempdir().unwrap();
        let exe = tempfile::NamedTempFile::new_in(bundle.path()).unwrap();
        let config = config();

        assert_eq!(
            score(
                &event(exe.path(), 7),
                &config,
                Some(bundle.path().to_path_buf()),
                SystemTime::now(),
            ),
            config.weights.l1_recent_exe
        );
    }

    #[test]
    fn filesystem_option_gates_recent_metadata_read() {
        let bundle = tempfile::tempdir().unwrap();
        let exe = tempfile::NamedTempFile::new_in(bundle.path()).unwrap();
        let event = event(exe.path(), 7);
        let config = config();
        for (enabled, expected) in [(false, 0.0), (true, config.weights.l1_recent_exe)] {
            let mut classified = ClassifiedEvent::new(1, event.clone());
            let mut scorer = Scorer::new(&mut classified, &config);
            check_with_filesystem(
                &event,
                &config,
                &AnalyzerContext {
                    bundle_dir: Some(bundle.path().to_path_buf()),
                },
                &mut scorer,
                enabled,
            );
            assert_eq!(classified.score, expected);
        }
    }

    #[test]
    fn old_executable_adds_no_recent_weight() {
        let bundle = tempfile::tempdir().unwrap();
        let exe = tempfile::NamedTempFile::new_in(bundle.path()).unwrap();
        let config = config();
        let now = SystemTime::now() + RECENT_EXE_WINDOW + Duration::from_secs(1);

        assert_eq!(
            score(
                &event(exe.path(), 7),
                &config,
                Some(bundle.path().to_path_buf()),
                now,
            ),
            0.0
        );
    }

    #[test]
    fn unreadable_metadata_adds_no_score_inside_bundle() {
        let bundle = tempfile::tempdir().unwrap();
        let exe = bundle.path().join("missing.exe");
        let config = config();

        assert_eq!(
            score(
                &event(&exe, 7),
                &config,
                Some(bundle.path().to_path_buf()),
                SystemTime::now(),
            ),
            0.0
        );
    }

    #[test]
    fn missing_bundle_directory_skips_outside_signal() {
        let outside = tempfile::tempdir().unwrap();
        let exe = tempfile::NamedTempFile::new_in(outside.path()).unwrap();
        let config = config();
        let now = SystemTime::now() + RECENT_EXE_WINDOW + Duration::from_secs(1);

        assert_eq!(score(&event(exe.path(), 7), &config, None, now), 0.0);
    }
}
