//! L0 structural process-spawn rules.
//!
//! Every populated matcher field on a `process_spawn` rule must match (AND
//! across fields), while alternatives within one field are ORed. Path matchers
//! are tested against both `/` and `\` separator styles. A rule that names a
//! parent executable cannot match when the event has no parent; that condition
//! adds `PARENT_UNKNOWN` with zero weight instead.
//!
//! `file_write` and `socket_connect` rules are loaded and validated but are not
//! evaluated here: `RawEvent` does not yet carry a file-write target or socket
//! destination. Neither kind is inferred from `exe_path` or `cmdline`.

use crate::{
    scorer::Scorer,
    threats::{CompiledStructuralRule, EventKindFilter, Severity, ThreatSet},
};
use grabe_events::{EventKind, RawEvent, ThreatTags};

/// Evaluate `process_spawn` structural rules. Returns `true` when a critical
/// hit requires event-level short-circuiting.
pub(crate) fn check(event: &RawEvent, threats: &ThreatSet, scorer: &mut Scorer<'_>) -> bool {
    if event.event_kind != EventKind::ProcessSpawn {
        return false;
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

        let tags = ThreatTags::KNOWN_THREAT | structural_tags(&compiled.rule.tags);
        tracing::debug!(
            pid = event.pid,
            rule = %compiled.rule.id,
            score_delta = compiled.rule.weight,
            "L0: structural rule matched"
        );
        if compiled.rule.severity == Severity::Critical {
            scorer.critical_hit(tags, Some(&compiled.rule.id));
            return true;
        }
        scorer.add(compiled.rule.weight, tags, Some(&compiled.rule.id));
    }

    false
}

fn matches_process_spawn(rule: &CompiledStructuralRule, event: &RawEvent) -> bool {
    (rule.parent_exe.is_empty() || matches_any_path(&rule.parent_exe, event.parent_exe.as_str()))
        && (rule.exe.is_empty() || matches_any_path(&rule.exe, event.exe_path.as_str()))
}

fn matches_any_path(regexes: &[regex::Regex], value: &str) -> bool {
    let forward = value.replace('\\', "/");
    let backward = value.replace('/', "\\");
    regexes
        .iter()
        .any(|regex| regex.is_match(value) || regex.is_match(&forward) || regex.is_match(&backward))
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

#[cfg(test)]
mod tests {
    use super::*;
    use grabe_config::Config;
    use grabe_events::ClassifiedEvent;
    use std::fs;

    struct Outcome {
        score: f32,
        tags: ThreatTags,
        rules: Vec<String>,
    }

    fn shipped_threats() -> ThreatSet {
        let directory = tempfile::tempdir().unwrap();
        fs::write(
            directory.path().join("structural.toml"),
            include_str!("../../../threats/structural.toml"),
        )
        .unwrap();
        ThreatSet::load_dir(directory.path()).unwrap().0
    }

    fn structural_rule_weight(threats: &ThreatSet, id: &str) -> f32 {
        threats
            .structural
            .iter()
            .find(|rule| rule.id == id)
            .unwrap()
            .weight
    }

    fn threats(structural: &str) -> ThreatSet {
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join("structural.toml"), structural).unwrap();
        ThreatSet::load_dir(directory.path()).unwrap().0
    }

    fn process_event(parent_exe: &str, exe: &str) -> RawEvent {
        let mut event = RawEvent::new(1234, 1, 1000, 0, EventKind::ProcessSpawn);
        event.set_parent_exe(parent_exe);
        event.set_exe_path(exe);
        event
    }

    fn evaluate(threats: &ThreatSet, event: &RawEvent) -> Outcome {
        let mut classified = ClassifiedEvent::new(1, event.clone());
        {
            let mut scorer = Scorer::new(&mut classified, &Config::default());
            check(event, threats, &mut scorer);
        }
        Outcome {
            score: classified.score,
            tags: classified.tags,
            rules: classified
                .matched_rules
                .iter()
                .map(|id| id.as_str().to_owned())
                .collect(),
        }
    }

    fn evaluate_process(threats: &ThreatSet, parent_exe: &str, exe: &str) -> Outcome {
        evaluate(threats, &process_event(parent_exe, exe))
    }

    #[test]
    fn s001_matches_browser_parent_and_shell_child() {
        let threats = shipped_threats();
        let expected_score = structural_rule_weight(&threats, "S001");

        let outcome = evaluate_process(
            &threats,
            r"C:\Browser\firefox.exe",
            r"C:\Windows\System32\cmd.exe",
        );

        assert_eq!(outcome.score, expected_score);
        assert!(outcome.tags.contains(ThreatTags::KNOWN_THREAT));
        assert!(outcome.rules.iter().any(|id| id == "S001"));
    }

    #[test]
    fn s001_rejects_a_parent_that_is_not_a_browser() {
        let threats = shipped_threats();

        let outcome = evaluate_process(
            &threats,
            r"C:\Browser\chrome.exe",
            r"C:\Windows\System32\cmd.exe",
        );

        assert_eq!(outcome.score, 0.0);
        assert!(!outcome.tags.contains(ThreatTags::KNOWN_THREAT));
        assert!(!outcome.rules.iter().any(|id| id == "S001"));
    }

    #[test]
    fn s001_with_empty_parent_does_not_match_and_marks_parent_unknown() {
        let threats = shipped_threats();

        let outcome = evaluate_process(&threats, "", r"C:\Windows\System32\cmd.exe");

        assert_eq!(outcome.score, 0.0);
        assert!(outcome.tags.contains(ThreatTags::PARENT_UNKNOWN));
        assert!(!outcome.tags.contains(ThreatTags::KNOWN_THREAT));
        assert!(!outcome.rules.iter().any(|id| id == "S001"));
    }

    #[test]
    fn s001_matches_paths_with_both_separator_styles() {
        let threats = shipped_threats();
        let expected_score = structural_rule_weight(&threats, "S001");

        for (parent, exe) in [
            (r"C:\Browser\firefox.exe", r"C:\Windows\System32\cmd.exe"),
            ("/Browser/firefox.exe", "/usr/bin/bash"),
            (
                r"C:\Browser/firefox.exe",
                r"C:\Windows\System32/powershell.exe",
            ),
        ] {
            let outcome = evaluate_process(&threats, parent, exe);
            assert_eq!(outcome.score, expected_score, "parent={parent} exe={exe}");
            assert!(
                outcome.rules.iter().any(|id| id == "S001"),
                "parent={parent} exe={exe}"
            );
        }
    }

    #[test]
    fn s002_matches_temp_executable_and_rejects_a_normal_location() {
        let threats = shipped_threats();

        let positive = evaluate_process(
            &threats,
            "",
            r"C:\Users\user\AppData\Local\Temp\payload.exe",
        );
        let negative = evaluate_process(&threats, "", r"C:\Program Files\payload.exe");

        assert_eq!(positive.score, 0.5);
        assert!(positive.rules.iter().any(|id| id == "S002"));
        assert_eq!(negative.score, 0.0);
        assert!(!negative.rules.iter().any(|id| id == "S002"));
    }

    #[test]
    fn critical_hit_sets_maximum_score_and_stops_later_rules() {
        let threats = threats(
            "[[rule]]\nid='S-critical'\nkind='process_spawn'\nexe=['cmd']\nweight=0.2\nseverity='critical'\ntags=['PERSISTENCE']\n\
             [[rule]]\nid='S-later'\nkind='process_spawn'\nexe=['cmd']\nweight=0.4\nseverity='high'\n",
        );

        let outcome = evaluate_process(&threats, "", "cmd");

        assert_eq!(outcome.score, 1.0);
        assert_eq!(outcome.rules, vec!["S-critical"]);
        assert!(outcome.tags.contains(ThreatTags::KNOWN_THREAT));
        assert!(outcome.tags.contains(ThreatTags::PERSISTENCE));
    }

    #[test]
    fn structural_weights_accumulate_and_clamp_at_one() {
        let threats = threats(
            "[[rule]]\nid='S-high'\nkind='process_spawn'\nexe=['payload']\nweight=0.7\nseverity='high'\ntags=['PERSISTENCE']\n\
             [[rule]]\nid='S-medium'\nkind='process_spawn'\nexe=['payload']\nweight=0.6\nseverity='medium'\n",
        );

        let outcome = evaluate_process(&threats, "", "payload");

        assert_eq!(outcome.score, 1.0);
        assert_eq!(outcome.rules.len(), 2);
        assert!(outcome.tags.contains(ThreatTags::KNOWN_THREAT));
        assert!(outcome.tags.contains(ThreatTags::PERSISTENCE));
    }

    #[test]
    fn hostile_4096_char_path_is_treated_as_data() {
        let threats = shipped_threats();
        let exe = "a".repeat(4096);

        let outcome = evaluate_process(&threats, r"C:\Browser\firefox.exe", &exe);

        assert_eq!(outcome.score, 0.0);
        assert!(outcome.tags.is_empty());
        assert!(outcome.rules.is_empty());
    }

    #[test]
    fn deferred_file_write_rule_is_not_evaluated() {
        let threats = threats(
            "[[rule]]\nid='S-file'\nkind='file_write'\npath=['(?i)[/\\\\]etc[/\\\\]cron']\nweight=0.9\nseverity='high'\n",
        );
        let mut event = RawEvent::new(1234, 1, 1000, 0, EventKind::FileWrite);
        // `exe_path` is not a file-write target; setting it to a matching path
        // must not make the deferred rule fire.
        event.set_exe_path(r"C:\etc\cron.d\job");

        let outcome = evaluate(&threats, &event);

        assert_eq!(outcome.score, 0.0);
        assert!(outcome.tags.is_empty());
        assert!(outcome.rules.is_empty());
    }

    #[test]
    fn deferred_socket_rule_is_not_evaluated() {
        let threats = threats(
            "[[rule]]\nid='S-socket'\nkind='socket_connect'\nexe=['203\\\\.0\\\\.113\\\\.7']\nweight=0.9\nseverity='high'\n",
        );
        let mut event = RawEvent::new(1234, 1, 1000, 0, EventKind::SocketConnect);
        event.set_exe_path("203.0.113.7");
        event.set_cmdline("203.0.113.7");

        let outcome = evaluate(&threats, &event);

        assert_eq!(outcome.score, 0.0);
        assert!(outcome.tags.is_empty());
        assert!(outcome.rules.is_empty());
    }
}
