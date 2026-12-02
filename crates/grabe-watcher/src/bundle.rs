//! Tor Browser bundle detection and version parsing (G1, G7).

use std::path::{Path, PathBuf};

/// Process names that may be the Tor Browser main binary (lowercased).
const CANDIDATE_NAMES: &[&str] = &[
    "firefox",
    "firefox.real",
    "firefox.exe",
    "tor-browser",
    "tor-browser.exe",
    "torbrowser",
];

pub fn is_candidate_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    CANDIDATE_NAMES.contains(&n.as_str())
}

/// A located Tor Browser bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    /// Directory containing `application.ini`.
    pub app_dir: PathBuf,
    /// Sanitized `[App] Version` string, if readable and valid.
    pub version: Option<String>,
}

fn looks_like_tor_path(p: &Path) -> bool {
    p.components().any(|c| {
        let s = c.as_os_str().to_string_lossy().to_ascii_lowercase();
        s.contains("tor-browser")
            || s.contains("tor browser")
            || s.contains("tor_browser")
            || s.contains("torbrowser")
    })
}

/// Parse `[App]` keys out of an `application.ini` body.
pub fn parse_app_ini(body: &str) -> (Option<String>, Option<String>) {
    let (mut in_app, mut name, mut version) = (false, None, None);
    for line in body.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_app = line.eq_ignore_ascii_case("[App]");
            continue;
        }
        if !in_app {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "Name" => name = Some(v.trim().to_string()),
                "Version" => version = sanitize_version(v.trim()),
                _ => {}
            }
        }
    }
    (name, version)
}

/// Decide whether `exe` belongs to a Tor Browser bundle.
///
/// Walks up to 4 ancestors looking for `application.ini`. Accepted when the ini's
/// `Name` mentions Tor, or any path component looks like a Tor Browser directory.
/// Note: this is *target acquisition*, not a trust decision — a path can be spoofed,
/// which is why L1 (binary hashing) in the analyzer re-verifies identity.
pub fn detect_bundle(exe: &Path) -> Option<Bundle> {
    for dir in exe.ancestors().skip(1).take(4) {
        let ini = dir.join("application.ini");
        if let Ok(body) = std::fs::read_to_string(&ini) {
            let (name, version) = parse_app_ini(&body);
            let tor_name = name.is_some_and(|n| n.to_ascii_lowercase().contains("tor"));
            if tor_name || looks_like_tor_path(exe) {
                return Some(Bundle {
                    app_dir: dir.to_path_buf(),
                    version,
                });
            }
        }
    }
    None
}

/// Accept only short ASCII version strings suitable for reporting and parsing.
pub fn sanitize_version(v: &str) -> Option<String> {
    let ok = !v.is_empty()
        && v.len() <= 32
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        && !v.starts_with('.');
    ok.then(|| v.to_string())
}

/// Lenient semver parse: "13.5" -> 13.5.0, "13" -> 13.0.0.
pub fn parse_version(v: &str) -> Option<semver::Version> {
    let core = v.split(['-', '+']).next()?;
    let parts = core.split('.').count();
    let padded = match parts {
        1 => format!("{core}.0.0"),
        2 => format!("{core}.0"),
        _ => core.to_string(),
    };
    semver::Version::parse(&padded).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ini() {
        let (n, v) = parse_app_ini("[Other]\nVersion=1\n[App]\nName=Tor Browser\nVersion=13.5.2\n");
        assert_eq!(n.as_deref(), Some("Tor Browser"));
        assert_eq!(v.as_deref(), Some("13.5.2"));
    }

    #[test]
    fn version_sanitizing() {
        assert!(sanitize_version("13.5.2").is_some());
        assert!(sanitize_version("../../etc/passwd").is_none());
        assert!(sanitize_version("").is_none());
        assert_eq!(
            parse_app_ini("[App]\nName=Tor Browser\nVersion=../../etc/passwd\n").1,
            None
        );
    }

    #[test]
    fn lenient_semver() {
        assert_eq!(
            parse_version("13.5").unwrap(),
            semver::Version::new(13, 5, 0)
        );
        assert_eq!(parse_version("14.0a1").is_none(), true);
    }

    #[test]
    fn names() {
        assert!(is_candidate_name("Firefox"));
        assert!(!is_candidate_name("chrome"));
    }
}
