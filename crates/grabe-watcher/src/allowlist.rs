//! Version-pinned allowlist loading with generic fallback (G7).

use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct BinaryEntry {
    /// Path relative to the bundle's app dir (e.g. `firefox`, `libxul.so`).
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct Allowlist {
    #[serde(default)]
    pub version: String,
    /// Known binaries + SHA-256 hashes (consumed by analyzer L1).
    #[serde(default)]
    pub binary: Vec<BinaryEntry>,
    /// Executables Tor Browser is expected to spawn (relative or absolute names).
    #[serde(default)]
    pub allowed_exe: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowlistSource {
    /// Loaded `allowlists/<version>.toml`.
    Pinned,
    /// No pinned list; `generic.toml` or the empty built-in was used. Warn the user.
    Generic,
}

#[derive(Debug, thiserror::Error)]
pub enum AllowlistError {
    #[error("reading {0}: {1}")]
    Io(PathBuf, std::io::Error),
    #[error("parsing {0}: {1}")]
    Parse(PathBuf, toml::de::Error),
}

fn load_file(path: &Path) -> Result<Allowlist, AllowlistError> {
    let body = std::fs::read_to_string(path).map_err(|e| AllowlistError::Io(path.into(), e))?;
    toml::from_str(&body).map_err(|e| AllowlistError::Parse(path.into(), e))
}

/// Load the allowlist for `version` (already sanitized), else fall back to generic.
/// A *corrupt* pinned file also falls back (with a warning) rather than stopping protection.
pub fn load_for_version(dir: &Path, version: Option<&str>) -> (Allowlist, AllowlistSource) {
    if let Some(v) = version {
        let p = dir.join(format!("{v}.toml"));
        if p.exists() {
            match load_file(&p) {
                Ok(mut a) => {
                    if a.version.is_empty() {
                        a.version = v.to_string();
                    }
                    return (a, AllowlistSource::Pinned);
                }
                Err(e) => tracing::warn!("pinned allowlist unusable, falling back to generic: {e}"),
            }
        }
    }
    let g = dir.join("generic.toml");
    let list = if g.exists() {
        load_file(&g).unwrap_or_else(|e| {
            tracing::warn!("generic allowlist unusable, using empty built-in: {e}");
            Allowlist::default()
        })
    } else {
        Allowlist::default()
    };
    (list, AllowlistSource::Generic)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_then_generic() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("13.5.2.toml"), "allowed_exe=[\"xdg-open\"]\n[[binary]]\npath=\"firefox\"\nsha256=\"ab\"\n").unwrap();
        let (a, s) = load_for_version(d.path(), Some("13.5.2"));
        assert_eq!(s, AllowlistSource::Pinned);
        assert_eq!(a.version, "13.5.2");
        assert_eq!(a.binary.len(), 1);

        let (_, s) = load_for_version(d.path(), Some("99.0"));
        assert_eq!(s, AllowlistSource::Generic);
        let (_, s) = load_for_version(d.path(), None);
        assert_eq!(s, AllowlistSource::Generic);
    }

    #[test]
    fn corrupt_pinned_falls_back() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("1.0.toml"), "not = [valid").unwrap();
        let (_, s) = load_for_version(d.path(), Some("1.0"));
        assert_eq!(s, AllowlistSource::Generic);
    }
}
