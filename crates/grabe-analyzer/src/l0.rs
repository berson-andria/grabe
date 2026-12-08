//! L0 — known-threat evaluation.
//!
//! Executable hash matching lives in [`crate::l0_hash`]; this module only adds
//! the async wrapper that keeps disk-bound hashing off the runtime thread.
//! Process-spawn structural rules live in [`crate::l0_structural`]. File-write
//! rules and socket IOCs remain loaded but are not evaluated: `RawEvent` does
//! not yet carry a file-write target or socket destination.

use crate::{l0_hash, scorer::Scorer, threats::ThreatSet};
use grabe_config::Config;
use grabe_events::{EventKind, RawEvent};
use std::sync::Arc;

/// Evaluate L0 hash rules. Returns `true` when a critical hit requires
/// event-level short-circuiting.
pub(crate) async fn check(
    event: &RawEvent,
    threats: Arc<ThreatSet>,
    config: &Config,
    cache: Arc<l0_hash::HashCache>,
    scorer: &mut Scorer<'_>,
) -> Result<bool, tokio::task::JoinError> {
    if event.event_kind != EventKind::ProcessSpawn || threats.hashes.is_empty() {
        return Ok(false);
    }

    let event = event.clone();
    let verdict =
        tokio::task::spawn_blocking(move || l0_hash::check(&event, &threats.hashes, &cache))
            .await?;

    Ok(l0_hash::apply(verdict, config, scorer))
}
