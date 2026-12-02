# grabe-analyzer

`grabe-analyzer` classifies intercepted events with a denylist-oriented,
raise-only scoring pipeline. Detection layers add evidence; no layer subtracts
score or marks an event as known-good. The accumulated score is clamped to
`0.0..=1.0`, and routing bands come from `grabe-config`.

## Event routing

| Layer | ProcessSpawn | FileWrite | SocketConnect | Status |
|-------|:-----------:|:---------:|:-------------:|--------|
| L0 — known threats | — | — | — | Stub: threat-list loading, hash/IOC matching, and structural rules are not implemented |
| L1 — provenance | Yes | — | — | Active |
| L2 — call origin | — | — | — | Stub |
| L3a — argument signatures | Yes | — | — | Active |
| L3b — command intent | — | — | — | Stub |
| L4 — known-bad sequencing | — | — | — | Stub |
| L5 — anomaly scoring | — | — | — | Stub |

`EventLoss` and `HookHeartbeat` are meta-events and are returned unscored without
running layers. `FileWrite` and `SocketConnect` currently have no active layers
and are returned unscored.

## Active layers

### L1 — executable provenance

L1 adds the configured `weights.l1_exe_outside_bundle` when a monitored-tree
`ProcessSpawn` executable is outside `AnalyzerContext.bundle_dir`. It also adds
`weights.l1_recent_exe` when the executable's creation time (when supported) or
modification time is within the current 10-minute window. Unreadable metadata
adds no score. The window is a named implementation constant intended to move
to configuration later.

The outside-bundle signal relies on the interceptor forwarding only events from
the monitored tree (browser, descendants, Tor daemon, and pluggable transports).
The interceptor's debug “forward everything” mode violates this precondition;
L1 must not be trusted in that mode. If `bundle_dir` is absent, L1 skips the
outside-bundle signal and emits a warning once. Recent-executable scoring still
works independently.

### L3a — argument signatures

L3a matches each process command line against the existing
[`patterns/signatures.toml`](../../patterns/signatures.toml) schema. Each matching
rule's score and tag are passed to `Scorer`; its `id` is recorded in
`ClassifiedEvent.matched_rules`. All matching rules fire. Rules can be loaded
with `SignatureSet::load` and installed or hot-reloaded with
`Analyzer::set_signatures`.

The `CMDLINE_UNAVAILABLE` event flag adds the corresponding tag with a score
delta of zero.

## Scoring and routing

`Scorer::add` ignores negative and NaN deltas, combines accepted deltas using
`weights.combine` (`sum` or `noisy_or`), clamps the result at `1.0`, ORs tags,
and appends a rule ID when there is room in the event's fixed-capacity list.
Excess IDs are dropped safely; `ClassifiedEvent` has no truncation flag.
`Scorer::critical_hit` sets the score to `1.0` and returns a stop signal.

Routing comparisons use `grabe_events::score_band_with_thresholds` with
thresholds converted from `Config.routing`. Analyzer code does not embed score
bands or routing thresholds.

## Not implemented yet

- **Threat-list loader / L0:** threat hashes, IOCs, and structural rules.
- **L2:** memory-map or call-origin checks.
- **L3b:** NLP command-intent classification.
- **L4:** known-bad sequencing.
- **L5:** learned anomaly scoring.
- Active scoring for `FileWrite` and `SocketConnect`.
- Configuration of L1's 10-minute recent-executable window.

## API

```rust,ignore
use grabe_analyzer::{Analyzer, AnalyzerContext};
use grabe_config::Config;
use std::{path::PathBuf, sync::Arc};

let mut analyzer = Analyzer::new(
    Arc::new(Config::default()),
    AnalyzerContext { bundle_dir: Some(PathBuf::from("/opt/browser")) },
);
let signatures = grabe_analyzer::l3a::SignatureSet::load(
    std::path::Path::new("patterns/signatures.toml"),
)?;
analyzer.set_signatures(Arc::new(signatures));
```

`Analyzer::new` starts with an empty L3a signature set. Applications are
responsible for loading the current signature file and replacing the set when
it changes.

## Tests

Run the analyzer tests from the workspace root:

```sh
cargo test -p grabe-analyzer
```
