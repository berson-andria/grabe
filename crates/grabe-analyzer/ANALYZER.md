# grabe-analyzer

`grabe-analyzer` classifies intercepted events with a denylist-oriented,
raise-only scoring pipeline. Detection layers add evidence; no layer subtracts
score or marks an event as known-good. The accumulated score is clamped to
`0.0..=1.0`, and routing bands come from `grabe-config`.

## Event routing

| Layer | ProcessSpawn | FileWrite | SocketConnect | Status |
|-------|:-----------:|:---------:|:-------------:|--------|
| L0 — known threats | Hashes + structural | — | — | Process-spawn checks active; file-write rules and socket IOCs are loaded but not evaluated |
| L1 — provenance | Yes | — | — | Active |
| L2 — call origin | — | — | — | Stub |
| L3a — argument signatures | Yes | — | — | Active |
| L3b — command intent | — | — | — | Stub |
| L4 — known-bad sequencing | — | — | — | Stub |
| L5 — anomaly scoring | — | — | — | Stub |

`EventLoss` and `HookHeartbeat` are meta-events and are returned unscored without
running layers. `FileWrite` and `SocketConnect` currently have no active
matching rules and pass through L0 without a match.

### L0 — known threats

For `ProcessSpawn`, L0 hashes the executable and checks the loaded SHA-256
rules. Linux hashes `/proc/<pid>/exe`; Windows hashes the event's image path.
Hashing runs on Tokio's blocking thread pool. Results are cached by path,
modification time, and size. Executables over the 64 MiB cap are not hashed
and add the configured `weights.content_truncated` plus `CONTENT_TRUNCATED`.
An unreadable executable adds `HASH_UNAVAILABLE` with zero weight.

The synchronous hashing and matching implementation lives in `l0_hash`; it is
deliberately free of Tokio so it can be unit-tested and moved to any blocking
executor. `l0` provides the async wrapper.

`l0_structural` checks `process_spawn` structural rules. Each populated matcher
field must match (AND across fields), alternatives within a field are ORed, and
path matchers are tested with both `/` and `\` separator styles. A rule that
specifies `parent_exe` cannot match when the event's parent is empty; that case
adds `PARENT_UNKNOWN` with zero weight. Structural rule weights are used for
non-critical hits; severity is metadata except `critical`, which sets the score
to `1.0` and ends event analysis. Hash-rule severity maps through the configured
`weights.critical`, `weights.high`, or `weights.medium`. Every L0 rule hit
adds `KNOWN_THREAT` and its rule ID.

The loader still parses and validates file-write structural rules, IP/CIDR
IOCs, and domain IOCs, but L0 does not evaluate them yet. `RawEvent` currently
has no file-write target path or socket destination. Thus file-write rules and
SocketConnect events (including IOC values) pass through L0 without a match;
neither event kind is inferred from `exe_path` or `cmdline`. The
`deferred_file_write_rule_is_not_evaluated` and
`deferred_socket_rule_is_not_evaluated` tests pin this behavior at a score of
`0.0`.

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

L3a matches each process command line against the `pattern` entries loaded from
[`threats/patterns.toml`](../../threats/patterns.toml). Each matching rule's
weight and category tag are passed to `Scorer`; its `id` is recorded in
`ClassifiedEvent.matched_rules`. All matching rules fire. Patterns are compiled
with the rest of the threat set and installed or hot-reloaded as one validated
`Arc<ThreatSet>`.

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

- **L0 file-write rules:** loaded and validated, but target path is absent from
  `RawEvent`.
- **L0 SocketConnect IOC matching:** IP/CIDR/domain IOCs are loaded and
  validated, but the destination is absent from `RawEvent`.
- **L2:** memory-map or call-origin checks.
- **L3b:** NLP command-intent classification.
- **L4:** known-bad sequencing.
- **L5:** learned anomaly scoring.
- Active scoring for `FileWrite` and `SocketConnect`.
- Configuration of L1's 10-minute recent-executable window.

## API

```rust,ignore
use grabe_analyzer::{threats::{ThreatSet, ThreatWatcher}, Analyzer, AnalyzerContext};
use grabe_config::Config;
use grabe_events::{EventKind, RawEvent};
use std::{path::Path, path::PathBuf, sync::Arc};

let (threats, report) = ThreatSet::load_dir(Path::new("threats"))?;
// `report.files` contains the SHA-256 and byte size for every file loaded.
let analyzer = Analyzer::new(
    Arc::new(Config::default()),
    AnalyzerContext { bundle_dir: Some(PathBuf::from("/opt/browser")) },
    Arc::new(threats),
);
let mut raw_event = RawEvent::new(1, 0, 0, 0, EventKind::ProcessSpawn);
raw_event.set_exe_path("/opt/browser/Browser/firefox");
let classified = analyzer.classify(1, raw_event).await?;
```

`Analyzer::classify` is asynchronous and returns
`Result<ClassifiedEvent, AnalyzerError>` because executable hashing is
offloaded to Tokio's blocking thread pool.

`ThreatWatcher::start(Path::new("threats"))` loads the initial threat set and
publishes subsequent valid sets through a Tokio watch receiver. Subscribe to
`ThreatWatcher::subscribe_events()` for `ReloadEvent::Loaded(LoadReport)` or
`ReloadEvent::Rejected(ReloadRejected)` notifications. Successful reload
reports include each loaded file's SHA-256; rejected reloads leave the current
set untouched. The loader validates all five files atomically; missing files
mean that rule kind is empty.

## Tests

Run the analyzer tests from the workspace root:

```sh
cargo test -p grabe-analyzer
```
