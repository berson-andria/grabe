# grabe — Implementation Plan
> Ready-to-code breakdown with crates, libraries, and workspace structure

---

## Status & Working Agreements  *(read first)*

### Design revision v2
The v1 allow-list (known-good, version-pinned) was replaced by a **known-threat list
(denylist)** in `threats/`. See `grabe-plan.md` §4.1.2 (layers), §12 (open decisions) and
§13 (change log). If anything in this file still talks about an allow-list, it is a
mistake: fix it or flag it.
### Design revision v3
v3 (see `grabe-plan.md` §13) fixes places where v2 contradicted its own rules and adds the
missing design pieces. What changes for the code:
- **A sandbox verdict can only raise suspicion.** `clean` / `timeout` / `error` never lower a decision; they yield `Alert (low)` tagged `UNRESOLVED`.
- **Exact routing bands**, 3-decimal comparison, score **clamped to 1.0**, one `combine` rule.
- **Observe-only interception in v1:** detonation is post-hoc; gating needs BPF-LSM or seccomp user-notify (Phase 4).
- New crates **`grabe-config`** (shared `config.toml`) and **`grabe-replay`** (recorder + replay harness).
- Audit log: random key (never the machine id), hash chain, privacy/retention; `EventLoss` and heartbeat meta-events.
- Script-content inspection; cgroup/session process-tree tracking.
### Design revision v4
v4 records verified Windows v0.1 findings and corrects the crate plans to match the
repository. See `grabe_plan.md` §13 for the summary and §12 D14–D17 for the decisions.

### Crate status
Test counts below count `#[test]` / `#[tokio::test]` functions present in crate source and
integration-test files; platform and feature gates may affect which run.

| Crate | State | Next action |
|-------|-------|-------------|
| `grabe-events` | Implemented; 11 test functions | Keep the schema and platform conversions in sync |
| `grabe-config` | Implemented; 15 test functions | Extend only for new verified tunables |
| `grabe-watcher` | Implemented; 5 test functions | Verify discovery against a real Windows Tor Browser installation |
| `grabe-analyzer` | L0 hashes + process-spawn structural rules, L1, L3a active; L2/L3b/L4/L5 not implemented; 75 test functions | Add `RawEvent.target`, then evaluate file-write and socket rules; replay-tune scoring |
| `grabe-policy` | Implemented; 35 test functions | Keep tests aligned with routing, no-sandbox behavior and suppression constraints |
| `grabe-logger` | Implemented; 16 test functions | Add Windows ACL protection and external anchoring |
| `grabe-cli` | Implemented; 6 test functions | Add daemon liveness when the daemon exposes it |
| `grabe-daemon` | Implemented; Windows ETW source and mock source; Linux remains pending; 23 test functions | Wire the Linux interceptor; privilege drop and watchdog remain unimplemented |
| `grabe-interceptor-win` | Implemented Windows ETW process-start monitor; 21 test functions | Add a second source for command lines missed on short-lived processes |
| `grabe-interceptor-linux` | Placeholder; 1 test function | Implement and wire the Linux eBPF source |
| `grabe-correlator` | Placeholder; 1 test function | Implement temporal correlation after file/socket events exist |
| `grabe-nlp` | Placeholder; 1 test function | Implement the ONNX classifier |
| `grabe-sandbox` | Placeholder; 1 test function | Implement sandboxing; no sandbox is present in v0.1 |
| `grabe-replay` | Placeholder; 1 test function | Implement recording and replay; no recorder CLI is present |
| `grabe-ui` | Scaffold; 5 test functions | Update the UI for the current log-line shape; rename “Always allow” |

The dev machine is **Windows**. Linux-only crates (`grabe-interceptor-linux`, the Linux
parts of `grabe-sandbox`, `ebpf-programs/`) must be built and tested on Linux (a VM, or
WSL2 if its kernel supports eBPF — verify). On Windows they must still compile as empty
crates (`#![cfg(target_os = "linux")]`).

### Working agreements (for people and AI coding agents)
1. Work on **one crate milestone at a time.** Read only that crate's section here, plus
   `grabe-plan.md` §4.1.2 when touching the Analyzer.
2. **Versions live only in the root `Cargo.toml`** (`[workspace.dependencies]`); crates
   use `name = { workspace = true }`. Never downgrade a dependency to make code compile —
   fix the code.
3. **Do not write APIs of fast-moving crates from memory** (`aya`, `ort`, `tauri`,
   `sysinfo`, `notify`, `windows-sys`). Open docs.rs for the pinned version and run
   `cargo check` after every change.
4. **`grabe-events` is the contract.** Changing a public type means updating this file and
   every dependent crate in the same change.
5. **No allow-lists in the detection path.** Layers only add to the score (`delta >= 0`).
   The only downgrade is a suppression, and only inside `grabe-policy`.
6. **All event text is attacker-controlled** (command lines, paths, working directories).
   Never pass it to a shell, build commands or file paths from it without validation,
   put it in HTML (use `textContent`), or use it as a format string.
7. **v1 never blocks.** Log and alert only.
8. Every parser or matcher ships with unit tests, including a hostile-input case. Before
   finishing a task run `cargo fmt`, `cargo clippy -p <crate> -- -D warnings` and
   `cargo test -p <crate>`.
9. Platform code goes behind `#[cfg(target_os = "...")]`; `cargo check --workspace` must
   pass on Windows and Linux.
10. If this plan is ambiguous or contradicts the code, **stop and ask** rather than guess,
    then record the answer in `grabe-plan.md` §12.
11. **A layer or the sandbox can only raise suspicion.** `clean`, `timeout`, `error`, a missing
    NLP model or an unreadable memory map add **0 or more**, never less, and never mean "safe".
12. **Never derive a secret from a world-readable value** (machine id, hostname). The log HMAC key is random and root-only.
13. **Event text is attacker-controlled *and* sensitive.** Do not log more than the schema needs; log files are `0600`.
14. **No weight, threshold or band is hard-coded.** They come from `grabe-config`; every change to them ships with a `grabe-replay` report.
15. `AGENT.md` at the repository root is the short canonical rule list for coding agents.
16. Every task report ends with a DONE / NOT DONE checklist and the real command output.
17. New tunable values go into `grabe-config` (that key only).

---

## Part 0 — Gap Analysis: What Was Missing from the Design

These 22 gaps are tracked here (G12–G19 were added in v3; G20–G22 in v4).

| # | Missing piece | Where it lives |
|---|---------------|---------------|
| G1 | **Target acquisition** — how grabe finds and attaches to Tor Browser | `grabe-watcher` crate |
| G2 | **Privilege separation** — root for setup, drop privs after | `grabe-daemon` startup sequence |
| G3 | **Cross-platform event normalization** — Linux/Windows raw events → common schema | `grabe-events` crate |
| G4 | **L2 implementation detail** — reading memory maps to verify call origin | `grabe-analyzer`, OS-specific modules |
| G5 | **grabe self-protection** — attacker tries to kill the daemon | watchdog thread + pid-locked socket |
| G6 | **False positive feedback loop** — user says "this is OK" → an exact, expiring *suppression* (not an allow-list) | `grabe-cli` + `grabe-policy` hot-reload |
| G7 | **Tor Browser bundle + version detection** — audit context only; nothing is keyed on the version | `grabe-watcher` on attach |
| G8 | **Graceful shutdown & eBPF cleanup** — tear down kernel hooks on exit | signal handlers in `grabe-daemon` |
| G9 | **NLP training pipeline** — dataset sourcing, labeling, ONNX export | `nlp-pipeline/` Python project |
| G10 | **eBPF↔userspace IPC channel design** — ring buffer backpressure/overflow | `grabe-interceptor-linux` design |
| G11 | **Threat-list management** — schemas, loading, validation, hot-reload, integrity logging | `grabe-analyzer` (`threats` module) + `threats/` directory |
| G12 | **Enforcement point** — what the interceptor can observe vs. hold/deny; v1 is observe-only | `grabe-interceptor-*` Milestone 0 + `grabe-plan.md` §4.1.1, D7/D8 |
| G13 | **Replay / evaluation harness** — record benign sessions, replay, measure gray-zone and miss rates | `grabe-replay` crate |
| G14 | **Visibility loss** — ring-buffer flooding, detached hook, dead daemon, missing model | `grabe-interceptor-*`, `grabe-daemon` (Milestone 4), `grabe-plan.md` §4.1.9 |
| G15 | **Process-tree tracking** — cgroup/session + parent chain, orphans, Tor daemon and transports | `grabe-interceptor-*`, `grabe-correlator` |
| G16 | **Script-content inspection** — judge the file behind `sh /tmp/x` | `grabe-analyzer` Milestone 8 |
| G17 | **Audit-log key and privacy** — random key, hash chain, retention, `0600` | `grabe-logger` |
| G18 | **Failure-mode policy** — fail-open for enforcement, fail-loud for visibility | `grabe-daemon` Milestone 4, `grabe-policy` |
| G19 | **`config.toml` schema and score combination** | `grabe-config` crate |
| G20 | **Windows tree rooting / launcher process** — bundle-path roots keep descendants in scope after a launcher exits | `grabe-interceptor-win`, `grabe-plan.md` §4.1.1 and D14 |
| G21 | **Windows command-line blind spot** — short-lived processes can disappear before the best-effort lookup | `grabe-interceptor-win`, `grabe-plan.md` D15 |
| G22 | **`target` field for file and socket events** — deferred L0 matching needs a file path or socket destination | `grabe-events`, `grabe-analyzer`, `grabe-plan.md` D16 |

---

## Part 1 — Workspace Structure

```
grabe/
├── Cargo.toml                  ← workspace root
├── AGENT.md                    ← canonical coding-agent rules
│
├── crates/
│   ├── grabe-events/           ← G3: shared event schema (no_std compatible)
│   ├── grabe-config/           ← G19: config.toml schema, defaults, validation
│   ├── grabe-watcher/          ← G1, G7: process discovery + version detection
│   ├── grabe-interceptor-linux/← planned eBPF hooks + ring buffer (Linux only)
│   ├── grabe-interceptor-win/  ← ETW process-start monitoring (Windows only)
│   ├── grabe-analyzer/         ← L0 hash/structural, L1 and L3a active; other layers planned
│   ├── grabe-nlp/              ← NLP classifier (ONNX runtime)
│   ├── grabe-correlator/       ← Temporal Correlator
│   ├── grabe-sandbox/          ← Process jail + Behavioral Observer
│   ├── grabe-policy/           ← Policy Engine + rule file parser + suppressions
│   ├── grabe-logger/           ← Audit Logger (HMAC-signed JSONL)
│   ├── grabe-replay/           ← G13: planned recorder + replay/evaluation harness
│   ├── grabe-daemon/           ← main binary; Windows ETW wired, Linux pending
│   ├── grabe-cli/              ← G6: `grabe status`, `grabe allow`, `grabe log`
│   └── grabe-ui/               ← Tauri alert UI
│
├── threats/                    ← known-threat lists (denylist): global, NOT version-keyed
│   ├── hashes.toml             ← known-bad SHA-256s                    (L0)
│   ├── structural.toml         ← behavior rules                        (L0)
│   ├── iocs.toml               ← IP / CIDR / domain IOCs               (L0; feeds in Phase 5)
│   ├── patterns.toml           ← argument regexes                      (L3a)
│   └── sequences.toml          ← known-bad orderings                   (L4 + correlator)
├── config/
│   └── config.toml             ← only config file: routing bands, weights, windows
│
├── ebpf-programs/              ← eBPF C/Rust source (compiled separately)
│   └── execve-tracer/
│
└── nlp-pipeline/               ← G9: Python project for NLP training
    ├── collect_dataset.py
    ├── label_dataset.py
    ├── train.py
    ├── export_onnx.py
    ├── evaluate.py
    └── requirements.txt
```

---

## Part 2 — Per-Crate Implementation Plan

---

### `grabe-events` — Shared Event Schema  *(start here)*

**Purpose:** Define the canonical `RawEvent` and `ClassifiedEvent` types used by every
other crate. Must be `no_std` compatible so the eBPF program side can also use it.

**Milestone 1 tasks:**
- [x] Define `RawEvent` struct:
  ```rust
  pub struct RawEvent {
      pub pid: u32,
      pub ppid: u32,
      pub uid: u32,
      pub timestamp_ns: u64,
      pub cgroup_id: u64,
      pub session_id: u64,
      pub event_kind: EventKind,
      pub exe_path: ArrayString<EXE_PATH_CAP>,
      pub parent_exe: ArrayString<EXE_PATH_CAP>,
      pub cmdline: ArrayString<CMDLINE_CAP>,
      pub cwd: ArrayString<CWD_CAP>,
      pub calling_address: u64,
      pub flags: u8,
  }
  ```
- [x] Define `ClassifiedEvent`, `ThreatTag`, `Decision` and `AlertLevel`
- [x] Define `BehaviorReport` (output of Behavioral Observer)
- [x] Implement feature-gated `serde` serialization

**Implemented changes (v2 — denylist model):**
- [x] `ClassifiedEvent::bump(delta, tags)` ignores negative deltas (`delta.max(0.0)`) — scoring is monotonic.
- [x] Add `ThreatTag::KnownThreat` and `ThreatTags::KNOWN_THREAT` (bit `1 << 10`), set on every L0 hit.
- [x] Add `matched_rules: ArrayVec<ArrayString<32>, 8>` to `ClassifiedEvent`.
- [x] Doc-comment `Decision::Allow` as "no evidence of badness found", not "trusted".
- [x] Add `SandboxVerdict { Dirty, Clean, Timeout, Error }` and put it in `BehaviorReport`; `Decision::Alert(AlertLevel)` represents `Alert (low)`.
- [x] Add tags/bits: `UNRESOLVED`, `SANDBOX_TIMEOUT`, `EVENT_LOSS`, `NLP_UNAVAILABLE`, `CONTENT_TRUNCATED`.
- [x] Add `cgroup_id: u64` and `session_id: u64` to `RawEvent`; add meta-events `EventKind::EventLoss { count }` and `EventKind::HookHeartbeat`.
- [x] `ClassifiedEvent::bump` clamps the score to 1.0; unit coverage exists.
- [x] `score_band(score: f32) -> Band` uses the exact bands after rounding to 3 decimals; boundary tests exist.

**Added in v4 (implemented schema/API):** `RawEvent.parent_exe`; capacity constants
`EXE_PATH_CAP`, `CMDLINE_CAP`, `CWD_CAP` and truncation flags; `HASH_UNAVAILABLE`,
`CMDLINE_UNAVAILABLE`, `PARENT_UNKNOWN`, and `CRITICAL_HIT`; `Thresholds`;
`score_band_with_thresholds(score: f32, allow_threshold: f32, alert_threshold: f32) -> Band`;
and `Decision::Alert(AlertLevel)`. The daemon records `debug_mode` in
`LogEntryBody.extra_tags` when `debug_forward_all` is enabled.

**Done when:** `cargo test -p grabe-events` passes with default features and with `--no-default-features`.

**Crates:** `serde`, `arrayvec` (no_std fixed strings), `bitflags`

---

### `grabe-config` — Shared Configuration  *(G19, new in v3)*

**Purpose:** one typed, validated `config.toml` shared by the analyzer, policy, correlator,
sandbox and logger, so no crate hard-codes a weight or a threshold.

```toml
# config/config.toml   (every number is an INITIAL GUESS — tune with grabe-replay)
[routing]
allow_below = 0.2            # score <  0.2           -> Allow
detonate_up_to = 0.8         # 0.2 <= score <= 0.8    -> Detonate; above -> Alert
lockdown_alert_above = 0.5   # lockdown thresholds mode (plan D4)

[weights]
critical = 1.0
high = 0.8
medium = 0.5
l1_exe_outside_bundle = 0.3
l1_recent_exe = 0.2          # lands exactly on allow_below -> reaches Detonate (plan D13)
l2_bad_origin = 0.8
l3b_nlp = 0.5                # multiplied by confidence; Uncertain adds 0
sandbox_timeout = 0.2
event_loss = 0.2
content_truncated = 0.1
combine = "sum"              # sum | noisy_or  (result is always clamped to 1.0; plan D10)

[correlator]
windows_secs = [30, 300, 1800]
max_events_per_tree = 4096

[sandbox]
timeout_ms = 2000
max_detonations_per_min = 10

[logger]
rotate_hours = 24
rotate_mb = 50
retention_days = 30

[daemon]
drop_burst_per_min = 20
heartbeat_timeout_secs = 5
memory_ring_events = 4096
```

**Milestone 1 tasks:**
- [x] `Config` structs with `serde`, `#[serde(deny_unknown_fields)]`, defaults identical to the file above
- [x] `Config::load(&Path)` + `validate()` (weights in 0.0–1.0, `allow_below < detonate_up_to`, windows ascending, timeouts > 0)
- [x] Expose `grabe config check` through the CLI
- **Done when:** tests cover defaults parse, unknown key rejected, inverted thresholds rejected, out-of-range weight rejected.

**Crates:** `serde`, `toml`, `thiserror`

---
### `grabe-watcher` — Process Discovery & Version Detection  *(G1, G7)*

**Purpose:** Find the Tor Browser main process, read its bundle location and version, and
tell `grabe-daemon` when it starts or exits. The version is **audit context only** —
nothing is keyed on it and no lists are loaded per version.

**Milestone 1 tasks:**
- [x] Poll for a process named `firefox`, `firefox.real` or `tor-browser` whose binary sits in a Tor Browser bundle (`application.ini` found within 4 parent directories)
- [x] Pick the *main* process (the candidate whose parent is not itself a candidate)
- [x] Read the version from `application.ini` (sanitized before any use)
- [x] Emit `ProcessAttached { pid, exe, bundle_dir, version, parsed_version }` and `ProcessExited { pid }`
- [x] Re-attach after a restart; guard against PID reuse (compare process start time)
- [x] **v2 removal:** remove version-keyed known-good configuration and its dependency from `grabe-watcher`
- [x] Update `scanner.rs` to the `sysinfo` version pinned in the workspace (the process-refresh API changed after 0.30 — follow docs.rs)
- [ ] Verify discovery against a real Windows Tor Browser install (assumed layout `Browser\firefox.exe` + `Browser\application.ini` — confirm, and confirm which `Version=` value `application.ini` holds)

The watcher attaches to a discovered main process and reports its bundle directory. On Windows,
the interceptor also roots any process image inside that registered directory, so tree tracking
does not require a particular launcher PID to be available as a root (D14).

**Done when:** `cargo test -p grabe-watcher` passes on Windows and Linux, and with Tor
Browser running `cargo run -p grabe-watcher --example watch` prints `ATTACHED` with the
correct bundle path and version.

**Crates:** `sysinfo`, `tokio`, `semver`, `tracing`, `thiserror` (`notify` is not needed — polling handles restarts)

---

### `grabe-interceptor-linux` — eBPF Hooks  *(G10)*

**Purpose:** Attach eBPF programs to the `execve`, `execveat`, `openat`, and
`connect` syscall entry/exit points, filter by Tor Browser PID tree, and push
`RawEvent`s to userspace via a ring buffer.

> [!IMPORTANT]
> **G10 — Ring buffer design:** The eBPF ring buffer (`BPF_MAP_TYPE_RINGBUF`) has
> configurable size. If userspace is slow, events are dropped rather than blocking the
> kernel. The userspace reader must track and log drop counts. Backpressure is handled
> by rate-limiting the Analyzer if drops exceed a threshold (prefer slow detection over
> kernel instability).

**Milestone 0 — Enforcement-point spike (G12):**
- [ ] Write down what each mechanism can do (observe vs. hold/deny; table in `grabe-plan.md` §4.1.1) and record the choice in `grabe-plan.md` §12 D7/D8
- [ ] v1 is **observe-only** (tracepoints). Do not claim blocking or pre-execution detonation anywhere in the code or UI for v1
- [ ] Spike (Phase 4 input): BPF-LSM `bprm_check_security` denying by hash/path from a map; seccomp user-notify when grabe launches the browser

> [!IMPORTANT]
> **G14 — visibility loss.** A dropped event is a *finding*, not noise. The reader must emit
> `EventKind::EventLoss { count }` on every drop, and a kernel-side heartbeat counter must let the
> daemon notice a detached program within 5 s. A burst of drops is treated as a possible
> flood-to-evade attempt (`grabe-plan.md` §4.1.9).
**Milestone 1 tasks (eBPF program — `ebpf-programs/execve-tracer`):**
- [ ] Write eBPF tracepoint program for `sys_enter_execve`
- [ ] Filter by **cgroup/session id plus parent chain** (G15), not PID alone: orphaned and double-forked children must stay in scope; include the Tor daemon and pluggable transports. Put `cgroup_id` in the event
- [ ] Capture `(pid, ppid, cmdline, calling_address)` into ring buffer entry
- [ ] Handle argument truncation gracefully (cmdlines > 4096 bytes)

**Milestone 2 tasks (userspace loader — `grabe-interceptor-linux`):**
- [ ] Load and attach eBPF program using `aya`
- [ ] Read ring buffer in async loop, deserialize into `RawEvent`
- [ ] Track drop count; emit `RingBufferOverflow` metric
- [ ] Convert drops into `EventLoss` events and the heartbeat into `HookHeartbeat` events (G14)
- [ ] Expose a `tokio::sync::mpsc` channel of `RawEvent` to `grabe-daemon`
- [ ] **G8**: register `SIGTERM` / `SIGINT` handler to detach eBPF before exit

**Crates:** `aya`, `aya-bpf` (eBPF side), `aya-log`, `tokio`, `libc`

---

### `grabe-interceptor-win` — ETW Process Monitor  *(Windows)*

**Purpose:** Same role as `grabe-interceptor-linux` but using Windows-native APIs.
> [!WARNING]
> ETW is **observe-only**. This implementation uses ETW and does not use Detours; Windows
> enforcement remains a Phase 4 decision (`grabe-plan.md` D8).

**Implemented Windows ETW behavior:**
- `MonitorConfig` carries `root_pids: Vec<u32>` and `debug_all: bool`.
- A process image inside a registered bundle directory is an automatic root. Runtime
  controls `add_root` and `add_bundle_dir` are available; the daemon forwards watcher attach
  and configured bundle-path updates to the monitor.
- Dead or unqueryable requested roots are skipped and counted in `MonitorStats.roots_skipped`.
- Descendants of tracked processes remain in scope after a parent exits; process creation
  times are carried in ETW events and retained in the tracking records.
- Tracking keys are `(pid, creation_time)`. A start can inherit scope only from a tracked
  parent with an earlier creation time; before insertion, older entries for the starting PID
  are removed. Stops remove only the matching PID and creation time, preventing PID reuse from
  inheriting a prior process tree. The launcher timing was observed about one second in one run
  (attach 16:11:17.39, exit 16:11:18.38); this is a single-run observation.
- `debug_all` forwards all process starts and invalidates L1's outside-bundle assumption and
  replay tuning.
- `MonitorStats` exposes `events_seen`, `cmdline_unavailable`, `events_lost`, `path_unmapped`
  and `roots_skipped`.
- Known NT device paths are normalized to drive paths via `QueryDosDeviceW`; unmapped paths
  remain unchanged and are counted.
- ETW process-start events do not include command lines. A bounded best-effort process query
  follows; unavailable results set `RawEventFlags::CMDLINE_UNAVAILABLE`, which the Analyzer
  converts to `ThreatTags::CMDLINE_UNAVAILABLE`. Short-lived processes can therefore lose
  their command line (D15).
- `RawEvent.calling_address` remains `0`; L2 is unavailable through ETW.
- ETW session supervision emits `EventLoss` and `HookHeartbeat` events.

**Milestone 1 tasks:**
- [x] Subscribe to ETW `Microsoft-Windows-Kernel-Process` process start/stop events
- [x] Normalize Windows event fields into `RawEvent`
- [x] Register `SetConsoleCtrlHandler` to stop the ETW session on console shutdown
- [x] Track process tree scope and normalize NT device paths
- [ ] Add a second source for process command lines missed by the bounded lookup (D15)

**Crates:** `windows-sys`, `tokio`, `thiserror`, `tracing`

---

### `grabe-analyzer` — L0–L5 Classification Pipeline  *(G4, G11)*

**Purpose:** Score each `RawEvent` through the layers in `grabe-plan.md` §4.1.2 and
produce a `ClassifiedEvent`.

**Hard rules:** layers only **add** to the score; a `critical` hit sets the score to 1.0
and skips the remaining layers; there is no allow-list and no "known good" shortcut. The combined score is **clamped to 1.0** (`combine` from `grabe-config`, default `sum`); a layer that cannot run adds a tag and a small configured weight, never silence. A
missing threat file means "no rules of that kind", never an error.

**Implemented layers:** L0 executable hashes and `process_spawn` structural rules; L1
executable provenance; L3a command-line patterns. L2, L3b, L4 and L5 are not implemented.
`FileWrite` and `SocketConnect` L0 path/IOC rules load and validate but are deferred because
`RawEvent` has no `target` field (D16). No interceptor currently emits those kinds.

`AnalyzerContext` currently contains `bundle_dir: Option<PathBuf>`. `Analyzer::new` accepts
`Config`, `AnalyzerContext` and `Arc<ThreatSet>`; `Analyzer::set_context` replaces that
context when the watcher attaches. No `AnalyzerOptions` type is present.

L0 process-spawn structural rules require every populated matcher field to match (AND across
fields); alternatives in a field are ORed. A rule requiring `parent_exe` cannot match when the
parent path is empty and adds `PARENT_UNKNOWN` at zero weight. L0 hashes executables up to
64 MiB, caches by path, modification time and size, and adds `CONTENT_TRUNCATED` plus the
configured weight above that cap. Unreadable executables add `HASH_UNAVAILABLE` at zero weight.
L1 compares the executable against the bundle directory; Windows uses lexical,
case-insensitive path comparison. L1's outside-bundle signal is invalid in `debug_all` /
`debug_forward_all` mode.

**Threat files** (`threats/`, global, not version-keyed). Regexes use TOML *single-quoted*
literal strings so backslashes need no escaping:

The shipped pattern list currently uses `P001` through `P060`; pattern entries have `id`,
`category`, `regex` and `weight` fields.

```toml
# threats/hashes.toml                                   (L0)
[[hash]]
id = "H001"
sha256 = "<64 hex characters>"
name = "short description"
source = "advisory or report reference"
severity = "critical"          # critical | high | medium

# threats/structural.toml                               (L0)
[[rule]]
id = "S001"
description = "Browser process directly spawned a shell"
kind = "process_spawn"         # process_spawn | file_write | socket_connect
parent_exe = ['(?i)[\\/](firefox|firefox\.real|firefox\.exe|tor-browser)$']
exe        = ['(?i)[\\/](sh|bash|dash|zsh|cmd\.exe|powershell\.exe|pwsh\.exe)$']
weight = 0.6                   # 0.0–1.0, added to the score
severity = "high"              # critical | high | medium  (critical: score 1.0, short-circuit, never suppressible)
tags = []                      # KNOWN_THREAT is added automatically on every L0 hit

[[rule]]
id = "S002"
description = "Executable launched from a temporary or world-writable location"
kind = "process_spawn"
exe = ['^/tmp/', '^/var/tmp/', '^/dev/shm/', '(?i)\\Temp\\']
weight = 0.5
severity = "medium"

[[rule]]
id = "S003"
description = "Write to a persistence location"
kind = "file_write"
path = ['^/etc/cron', '/var/spool/cron/', '/\.config/autostart/', '/\.(bashrc|profile|zshrc)$']
weight = 0.7
severity = "high"
tags = ["PERSISTENCE"]

# threats/iocs.toml                                     (L0)
[[ioc]]
id = "I001"
kind = "cidr"                  # ip | cidr | domain
value = "203.0.113.0/24"       # documentation range — example only
source = "reference"
severity = "high"

# threats/patterns.toml                                 (L3a)
[[pattern]]
id = "P001"
category = "download_exec"     # reverse_shell | download_exec | persistence | recon | obfuscated | exfil | priv_esc
regex = '(?i)\b(curl|wget)\b[^|;&]*\|\s*(sh|bash)\b'
weight = 0.7

# threats/sequences.toml                                (L4 + correlator)
[[sequence]]
id = "Q001"
description = "Download, make executable, run (same path) within the window"
window_secs = 300
steps = ["download", "make_executable", "exec_same_path"]   # step names are defined by the correlator
weight = 0.9
```

`severity` is required on every L0 rule. For hashes/IOCs it maps to a score; for structural rules it is metadata (the rule's `weight` is added) except `critical`, which sets 1.0 and short-circuits: `critical` → 1.0 and short-circuit,
`high` → 0.8, `medium` → 0.5 (values live in `config.toml` under `[weights]`).
All weights shown are **initial guesses to be tuned on recorded benign sessions.**

**Milestone 0 — Threat-list loader (`threats` module):**
- [x] `ThreatSet::load_dir(&Path) -> Result<(ThreatSet, LoadReport), ThreatError>`: parse all five files, compile every regex once, validate ids are unique, **all-or-nothing**
- [x] Return the SHA-256 and byte size of every loaded file in `LoadReport` for caller-side auditing
- [x] Hot-reload (`notify`, 500 ms debounce): swap the active set atomically (e.g. `tokio::sync::watch<Arc<ThreatSet>>`). On an invalid reload keep the previous set and emit an error event
- [x] Unit tests: valid directory loads; bad regex rejected; duplicate id rejected; missing file = empty; invalid reload keeps the old set
- **Done when:** `cargo test -p grabe-analyzer threats` passes.

**Milestone 0b — Scoring core:**
- [x] One `Scorer` used by active layers: `add(delta, tags, rule_id)` ignores negatives and NaN, combines by `config.weights.combine`, clamps to 1.0
- [x] `score_band_with_thresholds()` (from `grabe-events`) is the **only** place the bands are interpreted; compare after rounding to 3 decimals
- [ ] A layer that cannot run (`NLP_UNAVAILABLE`, unreadable maps, `EVENT_LOSS` in the tree) adds its tag and configured weight
- **Done when:** tests cover monotonicity, clamp, boundaries 0.199 / 0.2 / 0.8 / 0.801, and "missing layer never lowers the score".
**Milestone 1 — L0 (Known threats):**
- [x] Hash the executable: on Linux read `/proc/<pid>/exe`; on Windows open the image path. Cache by `(path, modification time, size)`; files over 64 MiB receive `CONTENT_TRUNCATED` and the configured weight
- [x] Match process-spawn structural rules. File-write structural rules and IP/CIDR/domain IOCs are loaded and validated but not evaluated until event targets exist
- [x] Every evaluated hit adds its weight, its rule id to `matched_rules`, and `KNOWN_THREAT`; critical hits add `CRITICAL_HIT`
- **Done when:** each shipped rule has at least one positive and one negative test fixture.

**Milestone 2 — L1 (Provenance):** signals only, never negative.
- [x] Executable path outside the detected bundle directory: configured `weights.l1_exe_outside_bundle` (default 0.3)
- [x] Executable file created or modified in the last 10 minutes: configured `weights.l1_recent_exe` (default 0.2)
- [x] Weights come from `config.toml` `[weights]` (`l1_exe_outside_bundle`, `l1_recent_exe`)
- **Done when:** tests cover inside-bundle (no score), outside-bundle, and recent-file cases.

**Milestone 3 — L2 (Call Context / Memory Map)  *(G4)*:**

> [!NOTE]
> The Interceptor captures `calling_address` (the return address of the syscall
> instruction). The Analyzer reads the process's memory map (`/proc/<pid>/maps` on Linux,
> `VirtualQueryEx` on Windows) and flags the call when the address is in **anonymous**
> memory, a region that is **writable and executable**, a mapping whose path ends in
> `(deleted)` or starts with `memfd:`, or (Windows) executable memory that is not an
> image mapping. A file-backed region is *not* proof of safety: it adds nothing.

- [ ] Parse `/proc/<pid>/maps` into `Vec<MemRegion { start, end, path, perms }>`
- [ ] Flag the call origin per the rules above (`weights.l2_bad_origin`, default +0.8, tag `INJECTED_CODE`)
- [ ] Cache maps per PID (invalidate on re-exec)
- [ ] Windows: `VirtualQueryEx` + `GetMappedFileNameW`
- **Done when:** unit tests run against fixture maps files (anonymous, rwx, deleted, memfd, normal).

**Milestone 4 — L3a (Argument regex):**
- [x] Load `threats/patterns.toml` via the shared loader; patterns are compiled during load
- [x] Map categories to `ThreatTags`; each match adds its weight
- **Done when:** each pattern has a positive and a negative fixture, including a 4096-byte hostile input.

**Milestone 5 — L3b (NLP wire-up):**
- [ ] Call `grabe-nlp` through an async channel and receive `NlpResult { category, confidence }`
- [ ] Add `confidence × weights.l3b_nlp` to the score; `NlpResult::Uncertain` adds nothing; the `BENIGN` category adds **0** and never lowers anything
- [ ] If the model is missing or fails to load: add tag `NLP_UNAVAILABLE` and `0`, and tell the daemon so the tray turns yellow

**Milestone 6 — L4 (Known-bad sequencing):**
- [ ] Evaluate single-event ordering hints from `threats/sequences.toml` using a small per-PID state (e.g. exec of a path written moments earlier)
- [ ] Full multi-event chains are the Temporal Correlator's job — share the rule file, not the code

**Milestone 7 — L5 (Learned profile) — Phase 5, off by default (`--enable-l5`):**
- [ ] Exponential moving average of event frequency per event type per process tree; deviation > 3σ adds to the score
- [ ] Learn only from events whose final score is < 0.2, and never while an alert is open (grabe-plan §12 D2)

**Milestone 8 — Script-content inspection (G16):**
- [ ] For a `ProcessSpawn` whose target is an interpreter + script file, or any file written by the tree inside the Correlator window, read at most 64 KiB from the exec'd path / open fd (not by re-resolving the path)
- [ ] Feed the text to L3a and L3b with `source = "script"`; treat it strictly as data (never a shell, never a format string)
- [ ] Binary files: hash only (L0). Oversize: add `CONTENT_TRUNCATED` and its weight
- **Done when:** fixtures cover `sh /tmp/x` with `curl | sh` inside, a binary, an oversize file and a hostile file with prompt-injection text.
**Crates:** `regex`, `sha2`, `hex`, `serde`, `toml`, `dashmap`, `notify`, `semver`, `procfs` (Linux),
`windows-sys` (Windows), `tokio`, `tracing`, `thiserror`, plus `grabe-events`, `grabe-watcher` (bundle path) and `grabe-nlp`

---

### `grabe-nlp` — NLP Command Classifier

**Purpose:** Run the fine-tuned CodeBERT ONNX model locally. Expose an async API
that takes a command string and returns `NlpResult`.

**Milestone 1 tasks:**
- [ ] Integrate `ort` (ONNX Runtime Rust bindings) to load the quantized model
- [ ] Integrate `tokenizers` (HuggingFace Rust tokenizer) to tokenize input
- [ ] Implement `classify(cmd: &str) -> NlpResult` — target <5 ms on CPU
- [ ] Implement `classify_narrative(behavior_log: &[SyscallEvent]) -> NlpResult`
  for post-sandbox behavior report classification
- [ ] Thread-safe model handle (shared across async tasks via `Arc`)
- [ ] Fallback: if confidence < 0.6, return `NlpResult::Uncertain` → rely on other layers

**Crates:** `ort` (ONNX Runtime), `tokenizers`, `ndarray`, `tokio`, `tracing`

---

### `grabe-correlator` — Temporal Correlator

**Purpose:** Maintain a sliding-window event store per process tree and detect
dangerous compositions across time.

**Milestone 1 tasks:**
- [ ] Per-PID-tree ring buffer: `VecDeque<(Instant, ClassifiedEvent)>`
- [ ] Sliding window query: "all events in the last N minutes from this PID tree"
- [ ] Implement causal chain rules:
  - `wget/curl` → `chmod +x` → `exec` on same file path → escalate score
  - `write` to temp file → `exec` of that same file → re-analyze file content
- [ ] Cross-PID correlation: track parent-child PID relationships
- [ ] Entropy accumulation: sum sub-threshold scores within window
- [ ] Configurable window sizes from `config.toml`
- [ ] Track membership by cgroup/session + parent chain (G15); re-parented orphans stay in the tree
- [ ] When an `EventLoss` falls inside a window, mark open chains **incomplete** and add `weights.event_loss` — a gap is never treated as a clean stretch
- [ ] Hook for script-content inspection: request a bounded read of a file when a chain ends in an exec of a recently written path
- [ ] Cap memory with `correlator.max_events_per_tree`; on eviction record it

**Crates:** `tokio`, `dashmap`, `chrono`, `serde`

---

### `grabe-sandbox` — Process Jail + Behavioral Observer

**Purpose:** Run gray-zone commands in an isolated environment and record their
behavior for the NLP narrative classifier.

**Linux implementation:**
- [ ] `clone()` with `CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWNS | CLONE_NEWUSER`
  to create a new namespace
- [ ] Mount an overlay filesystem over the real root (`overlayfs`) for copy-on-write
- [ ] Apply `seccomp-bpf` filter inside the jail to block truly dangerous syscalls
  while still letting the command run (record the attempt, then deny)
- [ ] Attach a second eBPF program *inside* the jail to trace syscalls
- [ ] Collect into `BehaviorReport { syscalls: Vec<SyscallEvent>, files_accessed, net_attempts }`
- [ ] Detect sandbox-probing: flag any `CPUID` instruction, `/proc/cpuinfo` reads,
  or `clock_gettime` timing loops as `SANDBOX_EVASION`
- [ ] Time limit: kill jail after `sandbox.timeout_ms` (default 2 s); a timeout yields verdict `Timeout`, tag `SANDBOX_TIMEOUT` and `weights.sandbox_timeout`
- [ ] Verdicts: `Dirty | Clean | Timeout | Error` in `BehaviorReport`. **Only `Dirty` raises the decision; the others never lower it** and end as `Alert (low)` + `UNRESOLVED` (plan §4)
- [ ] Rate-limit detonations (`sandbox.max_detonations_per_min`) and log skipped ones
- [ ] Where possible mount the files the Correlator saw written into the jail so a dropped-file chain can run
- [ ] In v1 (observe-only) detonation is **post-hoc**; label it that way in the report

**Windows implementation:**
- [ ] Create a `Job Object` with network and filesystem restrictions
- [ ] Use `ETW` inside the job to trace process activity
- [ ] (Windows sandbox is a Phase 5 item — lower priority than Linux)

**Crates:** `nix` (Linux namespace/clone), `seccompiler` (seccomp-bpf rules),
`aya` (inner eBPF for syscall tracing), `overlayfs` (or manual mount via `nix`),
`tokio`, `tempfile`

---

### `grabe-policy` — Policy Engine

**Purpose:** Take a `ClassifiedEvent` (score, tags, optional `BehaviorReport`) and produce
a `Decision`. `Allow` means "no evidence of badness", not "trusted".

**Implemented policy API:** `PolicyOptions { sandbox_enabled, block_mode, lockdown }` controls
runtime behavior. `DecisionInfo { decision, extra_tags, suppressed_by }` carries policy tags
without mutating the input `ClassifiedEvent`. v0.1 constructs policy with the default options,
so `sandbox_enabled` is false and gray-zone events become `Alert(Low)` plus `UNRESOLVED`.

**Milestone 1 tasks:**
- [x] Route with config thresholds; critical events are detected by `CRITICAL_HIT` and alert without detonation
- [x] With no sandbox enabled, gray-zone events yield `Alert(Low)` tagged `UNRESOLVED`; they never become `Allow`
- [x] Tests cover bands, boundaries, verdicts, no-sandbox behavior and critical hits
- [ ] Custom deny rules: regex on `cmdline`, `exe_path`, `cwd`, `tags`

**Milestone 2 — Suppressions (G6, replaces the v1 allow-list feedback loop):**

```toml
# suppressions.toml  (written by `grabe allow`, hot-reloaded)
[[suppression]]
id = "U001"
event_id = 1234                      # the event that prompted it
exe_path = "/opt/example/helper"     # exact
cmdline_sha256 = "<64 hex>"          # exact (hash of the full command line)
parent_exe = "/opt/example/main"     # exact
created = "2026-11-17T10:00:00Z"
expires = "2026-12-17T10:00:00Z"     # default created + 30 days, maximum 90
note = ""
```
- [x] A suppression changes only the `Decision` (to `Allow`) and records `suppressed_by`; the true score stays in the event log
- [x] **Never** suppress an event with a `CRITICAL_HIT` tag or the `SANDBOX_EVASION` tag
- [x] All three fields match exactly and the suppression must not be expired; expired entries are ignored on load. At match time, empty/unknown or unavailable command-line/parent fields and truncated matched fields prevent a match. Loading rejects empty executable paths or parent executables, hashes of empty command lines, malformed hashes, or invalid lifetimes.
- [x] Writes are atomic (write a temp file, then rename) because the CLI and the daemon share the file
- [x] `grabe allow` additionally refuses `CRITICAL_HIT`, `SANDBOX_EVASION`, empty or unavailable command lines, empty or unknown parent executables, and truncated match fields before creating a suppression.
- **Done when:** tests cover exact match, one-field mismatch, expiry, and the two never-suppress cases.

**Crates:** `toml`, `serde`, `regex`, `notify`, `sha2`, `hex`, `chrono`, `tokio`

---

### `grabe-logger` — Audit Logger

**Purpose:** Write every event + decision to a tamper-evident append-only JSONL log.

**Implemented record types:** `LogRecord::Event(LogEntryBody)`, `EventLoss`, `DaemonRestarted`,
`HookHeartbeatLost`, `NlpUnavailable`, `ThreatListLoaded` and `ThreatListRejected`.
The public `LogLine` shape is `{ seq, record, prev_hmac, hmac }`; event payload fields are in
`LogEntryBody`.

**Milestone 1 tasks:**
- [x] Write `LogLine { seq, record, prev_hmac, hmac }` as JSONL; event detail is in `LogEntryBody`
- [x] Sign lines with HMAC-SHA256 using a random 32-byte key from `getrandom`; never derive it from the machine id
- [x] On Unix, key and log files use mode `0600`; Windows key ACL validation is not implemented. Same-user code may read the key (D17)
- [x] Record event and meta records; `grabe log verify` checks the chain, gaps and reordering
- [x] Rotate by size (default 50 MiB) or age (default 24 hours); apply retention (default 30 days)
- [x] `grabe log tail` (via CLI) reads JSONL segments
- [x] Continue sequence numbers across restarts and keep them below 2^53
- [x] Record threat-list loads and rejected reloads with file digests
- [x] `verify_dir` accepts the oldest segment's `prev_hmac` as a trusted anchor after whole-segment retention; external checkpoints are needed to detect trailing-line deletion (D11)
- [x] A write error marks the logger broken. The daemon keeps a bounded in-memory ring, reopens the logger and flushes pending records in order; overflow is counted and logged as `EventLoss`.

**Crates:** `hmac`, `sha2`, `serde_json`, `chrono`, `tokio-util` (codec for line framing)

---

### `grabe-daemon` — Main Binary  *(G2, G5, G8)*

**Purpose:** Wire all crates together; manage privilege separation, watchdog, and
graceful shutdown.

**v0.1 implementation:** the binary has `init` and `run` subcommands. `run` accepts
`--config`, `--threats`, `--data-dir`, `--mock-events`, `--debug-forward-all` and
`--bundle-dir`. On Windows it wires `MonitorEventSource` to ETW and the watcher; on
non-Windows platforms it uses `PendingSource` (Linux interceptor not wired). `debug_all`
adds the string `debug_mode` to `LogEntryBody.extra_tags`.

The daemon exposes `LogSink` for append/reopen/flush and `EventSource` for event input.
`MockSource` reads one `RawEvent` JSON object per JSONL line. `--mock-events` uses that
source for replay through the daemon pipeline; it is not the planned recorder or report
harness.

**Milestone 1 — Privilege separation (G2, not implemented):**
- [ ] Start as root/SYSTEM to load eBPF and set hooks
- [ ] After hooks are loaded, drop to a dedicated low-privilege `grabe` user
  (Linux: `setuid`/`setgid`; Windows: restricted token)
- [ ] eBPF ring buffer fd is inherited across the privilege drop — hooks stay active

**Milestone 2 — Self-protection watchdog (G5, not implemented):**
- [ ] Open a Unix domain socket at a known path, locked to the daemon PID
- [ ] Watchdog thread checks heartbeat every 500 ms
- [ ] If the daemon process is killed, the watchdog child re-spawns it
- [ ] The eBPF program stays loaded in the kernel even if userspace is restarted
  (eBPF programs outlive their loader — this is a safety property of eBPF)

**Milestone 3 — Graceful shutdown (G8, not implemented):**
- [ ] `SIGTERM` / `SIGINT`: flush logger, detach eBPF programs, close sockets, exit 0
- [ ] On abnormal exit: eBPF programs are automatically cleaned up by the kernel
  (they are reference-counted; when all fds close, the program is unloaded)

**Milestone 4 — Visibility & failure modes (G14, G18):**
Principle: **fail-open for enforcement, fail-loud for visibility** (`grabe-plan.md` §4.1.9).
- [x] Heartbeat monitor: if an event source expects heartbeat events and none arrives within `daemon.heartbeat_timeout_secs` after monitor start or after a heartbeat, alert and log `HookHeartbeatLost`
- [x] Drop-burst detector over `EventLoss`: above `daemon.drop_burst_per_min` raise an alert
- [ ] NLP unavailable → yellow status, `NLP_UNAVAILABLE` tag, keep running
- [x] Log write failure / disk full → alert, keep a bounded `daemon.memory_ring_events` ring, reopen and flush in order; record ring overflow as `EventLoss`
- [x] On restart log `DaemonRestarted` with the time gap
- [ ] The key file is opened before the privilege drop and its fd handed only to the logger task
- **Done when:** implemented visibility behavior is covered by daemon integration tests; privilege drop, watchdog, missing-model UI status and key-fd handoff remain unimplemented.
**Crates:** `tokio`, `tracing`, `tracing-subscriber`, `clap`, `anyhow`, `nix`
(Linux `setuid`), `windows-sys` (Windows restricted token), `signal-hook`

---

### `grabe-cli` — Command-Line Interface  *(G6)*

**Purpose:** User-facing commands for status, log review, and feedback.

| Command | What it does |
|---------|-------------|
| `grabe status` | Show key presence, log size/segments, last sequence/time and suppression count; daemon liveness is explicitly “not implemented yet” |
| `grabe log tail [-n N] [--follow] [--redact]` | Read the last JSONL records, optionally follow and redact displayed paths/onion names |
| `grabe log verify` | Verify log segments and print gaps/reordering plus the last sequence and HMAC |
| `grabe allow <event-id> [--days N] [--yes]` | Create an exact expiring suppression (default 30 days, max 90); asks unless `--yes`. Refuses critical/evasion, empty or unavailable command line, empty/unknown parent, and truncated fields |
| `grabe suppressions list` / `remove <id>` | Review or delete suppressions |
| `grabe threats check [--threats DIR]` | Validate `threats/` and print per-file hashes and rule counts |
| `grabe config check [--config FILE]` | Validate `config.toml` (thresholds, weight ranges, unknown keys) |
| `grabe version` | Show the grabe package version |

> The binary must be named `grabe` (`[[bin]] name = "grabe"` in the crate manifest);
> `grabe-ui` looks for it by that name (or the `GRABE_CLI` environment variable).
> The UI's current log parser also needs an update for `LogLine { seq, record, prev_hmac, hmac }`.

**Crates:** `clap`, `serde_json`, `tokio`, `crossterm` (terminal colors), `chrono`

---

### `grabe-replay` — Recorder & Evaluation Harness  *(G13, new in v3)*

**Purpose:** turn the guessed weights and thresholds into measured numbers. Binary name
`grabe-replay`. The crate is currently a placeholder; no `grabe-replay` recorder, replay CLI
or evaluation reports are implemented. The daemon's `--mock-events <JSONL>` input reads
`RawEvent` records but does not record live events.

**Recorder status:** planned. Intended design: record JSONL plus a sidecar metadata file,
replay with `filesystem_signals=false`, and refuse debug recordings. None of these recorder
behaviors are implemented yet.

**Milestone 1 — Recorder:**
- [ ] `grabe-replay record --out session.jsonl`: subscribe to `RawEvent`s from the daemon and write them as JSONL (opt-in, local only, `0600`)
- [ ] Optional redaction pass (onion hostnames, user names in paths) producing a shareable copy
- [ ] Record the Tor Browser version, grabe version and the SHA-256 of `threats/` and `config.toml` in a header line

**Milestone 2 — Replay:**
- [ ] `grabe-replay run --events <file>... --threats <dir> --config <file>`: pass every event through Analyzer + Policy offline and deterministically (NLP optional)
- [ ] Report: score histogram, **gray-zone rate** (share of events in `0.2..=0.8`), per-rule hit counts, benign events scoring ≥ 0.2 (false-positive candidates)
- [ ] `--compare a.toml b.toml` to show the effect of a weight or threshold change
- [ ] `--combine sum|noisy_or` to settle plan D10

**Milestone 3 — Corpora:**
- [ ] `corpus/benign/` (recorded sessions), `corpus/exploit/` (known payload fixtures), `corpus/heldout/` (novel payloads matching no rule or hash — never used for tuning)
- [ ] Report **detection rate** on `exploit/` and **miss rate** on `heldout/` (risk #13)
- **Done when:** a report can be produced from fixtures in CI and the held-out set is excluded from any tuning command.

**Crates:** `grabe-events`, `grabe-analyzer`, `grabe-policy`, `grabe-config`, `clap`, `serde_json`, `tracing`

---
### `grabe-ui` — Alert UI (Tauri)

**Purpose:** Show real-time alerts to the user as system tray notifications with
full event context.

The audit line shape is now `LogLine { seq, record, prev_hmac, hmac }` with an
`Event` payload inside `record`; the UI parser needs an update for this shape.

**Milestone 1 tasks:**
- [ ] Tauri app with system tray icon (green/yellow/red status)
- [ ] On `Alert` event: pop a native notification with:
  - Command that triggered the alert
  - Threat tags (`REVERSE_SHELL`, etc.)
  - Score
  - Two buttons: **Allow once** / **Suppress (30 days)**
- [x] "Suppress" runs `grabe allow <event-id>` (creates an exact, expiring suppression) — scaffolded as "Always allow"; rename the label
- [x] Scaffold lives in `crates/grabe-ui/`; its README lists what changes as other crates land

**Crates (Rust):** `tauri`, `tauri-plugin-notification`, `tokio`, `serde_json`
**Frontend:** Vanilla JS + minimal CSS (no framework needed for this UI size)

---

## Part 3 — NLP Training Pipeline  *(G9)*

Python project at `nlp-pipeline/`. Independent of the Rust codebase.
Output: a quantized ONNX model file deployed into the Rust crates.

### Step 1 — Dataset Collection (`collect_dataset.py`)

Sources for **malicious** samples:
- [GTFOBins](https://gtfobins.github.io/) — shell escape and exploit techniques
- [ExploitDB](https://www.exploit-db.com/) — shellcode and one-liners
- Red-team repositories (public): `PayloadsAllTheThings`, `SecLists`
- CTF writeups (grep for `bash -c`, `python -c`, `curl | sh` patterns)

Sources for **benign** samples:
- Tor Browser source code (helper script invocations)
- Firefox ESR subprocess patterns (from `about:processes` telemetry, public)
- General Linux administration commands (safe baseline)

Target dataset size: **50,000+ labeled samples** (80/10/10 train/val/test split)

### Step 2 — Labeling (`label_dataset.py`)

Each sample gets one or more labels from:
`BENIGN | REVERSE_SHELL | DATA_EXFIL | DOWNLOAD_EXEC | PERSISTENCE | RECON | OBFUSCATED | PRIV_ESC`

Multi-label (one command can be both `OBFUSCATED` and `DOWNLOAD_EXEC`).
`BENIGN` is a training label only: at inference it contributes **0** and never lowers a score.
Include **mimic samples** — attacker commands styled as Tor/Firefox helper invocations — so the
model cannot learn "looks like a Tor helper = safe". Keep a **held-out family** of payload
styles out of training and report the miss rate on it (feeds `grabe-replay` `corpus/heldout/`).

### Step 3 — Training (`train.py`)

```python
# Base model: microsoft/codebert-base (shell-aware tokenization)
# Fine-tune with multi-label binary cross-entropy loss
# Adversarial training: add synonym substitution and encoding variants
#   to make model robust against evasion attempts
```

### Step 4 — ONNX Export (`export_onnx.py`)

```python
# Export via HuggingFace Optimum
# Quantize to INT8 for CPU inference speed (<5 ms target)
# Output: grabe_nlp_model.onnx + tokenizer.json
# Deploy into: crates/grabe-nlp/assets/
```

### Step 5 — Evaluation (`evaluate.py`)

Metrics tracked:
- Per-class F1, precision, recall
- Adversarial robustness: test against base64, hex, variable-indirection obfuscation
- Inference latency: p50 / p99 on CPU

### Python Libraries

```
# requirements.txt
transformers==4.40.0          # CodeBERT fine-tuning
datasets==2.19.0              # Dataset loading and management
torch==2.3.0                  # Training backend
optimum[onnxruntime]==1.19.0  # ONNX export + quantization
evaluate==0.4.1               # F1/precision/recall metrics
scikit-learn==1.4.2           # Confusion matrix, stratified split
pandas==2.2.2                 # Dataset manipulation
tqdm==4.66.4                  # Training progress bars
rich==13.7.1                  # Pretty CLI output
accelerate==0.30.1            # Multi-GPU / fp16 training support
```

---

## Part 4 — Rust Dependencies

**Rule:** the root `Cargo.toml` `[workspace.dependencies]` is the **only** place versions
live. Crates use `name = { workspace = true }`. This table lists *purpose*, not versions.

| Group | Crates | Purpose |
|-------|--------|---------|
| Runtime | `tokio`, `tokio-util`, `anyhow`, `thiserror`, `tracing`, `tracing-subscriber` | Async runtime, errors, logging |
| Serialization & config | `serde`, `serde_json`, `toml`, `arrayvec`, `bitflags` | Events, config, threat lists, fixed-size `no_std` strings |
| Crypto & integrity | `sha2`, `hmac`, `hex`, `getrandom` | File hashing (L0), HMAC log signing, random log key |
| Analysis | `regex`, `dashmap`, `semver`, `sysinfo`, `notify`, `chrono` | Matching, concurrent state, process discovery, hot-reload, timestamps |
| Linux | `aya`, `aya-log`, `libc`, `nix`, `procfs`, `seccompiler`, `signal-hook` | eBPF, namespaces/sandbox, `/proc` parsing, signals |
| Windows | `windows-sys` | ETW, memory APIs, job objects (enable only the features each crate uses) |
| NLP runtime | `ort`, `tokenizers`, `ndarray` | ONNX inference |
| UI & CLI | `clap`, `crossterm`, `tauri`, `tauri-plugin-notification`, `tempfile` | CLI, tray app, sandbox temp files |

**Special cases**
- `aya-bpf` was renamed **`aya-ebpf`**. The eBPF program (`ebpf-programs/execve-tracer`) is outside the workspace with its own manifest and depends on `grabe-events` by path with default features off.
- `ort` is a pre-release (`2.0.0-rc.x`) and requires a specific `ndarray` version — check ort's own manifest before pinning.
- `grabe-events` keeps `serde` as a crate-local dependency with default features off so it stays `no_std`.
- `sha2` and `hmac` must come from the same RustCrypto generation; the root file pairs them.
- `windows` and `etw-rs` are not used unless `windows-sys` proves insufficient.

---

## Part 5 — Build Order & Milestone Map

```
Done         grabe-events              Shared schema, capacities, tags and routing functions.
Done         grabe-watcher             Tor Browser discovery and bundle/version reporting.
Done         grabe-config              Typed config.toml + validation.
Pending      grabe-interceptor-linux   eBPF process events; not implemented or wired.
Done         grabe-interceptor-win     ETW process-start events, bundle-path roots and process-tree tracking.
Done         enforcement decisions    Observe-only behavior, Windows tree rules, EventLoss and heartbeat.
Partial      grabe-analyzer            L0 process-spawn hashes/structural, L1 and L3a; other layers deferred.
Done         grabe-policy              Alert-only routing and suppression support.
Done         grabe-logger              HMAC-signed JSONL, rotation and verification.
Pending      grabe-replay (record)     Recorder is not implemented; no `grabe-replay record` command exists.
Partial      grabe-daemon (v0.1)       Windows ETW → analyzer → policy → logger; Linux uses PendingSource.
Done         grabe-cli                 `grabe status`, log, config, threats, suppression and version commands.
Pending      grabe-replay (replay)     Replay reports and weight tuning are not implemented.

             ── v0.1 release: log-only, no sandbox, no NLP ──

Week 9–12    nlp-pipeline/     Collect dataset, train, export ONNX.
Week 12–13   grabe-nlp         Wire ONNX model into Rust.
Week 13–14   grabe-analyzer (L3b) Add NLP as L3b layer.
Week 14      grabe-analyzer (L3c)      Script-content inspection (Milestone 8).
Before       grabe-events/analyzer     Add `RawEvent.target` and file/socket event sources; enable deferred L0 file-write and socket matching (D16).
Week 14–16   grabe-correlator  Temporal Correlator with sliding window.

             ── v0.2 release: NLP + temporal correlation ──

Week 16–20   grabe-sandbox     Process jail + Behavioral Observer (Linux only).
Week 20–21   grabe-analyzer (L2) Memory map call-origin check.
Week 21–22   grabe-ui          Tauri alert UI.
Week 22–24   grabe-daemon (v2) Privilege separation + self-protection watchdog.
Week 24      grabe-daemon (v2.1)       Visibility & failure modes (Milestone 4) — move earlier if hooks ship earlier.
Week 24      grabe-cli (G6)    `grabe allow` CLI side (the suppression store and matching ship earlier with grabe-policy Milestone 2) + hot-reload.

             ── v0.3 release: full detection stack, Linux ──

Week 25+     Windows sandbox, macOS ESF port, L5 learned-profile anomaly detection (L4 already ships via `sequences.toml`); Phase 4: enforcement mechanism + held-out miss-rate report.
```

---

## Part 6 — Repository Bootstrap Commands

```bash
# 1. Create workspace
cargo new --lib grabe
cd grabe

# 2. Create all crates
cargo new --lib crates/grabe-events
cargo new --lib crates/grabe-watcher
cargo new --lib crates/grabe-interceptor-linux
cargo new --lib crates/grabe-interceptor-win
cargo new --lib crates/grabe-analyzer
cargo new --lib crates/grabe-nlp
cargo new --lib crates/grabe-correlator
cargo new --lib crates/grabe-sandbox
cargo new --lib crates/grabe-policy
cargo new --lib crates/grabe-logger
cargo new --lib crates/grabe-config
cargo new --bin  crates/grabe-replay   # set [[bin]] name = "grabe-replay"
cargo new --bin  crates/grabe-daemon
cargo new --bin  crates/grabe-cli      # set [[bin]] name = "grabe" in its manifest
# crates/grabe-ui is a Tauri crate — see crates/grabe-ui/README.md

# 2b. Known-threat lists (denylist)
mkdir threats
mkdir config                           # config/config.toml (see grabe-config)

# 3. Set up NLP pipeline
cd nlp-pipeline
python -m venv .venv
source .venv/bin/activate   # or .venv\Scripts\activate on Windows
pip install -r requirements.txt
```
