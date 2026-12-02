# grabe-analyzer

> **Layer 1 (L1) + Layer 3a (L3a) classification pipeline for intercepted process events.**

---

## Overview

`grabe-analyzer` is the classification heart of grabe.  It receives a [`RawEvent`] from
the interceptor crate, runs it through each active detection layer in sequence, and
returns a [`ClassifiedEvent`] with an accumulated threat score (0.0 → 1.0) and a set of
[`ThreatTags`].

The score is used by `grabe-policy` to route the event:

| Score range | Action |
|-------------|--------|
| < 0.2       | Allow (fast path) |
| 0.2 – 0.8   | Detonate (send to sandbox — Phase 3+) |
| > 0.8       | Alert (or Block if `--block-mode` is on) |

---

## Active layers (v0.1 / Phase 1)

### L1 — Binary Identity (`src/l1.rs`)

Hashes the spawned executable on disk with **SHA-256** and compares it against the
version-pinned allowlist loaded by `grabe-watcher`.

| Situation | Score Δ | Tags added |
|-----------|---------|-----------|
| Hash matches allowlist entry | 0.0 | — |
| Hash **mismatches** allowlist entry | +0.90 | `INJECTED_CODE` |
| Binary not in allowlist (no entry) | 0.0 | — (not L1's concern) |
| Generic allowlist (no `[[binary]]` entries) | 0.0 | — (skipped) |
| File unreadable at hashing time | +0.15 | — |

> [!IMPORTANT]
> L1 only fires when the allowlist contains `[[binary]]` entries with known SHA-256
> hashes. The `generic.toml` fallback has **no entries** (hashes differ per version/arch),
> so L1 is effectively skipped under the generic list.  This is intentional — better to
> miss the check than to generate constant false-positives.

**Bypass scenario L1 catches:**
> An attacker renames their malicious binary `tor-browser-crash-reporter` to pass a
> name-only check. The hash of the file doesn't match the hash in the allowlist →
> `INJECTED_CODE` (+0.90).

---

### L3a — Argument Regex Signatures (`src/l3a.rs`)

Loads a set of Rust regular expressions from [`patterns/signatures.toml`](../../../patterns/signatures.toml)
(at workspace root) and matches them case-insensitively against `RawEvent.cmdline`.

**All matching rules fire** (no early exit). Scores accumulate and are clamped to 1.0
by [`ClassifiedEvent::bump`].

#### Rule categories and their `ThreatTags`

| `category` in TOML | Rust `ThreatTags` variant | What it covers |
|--------------------|--------------------------|----------------|
| `reverse_shell`    | `REVERSE_SHELL`          | Outbound interactive shells (`bash /dev/tcp`, netcat, Python socket) |
| `data_exfil`       | `DATA_EXFIL`             | Credential/file reads piped to curl/wget/nc |
| `download_exec`    | `DOWNLOAD_EXEC`          | `curl URL \| sh`, `wget` → `chmod +x` → exec |
| `persistence`      | `PERSISTENCE`            | crontab, systemd units, registry Run keys |
| `recon`            | `RECON`                  | `id`, `uname -a`, `/etc/passwd` reads, SUID search |
| `obfuscated`       | `OBFUSCATED`             | base64 eval, PowerShell `-EncodedCommand`, hex escapes |
| `priv_esc`         | `PRIV_ESC`               | `sudo bash`, SUID chmod, pkexec, Windows runas |

> [!NOTE]
> L3a is **deterministic** for known patterns (~55% of the argument space per the design
> doc). Obfuscated variants that evade regex are caught by L3b (NLP) in Phase 2.

#### Hot-reload

`grabe-daemon` watches `patterns/signatures.toml` via `notify`. When the file changes,
it calls `SignatureSet::load()` and replaces the `Arc` inside `Analyzer` via
`set_signatures()`. In-flight events finish with the old rule set; subsequent events use
the new one. **No daemon restart required.**

---

## Stubbed layers (Phase 2 and beyond)

These layers are intentionally left as `// TODO` in `lib.rs` so the call site in
`Analyzer::classify()` documents the future pipeline shape:

| Layer | Phase | What it will do |
|-------|-------|-----------------|
| **L2** | 3 | Read `/proc/<pid>/maps` (Linux) or `VirtualQueryEx` (Windows); flag syscalls from anonymous/writable memory regions as `INJECTED_CODE` |
| **L3b** | 2 | Call `grabe-nlp` (CodeBERT ONNX model) on `cmdline`; adds NLP confidence × weight to score |
| **L4** | 2 | Behavioral-sequencing state machine: flag spawns that arrive in an unexpected Tor Browser lifecycle state |
| **L5** | 5 | Exponential-moving-average anomaly detector: flag events that deviate > 3σ from the documented process baseline |

---

## File layout

```
crates/grabe-analyzer/
├── Cargo.toml
├── src/
│   ├── lib.rs      ← Analyzer struct, classify(), layer wiring
│   ├── l1.rs       ← Binary hash identity check
│   └── l3a.rs      ← Argument regex signature matching
└── ANALYZER.md     ← This file

patterns/
└── signatures.toml ← L3a rule definitions (workspace root)
```

---

## Usage from `grabe-daemon`

```rust
use grabe_analyzer::Analyzer;
use std::sync::Arc;
use std::path::Path;

// On daemon startup:
let mut analyzer = Analyzer::new(Some(Path::new("patterns/signatures.toml")))?;

// ProcessAttached carries process and bundle metadata plus sanitized version
// context; it does not provide version-keyed analyzer configuration.

// On each RawEvent from the interceptor:
let classified = analyzer.classify(next_event_id(), raw_event);

// Pass to policy engine:
policy.decide(&classified);
```

---

## Modifying the signature rules

Edit [`patterns/signatures.toml`](../../../patterns/signatures.toml).  The daemon
hot-reloads the file automatically.  Each rule follows this schema:

```toml
[[rule]]
id          = "unique_snake_case_id"      # used in logs and grabe-allow overrides
category    = "reverse_shell"             # see category table above
score       = 0.85                        # 0.0–1.0; added to event score on match
pattern     = 'bash\s+-i\s*>&\s*/dev/tcp/' # Rust regex, case-insensitive
description = "Human-readable note"
```

> [!TIP]
> - Scores for high-certainty patterns: **0.70 – 0.90**
> - Scores for ambiguous / recon signals: **0.20 – 0.40** (the temporal correlator
>   accumulates these across events, so individual scores can be low)
> - Test your regex locally: `echo 'your command' | grep -P 'your pattern'` or use
>   the Rust `regex` crate playground at <https://regex101.com/?flavor=rust>.

> [!CAUTION]
> Avoid broad patterns that match common benign commands (`ls`, `cp`, `mv`).
> A false-positive that blocks a Tor Browser utility crashes the browser.
> Always add a matching test to `l3a.rs` before deploying a new rule.

---

## Running the tests

```bash
# From workspace root:
cargo test -p grabe-analyzer

# With output:
cargo test -p grabe-analyzer -- --nocapture
```

The test suite covers:
- L1: hash match / mismatch / unreadable file / no allowlist entries
- L3a: individual rule matches, benign non-match, multi-rule score accumulation,
  case-insensitivity, PowerShell detection
- `Analyzer::classify()` integration: clean event, allowlist pass-through

