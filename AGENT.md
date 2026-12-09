# grabe, rules for AI agents
- Read only the section of implementation_plan.md for the crate you work on.
- Versions live only in the root Cargo.toml [workspace.dependencies].
  Never downgrade or add dependencies without asking.
- Never write APIs of fast-moving crates from memory (aya, ort, tauri,
  sysinfo, notify, windows-sys, regex). Check docs.rs for the pinned version.
- Run `cargo check -p <crate>` after every edit. Format with
  `cargo fmt -p <crate>`, never `cargo fmt --all`.
- Before finishing: cargo clippy -p <crate> -- -D warnings and
  cargo test -p <crate>. Report the real output, never claim a pass.
- Scoring is raise-only: layers only ADD to the score (delta >= 0). No
  allowlist, no "known good" shortcut. Only a critical hit short-circuits.
- All score arithmetic goes through the Scorer. No hard-coded weights,
  thresholds or bands; they come from grabe-config.
- All event text (cmdline, paths) is attacker-controlled: never panic on it,
  never pass it to a shell.
- If a task is ambiguous or needs a schema change, STOP and ask.
- Do not touch crates other than the ones named in the task. Exception: a new
  tunable value goes into grabe-config (that key only, with default,
  validation and tests). Mention it in the report.
- Work through numbered items in order. Finish each one completely, with its
  tests, before starting the next. If you cannot finish all of them, stop
  after a COMPLETE item and list what is left. Never report a task as done if
  any requested test or item is missing.
- End every report with a checklist: each numbered item marked DONE or NOT
  DONE, followed by the real output of fmt, clippy, test and check --workspace.