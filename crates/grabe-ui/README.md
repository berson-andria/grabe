# grabe-ui

Tray app + alert window (Tauri 2, vanilla JS). Run from the workspace root:

```
cargo run -p grabe-ui -- --demo                 # fake alerts, no daemon needed
cargo run -p grabe-ui -- --log-dir <dir>        # tail real audit logs
```

Tray: green = no open alerts, yellow = events under review (Detonate) or log
unreadable, red = open Alert/Block. Alert/Block also pop a notification + window.

## Data flow today

```
grabe-daemon -> grabe-logger (JSONL files) --tail--> grabe-ui --spawn--> `grabe allow <id>`
```

## Integration points (update as crates land)

| When this exists            | Change in grabe-ui |
|-----------------------------|--------------------|
| grabe-logger (`LogEntry`)   | Replace `LogLine` in `src/alert.rs` with it; sync `default_log_dir()` with the logger's default |
| grabe-cli (`grabe allow`)   | Name the bin `grabe` (`[[bin]] name = "grabe"`); `resolve_cli()` in `src/main.rs` finds it |
| grabe-daemon IPC socket     | Replace the log tail with a socket/named-pipe stream (add `tokio`); keeps `ingest()` as is |
| grabe-watcher events (via daemon) | Add "Tor Browser attached/not running/generic allowlist" to the tray status (`status_from`) |
| grabe-cli `block-mode`      | Add a tray menu toggle that shells out to `grabe block-mode on/off` |
| grabe-policy                | Show which rule fired in the card (add a field to `Alert`) |

Security note: alert text is attacker-influenced. `display_safe()` strips control and
bidi characters in Rust, and `ui/app.js` only uses `textContent`. Keep it that way.
