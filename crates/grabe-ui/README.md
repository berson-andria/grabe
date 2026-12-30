# grabe-ui

grabe-ui opens a centered dashboard window at startup; closing it with X quits
the app. Use `--tray-only` to start hidden and keep the app in the tray when X
is clicked. Left-clicking the tray icon toggles the dashboard, and the tray menu
offers Open dashboard and Quit. `--demo` adds fake alerts for trying the UI
without a daemon; it does not load recorded log files.

Tray app + alert window (Tauri 2, vanilla JS). Run from the workspace root:

```
cargo run -p grabe-ui -- --demo                 # fake alerts, no daemon needed
cargo run -p grabe-ui -- --log-dir <dir>        # tail real audit logs
cargo run -p grabe-ui -- --webview-data-dir <dir> # choose WebView2 profile location
```

The window shows the JSONL audit stream, inferred log age, event loss counters,
containment outcomes, and CLI-backed verification and suppression actions. The
default data directory is `C:\ProgramData\grabe`; the header field selects the
directory used for log reads and CLI actions. Select a recorded data directory
to replay it without the daemon.

## Windows requirement

Windows builds and runs require the Microsoft Edge WebView2 Runtime. Windows 10
and 11 commonly include it; install the [Evergreen WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/) if it is
missing. Rust compilation can succeed without a usable runtime, but the app
cannot create its webview until WebView2 is installed.

## WebView2 data directory and startup troubleshooting

By default grabe-ui stores its WebView2 profile in
`%LOCALAPPDATA%\grabe-ui\WebView2`. Set `WEBVIEW2_USER_DATA_FOLDER` to override
the directory, or pass `--webview-data-dir <path>`; the command-line option has
precedence over the environment variable. The app checks that it can create and
write to the selected directory before starting and reports a clear error if it
cannot.

WebView2 error `0x800700AA` means the resource is in use. Common causes are a
stale grabe-ui/WebView2 instance still holding the profile, running grabe-ui
elevated while the WebView2 profile belongs to the normal user, or another
process locking that profile. Close stale grabe-ui processes, run the UI as a
normal user, and give grabe-ui its own writable profile directory using the
default above or either override. Startup tracing is written to stderr and
includes the failing stage and HRESULT when available.

## Data flow

```
grabe-daemon -> grabe-logger (JSONL files) --tail--> grabe-ui --spawn--> `grabe allow <id>`
```

The frontend requests incremental pages of audit records (`read_log`), rule
descriptions (`read_threat_descriptions`), and fixed CLI actions (`run_cli`:
`verify`, `suppress`, `list-suppressions`, or `remove-suppression`). `load_demo`
reads a recorded demo directory using the same audit JSONL parser. Audit reads
do not load an audit key or verify the HMAC chain; use Verify for the CLI's
cryptographic check. CLI calls use argument arrays and numeric IDs only.

## Manual UI checklist

1. Start `cargo run -p grabe-ui -- --log-dir <data-dir>`. Confirm the header has
   the selected directory and shows `—`/zero values when the log has no records.
2. With records present, check that the age says “inferred from log”, counters
   reflect EventLoss, HookHeartbeatLost and DaemonRestarted records, and Verify
   displays the CLI result including a first bad sequence on failure.
3. Confirm alert cards appear newest first with severity color, score, executable
   and parent file names, rule descriptions, tags, and the containment badge.
   Hover UNRESOLVED and confirm the uncertainty explanation appears.
4. Select an alert. Check all event fields and the nearby ±60-second process
   tree. Confirm the command line is hidden until Show command line is clicked.
5. Check containment mode, outcome, latency, reason, median and maximum. Try a
   valid and a refused suppression and confirm CLI messages remain visible;
   remove a suppression and refresh the list.
6. Load a recorded directory with `logs/*.jsonl`; confirm playback proceeds at
   1×, 5× and 20× and Pause/Resume works without the daemon.
7. Confirm the footer reads “Windows only, observe-and-contain, v0.1” and notes
   that short-lived processes lose their command line.

## Integration points (update as crates land)

| When this exists            | Change in grabe-ui |
|-----------------------------|--------------------|
| grabe-logger (`LogEntry`)   | Replace `LogLine` in `src/alert.rs` with it; sync `default_log_dir()` with the logger's default |
| grabe-cli (`grabe allow`)   | Name the bin `grabe` (`[[bin]] name = "grabe"`); `resolve_cli()` in `src/main.rs` finds it |
| grabe-daemon IPC socket     | Replace the log tail with a socket/named-pipe stream (add `tokio`); keeps `ingest()` as is |
| grabe-watcher events (via daemon) | Add "Tor Browser attached/not running/version context" to the tray status (`status_from`) |
| grabe-cli `block-mode`      | Add a tray menu toggle that shells out to `grabe block-mode on/off` |
| grabe-policy                | Show which rule fired in the card (add a field to `Alert`) |

Security note: alert text is attacker-influenced. `display_safe()` strips control and
bidi characters in Rust, and `ui/app.js` only uses `textContent`. Keep it that way.
