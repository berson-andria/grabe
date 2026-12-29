# grabe presenter runbook

This page walks through one Windows demo. The scripts and build commands do not
install software. Run PowerShell as your normal Windows user; only the daemon
opens an administrator permission prompt.

## Install and build

First confirm package identifiers because winget IDs can change. Run
`winget search Git`, `winget search Rustup`, and
`winget search "Visual Studio Build Tools"`, then use the exact IDs shown by
your search in the install commands.
Common IDs are shown below as examples:

```powershell
winget install --id Git.Git -e
winget install --id Rustlang.Rustup -e
winget install --id Microsoft.VisualStudio.2022.BuildTools -e
```

For Visual Studio Build Tools, select the **Desktop development with C++**
workload (MSVC compiler and Windows SDK). Open a new PowerShell window after
installing. WebView2 Runtime is also required for the UI; it is often already
present on Windows. If it is missing, install the Microsoft Edge WebView2
Runtime using your organization’s approved software process.

From the repository folder, run:

```powershell
.\scripts\check-prereqs.ps1
.\scripts\build.ps1
```

The first Cargo release build can take several minutes and needs internet
access to fetch uncached crates. Later builds are usually much faster.

## Rehearsal checklist

- [ ] Run the prerequisite check as a normal user and fix each required FAIL.
- [ ] Build all four release programs successfully.
- [ ] Rehearse the UAC prompt and confirm the normal user UI opens.
- [ ] Check that the data path shown by the UI is the repository’s `demo-data`.
- [ ] Confirm a record appears, then run `grabe log verify` and see a valid chain.
- [ ] Keep containment on `dry-run` until you are ready to demonstrate termination.
- [ ] If using the harmless attack, start with `-WithAttackDemo` and rehearse the
  generated `firefox.exe` attack stand-in.

## Ten-minute demo

Use `dry-run` for the first two acts. Start the complete demo with:

```powershell
.\scripts\run-demo.ps1 -Contain dry-run -WithAttackDemo
```

**Act 1, quiet browsing (minutes 0–3).** Open the Tor Browser normally if it is
available. Point out the UI’s live event feed, event age, and containment
summary. Explain that dry-run records what the daemon would contain but does not
stop the process.

**Act 2, attack in dry-run (minutes 3–6).** In a second normal PowerShell
window, run `./scripts/demo-attack.ps1`. It launches a copy of Windows `cmd.exe`
named `firefox.exe`; the process runs a bounded ping command. Show the alert and
the dry-run outcome in the UI. This is a harmless stand-in, not malware.

**Act 3, terminate (minutes 6–8).** Stop the dry-run session with
`./scripts/stop-demo.ps1`. Close the first UI window, then restart using
`./scripts/run-demo.ps1 -Contain terminate -WithAttackDemo`, approve UAC, and
run the attack script again. The demonstration stand-in should be terminated
when detected. Do not use a real browser as the target for this act.

**Integrity and close (minutes 8–10).** Verify the audit chain with:

```powershell
& ./target/release/grabe.exe --data-dir ./demo-data log verify
```

For the tamper demonstration, copy the complete `demo-data` folder to
`demo-data/tamper-copy`. Edit a JSONL log file inside that copy, then run
`& ./target/release/grabe.exe --data-dir ./demo-data/tamper-copy log verify`.
Keep the original log and key untouched. Explain that verification checks the
HMAC-linked record chain; changing a record in the copy should make
verification fail.

## What the two-second containment latency means

The Windows event source polls at roughly two-second intervals. A process can
therefore run briefly before the daemon receives its start event and requests
containment. The latency shown in the UI measures the containment action after
the event is observed; it does not include all time from process launch.

## Troubleshooting

- **No window:** Confirm the release build completed and WebView2 Runtime is
  installed. Run the UI as the normal user from `target/release/grabe-ui.exe`.
- **UAC declined:** The elevated daemon did not start. Run `./scripts/run-demo.ps1` again
  and approve the Windows prompt, or use replay mode below.
- **WebView2 error or blank UI:** Install/repair WebView2 Runtime, close stale
  grabe UI windows, and reopen the UI as the normal user.
- **ETW session already exists:** Stop the prior demo with
  `./scripts/stop-demo.ps1`. If needed, close the previous elevated daemon
  window first. The stop script runs `logman stop grabe-etw -ets` if the daemon
  remains after 20 seconds.
- **No first log record:** Check the elevated daemon window for startup errors;
  confirm `demo-data/audit.key` exists and that the daemon has write access.

## Replay-mode fallback

If UAC or ETW is unavailable, use a previously recorded demo data directory:
start `target/release/grabe-ui.exe` as a normal user, enter that recorded
directory in the UI, and select **Load demo**. Choose playback speed and pause
or resume as needed. Replay shows saved records and does not start a daemon or
perform live containment.
