# grabe-interceptor-win

Observe-only Windows process-start monitoring through a real-time ETW session.
The crate subscribes to `Microsoft-Windows-Kernel-Process` and never blocks or
denies process creation. Run it from an elevated PowerShell or Terminal because
starting the ETW session may require Administrator privileges.

```powershell
cargo run -p grabe-interceptor-win --example trace -- --all
```

`--all` is the example's debug mode and forwards every process-start event. To
exercise tree scoping instead, supply the browser PID and any Tor daemon or
pluggable-transport root PIDs:

```powershell
cargo run -p grabe-interceptor-win --example trace -- --root-pid 1234 --root-pid 5678
```

The example prints normalized events, reports ETW/session errors separately,
and on shutdown prints the number of process-start events whose command-line
lookup was unavailable versus the total process-start events observed.

The ETW provider does not include command lines in its process-start payload.
The interceptor therefore makes a bounded, best-effort Windows process query
after each event. Failed, timed-out, inaccessible, or PID-reused lookups leave
`cmdline` empty and set the `CMDLINE_UNAVAILABLE` event flag and threat tag.
