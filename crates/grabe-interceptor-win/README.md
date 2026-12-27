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

The provider subscription uses only `WINEVENT_KEYWORD_PROCESS` (`0x10`) at
Informational level (`4`), the lowest level advertised by the provider. These
values were checked with `logman query providers "Microsoft-Windows-Kernel-Process"`.
The callback handles process start and stop IDs 1 and 2 and counts all other
received IDs as ignored. Monitor summaries include the five most frequent IDs.

The real-time session uses 64 KB buffers, a minimum of two buffers per CPU, a
maximum of four buffers per CPU capped at 1,024 buffers, and a one-second flush
timer. The 64 KB size is ETW's conventional session buffer size; the minimum
keeps a small pool ready across processors, and the cap bounds memory use to
64 MB. These settings may help absorb bursts but do not guarantee loss-free
capture; the reported counters show whether loss continues.

The `EventLoss.count` value is a **delta** for newly observed loss. ETW query
counters are cumulative, so the supervisor subtracts the last successfully
reported total (ETW loss plus local channel drops) before emitting an event.
Summaries expose the accumulated loss total.
