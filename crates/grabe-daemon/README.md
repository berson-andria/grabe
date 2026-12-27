# Running the daemon

`grabe-daemon run --config <file> --threats <dir>` starts monitoring with the
platform event source. Use `--mock-events <jsonl>` to read one serialized
`RawEvent` per line from a file instead.

`--debug-forward-all` asks the Windows monitor to forward process events without
process tree filtering. Startup emits a warning, and logged events carry the
`debug_mode` extra tag. L1 provenance results and replay tuning are invalid in
this mode because the event population differs from normal scoped monitoring.

Recordings contain real command lines and paths; keep them private.
Delete recordings after tuning.
