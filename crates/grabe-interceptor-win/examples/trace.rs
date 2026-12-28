#[cfg(not(target_os = "windows"))]
fn main() {
    eprintln!("grabe-interceptor-win is available only on Windows");
}

#[cfg(target_os = "windows")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use grabe_events::{EventKind, RawEventFlags};
    use grabe_interceptor_win::{EtwMonitor, MonitorConfig};

    let mut args = std::env::args().skip(1);
    let mut debug_all = false;
    let mut root_pids = Vec::new();
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--all" => debug_all = true,
            "--root-pid" => {
                let value = args.next().ok_or("--root-pid requires a PID")?;
                root_pids.push(value.parse::<u32>()?);
            }
            _ => return Err(format!("unknown argument: {argument}").into()),
        }
    }

    let mut monitor = EtwMonitor::start(MonitorConfig {
        root_pids,
        debug_all,
    })?;
    let (mut total, mut unavailable) = (0u64, 0u64);

    loop {
        tokio::select! {
            event = monitor.events.recv() => {
                let Some(event) = event else { break };
                if matches!(event.event.event_kind, EventKind::ProcessSpawn) {
                    total += 1;
                    if event.event.flags().contains(RawEventFlags::CMDLINE_UNAVAILABLE) {
                        unavailable += 1;
                    }
                }
                println!("{event:?}");
            }
            error = monitor.errors.recv() => {
                match error {
                    Some(error) => eprintln!("interceptor error: {error}"),
                    None => break,
                }
            }
            result = tokio::signal::ctrl_c() => {
                result?;
                break;
            }
        }
    }

    monitor.stop()?;
    println!("command-line lookup failures: {unavailable}/{total} process-start events");
    Ok(())
}
