//! Run: cargo run -p grabe-watcher --example watch -- [allowlist_dir]
use grabe_watcher::{spawn, WatcherConfig, WatcherEvent};

#[tokio::main]
async fn main() {
    let mut cfg = WatcherConfig::default();
    if let Some(dir) = std::env::args().nth(1) {
        cfg.allowlist_dir = dir.into();
    }
    println!("grabe-watcher started; allowlists = {}", cfg.allowlist_dir.display());
    let (mut rx, stop, handle) = spawn(cfg);
    loop {
        tokio::select! {
            ev = rx.recv() => match ev {
                Some(WatcherEvent::ProcessAttached(a)) => println!(
                    "ATTACHED pid={} version={:?} allowlist={:?} bundle={}",
                    a.pid, a.version, a.allowlist_source, a.bundle_dir.display()),
                Some(WatcherEvent::ProcessExited { pid }) => println!("EXITED  pid={pid}"),
                None => break,
            },
            _ = tokio::time::sleep(std::time::Duration::from_secs(3600)), if false => {}
        }
    }
    let _ = stop.send(true);
    let _ = handle.await;
}
