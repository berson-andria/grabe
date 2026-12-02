//! Run: cargo run -p grabe-watcher --example watch
use grabe_watcher::{spawn, WatcherConfig, WatcherEvent};

#[tokio::main]
async fn main() {
    println!("grabe-watcher started");
    let (mut rx, stop, handle) = spawn(WatcherConfig::default());
    loop {
        tokio::select! {
            ev = rx.recv() => match ev {
                Some(WatcherEvent::ProcessAttached(a)) => println!(
                    "ATTACHED pid={} version={:?} bundle={}",
                    a.pid, a.version, a.bundle_dir.display()),
                Some(WatcherEvent::ProcessExited { pid }) => println!("EXITED  pid={pid}"),
                None => break,
            },
            _ = tokio::time::sleep(std::time::Duration::from_secs(3600)), if false => {}
        }
    }
    let _ = stop.send(true);
    let _ = handle.await;
}
