//! # grabe-watcher — Tor Browser discovery & version detection (G1, G7)
//!
//! Polls for the Tor Browser main process, reads sanitized audit-context version
//! information from `application.ini`, and emits [`WatcherEvent`]s to the daemon.
//! Re-attaches automatically after a restart.

mod bundle;
mod scanner;

pub use bundle::{detect_bundle, parse_app_ini, Bundle};
pub use scanner::{ProcessAttached, Scanner, WatcherEvent};

use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

#[derive(Debug, Clone)]
pub struct WatcherConfig {
    pub poll_interval: Duration,
}

impl Default for WatcherConfig {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_secs(1),
        }
    }
}

/// Start the watcher task. Send `true` on the returned shutdown sender (or drop it)
/// to stop; the event channel closes when the task ends.
pub fn spawn(
    cfg: WatcherConfig,
) -> (
    mpsc::Receiver<WatcherEvent>,
    watch::Sender<bool>,
    JoinHandle<()>,
) {
    let (tx, rx) = mpsc::channel(16);
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let handle = tokio::spawn(async move {
        let mut scanner = match Scanner::new() {
            Ok(scanner) => scanner,
            Err(error) => {
                tracing::error!("failed to initialize process scanner: {error}");
                return;
            }
        };
        let mut tick = tokio::time::interval(cfg.poll_interval);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = stop_rx.changed() => break,
            }
            // /proc scanning and file reads are blocking; keep them off the async workers.
            let Ok((sc, events)) = tokio::task::spawn_blocking(move || {
                let ev = scanner.poll();
                (scanner, ev)
            })
            .await
            else {
                break;
            };
            scanner = sc;
            for e in events {
                if tx.send(e).await.is_err() {
                    return; // daemon gone
                }
            }
        }
    });
    (rx, stop_tx, handle)
}
