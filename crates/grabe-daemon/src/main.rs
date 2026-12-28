use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
#[cfg(not(windows))]
use grabe_daemon::PendingSource;
#[cfg(windows)]
use grabe_daemon::{EtwMonitorFactory, MonitorEventSource};
use grabe_daemon::{MockSource, RunOptions, default_data_dir, init, start};
use std::path::PathBuf;
use std::thread;

const DAEMON_STACK_SIZE: usize = 16 * 1024 * 1024;

#[derive(Debug, Parser)]
#[command(name = "grabe-daemon", version, about = "grabe monitoring daemon")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create the data directory and the audit-log HMAC key.
    Init {
        /// Data directory (default: the platform data directory).
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Run the daemon.
    Run {
        /// Configuration file.
        #[arg(long)]
        config: PathBuf,
        /// Directory containing the threat lists.
        #[arg(long)]
        threats: PathBuf,
        /// Data directory (default: the platform data directory).
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Replay RawEvent JSONL instead of reading from the real source.
        #[arg(long, value_name = "JSONL")]
        mock_events: Option<PathBuf>,
        /// Forward events from every process (debug only; invalidates L1 and replay tuning).
        #[arg(long)]
        debug_forward_all: bool,
        /// Register a Tor Browser bundle directory before attaching.
        #[arg(long)]
        bundle_dir: Option<PathBuf>,
        /// Tee replayable RawEvent JSONL to a new, exclusive file.
        #[arg(long, value_name = "FILE")]
        record_events: Option<PathBuf>,
        #[arg(long, value_parser = ["off", "dry-run", "suspend", "terminate"], default_value = "off")]
        contain: String,
    },
}

fn main() -> Result<()> {
    init_tracing();

    match Cli::parse().command {
        Command::Init { data_dir } => {
            let data_dir = data_dir.unwrap_or_else(default_data_dir);
            let report = init(&data_dir).context("failed to initialize the data directory")?;
            tracing::info!(
                data_dir = %report.data_dir.display(),
                key = %report.key_path.display(),
                "initialized grabe data directory"
            );
        }
        Command::Run {
            config,
            threats,
            data_dir,
            mock_events,
            debug_forward_all,
            bundle_dir,
            record_events,
            contain,
        } => {
            let contain_mode = match contain.as_str() {
                "dry-run" => Some(grabe_contain::Mode::DryRun),
                "suspend" => Some(grabe_contain::Mode::Suspend),
                "terminate" => Some(grabe_contain::Mode::Terminate),
                _ => None,
            };
            let options = RunOptions {
                config,
                threats,
                data_dir: data_dir.unwrap_or_else(default_data_dir),
                debug_all: debug_forward_all,
                bundle_dir: bundle_dir.clone(),
                record_events: record_events.clone(),
                contain_mode,
            };
            if debug_forward_all {
                tracing::warn!(
                    "debug-forward-all is enabled; L1 and replay tuning are invalid in this mode"
                );
            }
            run(options, mock_events)?;
        }
    }

    Ok(())
}

fn run(options: RunOptions, mock_events: Option<PathBuf>) -> Result<()> {
    thread::Builder::new()
        .name("grabe-daemon".to_owned())
        .stack_size(DAEMON_STACK_SIZE)
        .spawn(move || run_on_daemon_thread(options, mock_events))
        .context("failed to start daemon thread")?
        .join()
        .map_err(|_| anyhow::anyhow!("daemon thread panicked"))?
}

fn run_on_daemon_thread(options: RunOptions, mock_events: Option<PathBuf>) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(DAEMON_STACK_SIZE)
        .enable_all()
        .build()
        .context("failed to start the Tokio runtime")?;

    runtime.block_on(async move {
        let daemon = start(&options).context("daemon startup failed")?;
        if let Some(path) = mock_events {
            let source = MockSource::from_jsonl(&path).context("failed to load mock events")?;
            let (watcher_events, _watcher_stop, _watcher_handle) =
                grabe_watcher::spawn(grabe_watcher::WatcherConfig::default());
            Box::pin(grabe_daemon::run_loop(daemon, source, watcher_events))
                .await
                .context("daemon event loop failed")
        } else {
            let (watcher_events, _watcher_stop, _watcher_handle) =
                grabe_watcher::spawn(grabe_watcher::WatcherConfig::default());
            #[cfg(windows)]
            let result = Box::pin(grabe_daemon::run_loop_with_shutdown(
                daemon,
                MonitorEventSource::new(EtwMonitorFactory, options.debug_all)
                    .with_bundle_dir(options.bundle_dir.clone()),
                watcher_events,
                async {
                    if let Err(error) = tokio::signal::ctrl_c().await {
                        tracing::error!(%error, "failed to listen for Ctrl+C");
                    }
                },
            ))
            .await;
            #[cfg(not(windows))]
            let result = grabe_daemon::run_loop(daemon, PendingSource, watcher_events).await;
            result.context("daemon event loop failed")
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn parses_mock_events_and_debug_forward_all_flags() {
        let cli = Cli::try_parse_from([
            "grabe-daemon",
            "run",
            "--config",
            "config.toml",
            "--threats",
            "threats",
            "--mock-events",
            "events.jsonl",
            "--debug-forward-all",
            "--bundle-dir",
            "C:/Tor Browser",
            "--contain",
            "suspend",
        ])
        .unwrap();
        let Command::Run {
            mock_events,
            debug_forward_all,
            bundle_dir,
            record_events,
            contain,
            ..
        } = cli.command
        else {
            panic!("expected run");
        };
        assert_eq!(mock_events, Some(PathBuf::from("events.jsonl")));
        assert!(debug_forward_all);
        assert_eq!(bundle_dir, Some(PathBuf::from("C:/Tor Browser")));
        assert_eq!(record_events, None);
        assert_eq!(contain, "suspend");
    }
}

fn init_tracing() {
    use tracing_subscriber::{EnvFilter, fmt};

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .try_init();
}
