use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use grabe_daemon::{PendingSource, RunOptions, default_data_dir, init, start};
use std::path::PathBuf;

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
        } => {
            let options = RunOptions {
                config,
                threats,
                data_dir: data_dir.unwrap_or_else(default_data_dir),
            };
            run(options)?;
        }
    }

    Ok(())
}

fn run(options: RunOptions) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to start the Tokio runtime")?;

    runtime.block_on(async move {
        let daemon = start(&options).context("daemon startup failed")?;
        let (watcher_events, _watcher_stop, _watcher_handle) =
            grabe_watcher::spawn(grabe_watcher::WatcherConfig::default());
        grabe_daemon::run_loop(daemon, PendingSource, watcher_events)
            .await
            .context("daemon event loop failed")
    })
}

fn init_tracing() {
    use tracing_subscriber::{EnvFilter, fmt};

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .try_init();
}
