use anyhow::{Context, Result};
use infrastructure_agent::config::{load_config, resolve_or_create_agent_id};
use infrastructure_agent::scheduler::run_agent;
use std::path::PathBuf;
use tokio_util::sync::CancellationToken;
use tracing::info;
use tracing_subscriber::EnvFilter;

const DEFAULT_CONFIG_PATH: &str = "config/agent.toml";

#[tokio::main]
async fn main() -> Result<()> {
    let config_path = resolve_config_path()?;
    let config = load_config(&config_path).with_context(|| {
        format!(
            "failed to load configuration from '{}'",
            config_path.display()
        )
    })?;

    init_logging(&config.logging.level, config.logging.json);

    let agent_id = resolve_or_create_agent_id(&config.agent.state_dir)
        .context("failed to resolve persistent agent_id")?;

    info!(
        agent_version = env!("CARGO_PKG_VERSION"),
        agent_id = %agent_id,
        node_id = %config.agent.node_id,
        state_dir = %config.agent.state_dir.display(),
        "starting infrastructure-agent"
    );

    let cancel = CancellationToken::new();
    let signal_cancel = cancel.clone();
    let signal_task = tokio::spawn(async move {
        tokio::select! {
            _ = signal_cancel.cancelled() => {}
            _ = wait_for_shutdown_signal() => {
                signal_cancel.cancel();
            }
        }
    });

    let run_result = run_agent(&config, agent_id, std::io::stdout(), cancel.clone()).await;
    // Wake signal_task immediately if run_agent exited due to worker/output error.
    cancel.cancel();
    let _ = signal_task.await;

    run_result.context("agent scheduler exited with error")?;
    info!("infrastructure-agent stopped cleanly");
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigint = signal(SignalKind::interrupt()).ok();
        let mut sigterm = signal(SignalKind::terminate()).ok();

        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigint {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn resolve_config_path() -> Result<PathBuf> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--config" {
            let value = args
                .next()
                .context("--config flag requires a file path argument")?;
            return Ok(PathBuf::from(value));
        }
        if let Some(value) = arg.strip_prefix("--config=") {
            if value.is_empty() {
                anyhow::bail!("--config= requires a non-empty file path");
            }
            return Ok(PathBuf::from(value));
        }
    }

    if let Ok(env_path) = std::env::var("ICC_CONFIG_PATH") {
        if !env_path.trim().is_empty() {
            return Ok(PathBuf::from(env_path.trim()));
        }
    }

    Ok(PathBuf::from(DEFAULT_CONFIG_PATH))
}

fn init_logging(level: &str, json: bool) {
    let filter = EnvFilter::try_new(level).unwrap_or_else(|_| EnvFilter::new("info"));
    // Write diagnostics to stderr so stdout remains clean JSON telemetry output.
    if json {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .init();
    }
}
