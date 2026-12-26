//! Approval-gated command proxy master.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "proxyd-cmd",
    version,
    about = "Approval-gated command proxy daemon"
)]
struct Args {
    /// Config file path.
    #[arg(long, default_value = "/etc/proxyd-cmd/config.json")]
    config: PathBuf,

    /// Serve stdio MCP as this agent.
    #[arg(long = "stdio-agent")]
    stdio_agent: Option<String>,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    match proxyd_cmd::run(&args.config, args.stdio_agent.as_deref()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            proxyd_cmd::logging::log_event("error", "startup_failed", &err.to_string(), &[]);
            ExitCode::FAILURE
        }
    }
}
