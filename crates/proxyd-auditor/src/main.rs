//! Logging OpenBao test provider entrypoint.

use std::process::ExitCode;

use clap::Parser;
use proxyd_auditor::ProxydAuditor;

#[derive(Debug, Parser)]
#[command(
    name = "proxyd-auditor",
    version,
    about = "Logging OpenBao test provider for proxyd"
)]
struct Args {
    /// Listen address.
    #[arg(long, default_value = "0.0.0.0:8080")]
    listen: String,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    let listener = match tokio::net::TcpListener::bind(&args.listen).await {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("bind failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    let Ok(addr) = listener.local_addr() else {
        eprintln!("cannot read listener address");
        return ExitCode::FAILURE;
    };
    eprintln!("proxyd-auditor listening on http://{addr}");
    let auditor = ProxydAuditor::new().with_stdout();
    match axum::serve(listener, auditor.router()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("server failed: {err}");
            ExitCode::FAILURE
        }
    }
}
