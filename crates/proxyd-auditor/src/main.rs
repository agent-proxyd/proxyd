//! Logging OpenBao test provider entrypoint.

use std::process::ExitCode;

use clap::Parser;
use proxyd_auditor::logging::log_event;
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
            log_event(
                "error",
                "startup_failed",
                &format!("bind failed: {err}"),
                &[],
            );
            return ExitCode::FAILURE;
        }
    };
    let Ok(addr) = listener.local_addr() else {
        log_event(
            "error",
            "startup_failed",
            "cannot read listener address",
            &[],
        );
        return ExitCode::FAILURE;
    };
    let listen = addr.to_string();
    log_event(
        "info",
        "listening",
        "proxyd-auditor is listening",
        &[("listen", &listen)],
    );
    let auditor = ProxydAuditor::new().with_stdout();
    match axum::serve(listener, auditor.router()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            log_event(
                "error",
                "serve_failed",
                &format!("server failed: {err}"),
                &[],
            );
            ExitCode::FAILURE
        }
    }
}
