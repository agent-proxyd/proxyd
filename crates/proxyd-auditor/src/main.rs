//! Logging OpenBao test provider entrypoint.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use proxyd_auditor::logging::log_event;
use proxyd_auditor::ProxydAuditor;
use sha2::{Digest, Sha256};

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

    /// Metrics listen address.
    #[arg(long, default_value = "127.0.0.1:9091")]
    metrics_listen: String,

    /// Optional file holding the expected agent enrollment token.
    #[arg(long)]
    agent_token_file: Option<PathBuf>,
}

fn expected_agent_token_hash(path: &std::path::Path) -> Result<[u8; 32], String> {
    let raw =
        std::fs::read_to_string(path).map_err(|_| "read agent token file failed".to_string())?;
    let token = raw.trim();
    if token.is_empty() {
        return Err("agent token file is empty".to_string());
    }
    Ok(Sha256::digest(token.as_bytes()).into())
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    let agent_token_hash = match args.agent_token_file.as_deref() {
        Some(path) => match expected_agent_token_hash(path) {
            Ok(hash) => Some(hash),
            Err(message) => {
                log_event("error", "startup_failed", &message, &[]);
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };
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
    let metrics_listener = match tokio::net::TcpListener::bind(&args.metrics_listen).await {
        Ok(listener) => listener,
        Err(err) => {
            log_event(
                "error",
                "startup_failed",
                &format!("metrics bind failed: {err}"),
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
    let Ok(metrics_addr) = metrics_listener.local_addr() else {
        log_event(
            "error",
            "startup_failed",
            "cannot read metrics listener address",
            &[],
        );
        return ExitCode::FAILURE;
    };
    let listen = addr.to_string();
    let metrics_listen = metrics_addr.to_string();
    log_event(
        "info",
        "listening",
        "proxyd-auditor is listening",
        &[("listen", &listen), ("metrics_listen", &metrics_listen)],
    );
    let mut auditor = ProxydAuditor::new().with_stdout();
    if let Some(hash) = agent_token_hash {
        auditor = auditor.with_agent_token_hash(hash);
    }
    let app = auditor.router();
    let metrics_app = auditor.metrics_router();
    let result: Result<((), ()), String> = tokio::try_join!(
        async {
            axum::serve(listener, app)
                .await
                .map_err(|err| format!("server failed: {err}"))
        },
        async {
            axum::serve(metrics_listener, metrics_app)
                .await
                .map_err(|err| format!("metrics server failed: {err}"))
        }
    );
    match result {
        Ok(_) => ExitCode::SUCCESS,
        Err(message) => {
            log_event("error", "serve_failed", &message, &[]);
            ExitCode::FAILURE
        }
    }
}
