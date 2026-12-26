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

    /// Metrics listen address.
    #[arg(long, default_value = "127.0.0.1:9091")]
    metrics_listen: String,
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
    let auditor = ProxydAuditor::new().with_stdout();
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
