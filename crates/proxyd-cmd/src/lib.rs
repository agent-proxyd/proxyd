//! Approval-gated command proxy master library.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod approval;
pub mod audit;
pub mod config;
pub mod error;
mod executor;
pub mod logging;
pub mod mcp;
mod metrics;
pub mod providers;
pub mod serve;
pub mod server;
mod ssh;

#[cfg(test)]
mod tests;

use std::path::Path;
use std::sync::Arc;

use audit::{AuditSink, StderrAudit};
use error::{AppError, AppResult};
use mcp::router;
use server::Server;

/// Load config, build the server, and serve MCP over stdio or HTTP.
pub async fn run(config_path: &Path, stdio_agent: Option<&str>) -> AppResult<()> {
    let cfg = config::load_config(config_path)?;
    let audit: Arc<dyn AuditSink> = Arc::new(StderrAudit);
    let server = Arc::new(Server::new(cfg.clone(), audit)?);
    let _expiry_task = server.start_expiry_task();
    if let Some(name) = stdio_agent {
        let Some(agent) = server.agent(name) else {
            return Err(AppError::Message("unknown stdio agent".to_string()));
        };
        logging::log_event(
            "info",
            "starting",
            "proxyd-cmd is starting",
            &[("mode", "stdio")],
        );
        return server.serve_stdio(agent).await;
    }
    logging::log_event(
        "info",
        "starting",
        "proxyd-cmd is starting",
        &[("mode", "http")],
    );
    let app = router(Arc::clone(&server));
    let metrics_app = metrics::router(Arc::clone(&server));
    let approval_app = server.approval_router();
    serve::serve(&cfg, app, metrics_app, approval_app).await
}
