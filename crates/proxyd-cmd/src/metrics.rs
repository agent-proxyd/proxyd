//! Prometheus metrics for proxyd-cmd.

use std::sync::Arc;

use axum::extract::State;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use proxyd_core::metrics::{MetricVec, MetricsRegistry, CONTENT_TYPE};

use crate::server::Server;

/// Counters and gauges for the master.
pub(crate) struct Metrics {
    registry: MetricsRegistry,
    mcp_requests: Arc<MetricVec>,
    tool_calls: Arc<MetricVec>,
    auth_refused: Arc<MetricVec>,
    audit_events: Arc<MetricVec>,
    handles_expired: Arc<MetricVec>,
}

impl std::fmt::Debug for Metrics {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Metrics")
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    /// Build the service metrics with zero counts.
    pub(crate) fn new() -> Self {
        let mut registry = MetricsRegistry::new();
        let build_info = registry.gauge_vec(
            "proxyd_cmd_build_info",
            "Build information for proxyd-cmd.",
            &["version"],
        );
        build_info.set(&[env!("CARGO_PKG_VERSION")], 1.0);
        let mcp_requests = registry.counter_vec(
            "proxyd_cmd_mcp_requests_total",
            "MCP JSON-RPC requests by bounded method and outcome.",
            &["method", "outcome"],
        );
        let tool_calls = registry.counter_vec(
            "proxyd_cmd_mcp_tool_calls_total",
            "MCP tool calls by bounded tool name and outcome.",
            &["tool", "outcome"],
        );
        let auth_refused = registry.counter_vec(
            "proxyd_cmd_auth_refused_total",
            "MCP requests refused for a missing or bad bearer credential.",
            &[],
        );
        let audit_events = registry.counter_vec(
            "proxyd_cmd_audit_events_total",
            "Audit events by bounded event name and status.",
            &["event", "status"],
        );
        let handles_expired = registry.counter_vec(
            "proxyd_cmd_handles_expired_total",
            "Approval handles expired by the master.",
            &[],
        );
        Self {
            registry,
            mcp_requests,
            tool_calls,
            auth_refused,
            audit_events,
            handles_expired,
        }
    }

    /// Record one MCP request.
    pub(crate) fn mcp_request(&self, method: &str, outcome: &str) {
        self.mcp_requests.inc(&[method, outcome]);
    }

    /// Record one MCP tool call.
    pub(crate) fn tool_call(&self, tool: &str, outcome: &str) {
        self.tool_calls.inc(&[tool, outcome]);
    }

    /// Record one refused MCP authentication attempt.
    pub(crate) fn auth_refused(&self) {
        self.auth_refused.inc(&[]);
    }

    /// Record one audit event.
    pub(crate) fn audit_event(&self, event: &str, status: &str) {
        self.audit_events.inc(&[event, status]);
    }

    /// Add expired handles to the counter.
    pub(crate) fn handles_expired(&self, count: usize) {
        if count > 0 {
            self.handles_expired.inc_by(&[], count as u64);
        }
    }

    /// Render the Prometheus text format.
    pub(crate) fn render(&self) -> String {
        self.registry.render()
    }
}

/// Build the private metrics router.
pub(crate) fn router(server: Arc<Server>) -> Router {
    Router::new()
        .route("/metrics", get(metrics_get))
        .with_state(server)
}

async fn metrics_get(State(server): State<Arc<Server>>) -> Response {
    (
        [(header::CONTENT_TYPE, CONTENT_TYPE)],
        server.metrics_text(),
    )
        .into_response()
}
