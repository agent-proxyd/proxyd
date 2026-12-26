//! Prometheus metrics for proxyd-auditor.

use std::sync::Arc;

use axum::extract::State;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use proxyd_core::metrics::{MetricVec, MetricsRegistry, CONTENT_TYPE};

use crate::ProxydAuditor;

/// Counters and gauges for the auditor.
pub(crate) struct AuditorMetrics {
    registry: MetricsRegistry,
    requests: Arc<MetricVec>,
}

impl std::fmt::Debug for AuditorMetrics {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AuditorMetrics")
    }
}

impl Default for AuditorMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditorMetrics {
    /// Build the service metrics with zero counts.
    pub(crate) fn new() -> Self {
        let mut registry = MetricsRegistry::new();
        let build_info = registry.gauge_vec(
            "proxyd_auditor_build_info",
            "Build information for proxyd-auditor.",
            &["version"],
        );
        build_info.set(&[env!("CARGO_PKG_VERSION")], 1.0);
        let requests = registry.counter_vec(
            "proxyd_auditor_requests_total",
            "Provider requests by bounded request type and outcome.",
            &["request", "outcome"],
        );
        Self { registry, requests }
    }

    /// Record one provider request outcome.
    pub(crate) fn request(&self, request: &str, outcome: &str) {
        self.requests.inc(&[request, outcome]);
    }

    /// Render the Prometheus text format.
    pub(crate) fn render(&self) -> String {
        self.registry.render()
    }
}

/// Build the private metrics router.
pub(crate) fn router(auditor: ProxydAuditor) -> Router {
    Router::new()
        .route("/metrics", get(metrics_get))
        .with_state(auditor)
}

async fn metrics_get(State(auditor): State<ProxydAuditor>) -> Response {
    (
        [(header::CONTENT_TYPE, CONTENT_TYPE)],
        auditor.metrics.render(),
    )
        .into_response()
}
