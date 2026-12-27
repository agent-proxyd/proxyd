use std::io::Write;
use std::sync::Arc;

use serde_json::json;

use crate::logging::{now_rfc3339, SERVICE};

/// Sink for one structured audit line.
pub trait AuditSink: Send + Sync {
    /// Write one audit JSON line.
    fn write_line(&self, line: &str);
}

/// Audit sink that writes to stderr.
#[derive(Debug, Default, Clone, Copy)]
pub struct StderrAudit;

impl AuditSink for StderrAudit {
    fn write_line(&self, line: &str) {
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr, "{line}");
    }
}

/// Structured audit logger. It never receives a secret value.
#[derive(Clone)]
pub struct AuditLogger {
    sink: Arc<dyn AuditSink>,
}

impl std::fmt::Debug for AuditLogger {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AuditLogger")
    }
}

impl AuditLogger {
    /// Build one audit logger.
    pub fn new(sink: Arc<dyn AuditSink>) -> Self {
        Self { sink }
    }

    /// Write one audit event.
    pub fn log(
        &self,
        event: &str,
        tier: &str,
        agent: &str,
        scope: &str,
        handle: &str,
        status: &str,
    ) {
        let value = json!({
            "time": now_rfc3339(),
            "level": audit_level(status),
            "service": SERVICE,
            "event": event,
            "tier": tier,
            "agent": agent,
            "scope": scope,
            "handle": handle,
            "status": status,
        });
        if let Ok(line) = serde_json::to_string(&value) {
            self.sink.write_line(&line);
        }
    }
}

fn audit_level(status: &str) -> &'static str {
    match status {
        "ok" | "pending" | "approved" | "denied" | "expired" => "info",
        _ => "warn",
    }
}
