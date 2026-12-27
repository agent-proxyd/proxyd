use std::sync::Arc;

use serde_json::Value;

use crate::audit::AuditLogger;

use super::support::MemoryAudit;

fn parse_lines(text: &str) -> Vec<Value> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn audit_log_lines_have_loki_fields() {
    let sink = Arc::new(MemoryAudit::default());
    let logger = AuditLogger::new(sink.clone());
    logger.log("read_secret", "remote", "bot-a", "read", "handle-1", "ok");
    logger.log(
        "request_refused",
        "local",
        "bot-a",
        "read",
        "",
        "rate_limited",
    );

    let lines = parse_lines(&sink.text());
    assert_eq!(lines.len(), 2);
    for line in &lines {
        assert_eq!(line["service"], "proxyd-cmd");
        assert!(line["time"].as_str().is_some_and(|time| !time.is_empty()));
    }
    assert_eq!(lines[0]["level"], "info");
    assert_eq!(lines[0]["tier"], "remote");
    assert_eq!(lines[1]["level"], "warn");
    assert_eq!(lines[1]["tier"], "local");
}
