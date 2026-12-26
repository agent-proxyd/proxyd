//! JSON service log lines for Loki.

use std::io::Write;

use serde_json::{Map, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// Service name field for proxyd-auditor logs.
pub const SERVICE: &str = "proxyd-auditor";

/// Return the current UTC time in RFC 3339 format.
pub fn now_rfc3339() -> String {
    let now = OffsetDateTime::now_utc();
    now.format(&Rfc3339)
        .unwrap_or_else(|_| now.unix_timestamp().to_string())
}

/// Write one JSON log line to stderr.
pub fn log_event(level: &str, event: &str, message: &str, fields: &[(&str, &str)]) {
    let mut object = Map::new();
    object.insert("time".to_string(), Value::String(now_rfc3339()));
    object.insert("level".to_string(), Value::String(level.to_string()));
    object.insert("service".to_string(), Value::String(SERVICE.to_string()));
    object.insert("event".to_string(), Value::String(event.to_string()));
    object.insert("message".to_string(), Value::String(message.to_string()));
    for (key, value) in fields {
        object.insert((*key).to_string(), Value::String((*value).to_string()));
    }
    if let Ok(line) = serde_json::to_string(&Value::Object(object)) {
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr, "{line}");
    }
}
