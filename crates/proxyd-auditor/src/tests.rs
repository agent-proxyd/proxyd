use axum::body::Bytes;
use axum::extract::State;
use serde_json::json;

use crate::{handle_login, ProxydAuditor};

#[tokio::test]
async fn request_records_have_loki_fields_and_no_secret_text() {
    let auditor = ProxydAuditor::new();
    let body = serde_json::to_vec(&json!({
        "agent_id": "bot-a",
        "agent_token": "secret-agent-token",
        "scope": "read",
        "reason": "private reason text",
        "claims": {"path": "secret/data/app"},
    }))
    .unwrap();
    let _ = handle_login(State(auditor.clone()), Bytes::from(body)).await;

    let snapshot = auditor.snapshot();
    assert_eq!(snapshot.len(), 1);
    let entry = &snapshot[0];
    assert_eq!(entry["service"], "proxyd-auditor");
    assert_eq!(entry["level"], "info");
    assert_eq!(entry["event"], "request");
    assert!(entry["time"].as_str().is_some_and(|time| !time.is_empty()));

    let text = serde_json::to_string(&snapshot).unwrap();
    for secret in [
        "secret-agent-token",
        "private reason text",
        "secret/data/app",
    ] {
        assert!(!text.contains(secret), "record leaked {secret}: {text}");
    }
}
