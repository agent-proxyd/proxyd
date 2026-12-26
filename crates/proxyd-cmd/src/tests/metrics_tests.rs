use axum::http::StatusCode;
use serde_json::{json, Value};

use super::support::{call_http, structured, test_context, tool_call};

#[tokio::test]
async fn mcp_flow_metrics_are_bounded_and_secret_free() {
    let ctx = test_context().await;
    let (status, _) = call_http(&ctx.server, "wrong", "tools/list", Value::Null).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = call_http(
        &ctx.server,
        "cred-a",
        "initialize",
        json!({"protocolVersion": "2025-03-26"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let result = tool_call(
        &ctx.server,
        "cred-a",
        "request_approval",
        json!({
            "scope": "read",
            "reason": "private reason text",
            "path": "secret/data/app",
            "claims": {"target": "private-claim-value"},
        }),
    )
    .await;
    let handle = structured(&result)["handle"].as_str().unwrap().to_string();
    let result = tool_call(
        &ctx.server,
        "cred-a",
        "poll_approval",
        json!({"handle": handle}),
    )
    .await;
    assert_eq!(structured(&result)["status"], "approved");
    let result = tool_call(
        &ctx.server,
        "cred-a",
        "read_secret",
        json!({"handle": handle, "path": "secret/data/app"}),
    )
    .await;
    assert_eq!(structured(&result)["data"]["data"]["password"], "hunter2");

    let (_, _) = call_http(&ctx.server, "cred-a", "made-up/method", Value::Null).await;
    let (_, _) = call_http(
        &ctx.server,
        "cred-a",
        "tools/call",
        json!({"name": "made-up-tool", "arguments": {}}),
    )
    .await;

    let metrics = ctx.server.metrics_text();
    for want in [
        "proxyd_cmd_build_info{version=\"0.0.1-alpha.0\"} 1",
        "proxyd_cmd_mcp_requests_total{method=\"initialize\",outcome=\"ok\"} 1",
        "proxyd_cmd_mcp_requests_total{method=\"tools/call\",outcome=\"ok\"} 3",
        "proxyd_cmd_mcp_requests_total{method=\"tools/call\",outcome=\"unknown_tool\"} 1",
        "proxyd_cmd_mcp_requests_total{method=\"other\",outcome=\"method_not_found\"} 1",
        "proxyd_cmd_mcp_tool_calls_total{tool=\"request_approval\",outcome=\"ok\"} 1",
        "proxyd_cmd_mcp_tool_calls_total{tool=\"poll_approval\",outcome=\"ok\"} 1",
        "proxyd_cmd_mcp_tool_calls_total{tool=\"read_secret\",outcome=\"ok\"} 1",
        "proxyd_cmd_mcp_tool_calls_total{tool=\"unknown\",outcome=\"error\"} 1",
        "proxyd_cmd_auth_refused_total 1",
        "proxyd_cmd_audit_events_total{event=\"auth_refused\",status=\"unauthorized\"} 1",
        "proxyd_cmd_audit_events_total{event=\"request\",status=\"pending\"} 1",
        "proxyd_cmd_audit_events_total{event=\"poll\",status=\"approved\"} 1",
        "proxyd_cmd_audit_events_total{event=\"read_secret\",status=\"ok\"} 1",
    ] {
        assert!(metrics.contains(want), "missing {want} in:\n{metrics}");
    }
    for forbidden in [
        "private reason text",
        "private-claim-value",
        "secret/data/app",
        "made-up/method",
        "made-up-tool",
        "cred-a",
        "enroll-a",
        "hunter2",
        &handle,
    ] {
        assert!(
            !metrics.contains(forbidden),
            "metrics leaked {forbidden}:\n{metrics}"
        );
    }
}
