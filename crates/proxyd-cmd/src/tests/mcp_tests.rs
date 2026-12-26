use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::{json, Value};

use crate::audit::AuditSink;
use crate::server::Server;

use super::support::{
    base_config, call_http, hash_hex, is_error, result_text, start_redirect_bao, structured,
    test_context, test_context_with, tool_call, write_token, MemoryAudit,
};

#[tokio::test]
async fn auth_bypass_refused() {
    let ctx = test_context().await;
    for cred in ["", "wrong", "cred-a2"] {
        let (status, _) = call_http(&ctx.server, cred, "tools/list", Value::Null).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "cred {cred:?}");
    }
    let (status, response) = call_http(
        &ctx.server,
        "cred-a",
        "initialize",
        json!({"protocolVersion": "2025-03-26"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(response.get("result").is_some());
}

#[tokio::test]
async fn approval_flow_token_never_returned() {
    let ctx = test_context().await;
    let result = tool_call(
        &ctx.server,
        "cred-a",
        "request_approval",
        json!({
            "scope": "read",
            "reason": "read app secret",
            "path": "secret/data/app",
            "claims": {"target": "app"},
        }),
    )
    .await;
    let data = structured(&result);
    let handle = data["handle"].as_str().unwrap().to_string();
    assert!(!handle.is_empty());
    assert_eq!(data["status"], "pending");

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
    let data = structured(&result);
    assert_eq!(data["data"]["data"]["password"], "hunter2");

    let blob = result.to_string();
    let audit = ctx.audit.text();
    for secret in ["issued-token-secret", "poll-secret", "enroll-a", "cred-a"] {
        assert!(!blob.contains(secret), "response leaked {secret}");
        assert!(!audit.contains(secret), "audit leaked {secret}");
    }
}

#[tokio::test]
async fn cross_agent_isolation() {
    let ctx = test_context().await;
    let result = tool_call(
        &ctx.server,
        "cred-a",
        "request_approval",
        json!({"scope": "deploy", "reason": "x", "path": "secret/data/deploy"}),
    )
    .await;
    assert!(is_error(&result));

    let result = tool_call(
        &ctx.server,
        "cred-a",
        "request_approval",
        json!({"scope": "read", "reason": "x", "path": "secret/data/app"}),
    )
    .await;
    let handle = structured(&result)["handle"].as_str().unwrap().to_string();

    for tool in ["poll_approval", "read_secret"] {
        let result = tool_call(
            &ctx.server,
            "cred-b",
            tool,
            json!({"handle": handle, "path": "secret/data/app"}),
        )
        .await;
        assert!(is_error(&result), "cross-agent {tool} allowed");
    }

    let result = tool_call(
        &ctx.server,
        "cred-b",
        "request_approval",
        json!({
            "scope": "read",
            "reason": "x",
            "agent_id": "bot-a",
            "path": "secret/data/app",
        }),
    )
    .await;
    assert!(is_error(&result));
}

#[tokio::test]
async fn rate_and_concurrency_limits() {
    let ctx = test_context_with(|cfg| {
        cfg.agents[0].rate_per_minute = 2;
        cfg.agents[0].max_concurrent = 10;
    })
    .await;
    for i in 0..2 {
        let result = tool_call(
            &ctx.server,
            "cred-a",
            "request_approval",
            json!({"scope": "read", "reason": "x", "path": "secret/data/app"}),
        )
        .await;
        assert!(!is_error(&result), "request {i} refused early: {result}");
    }
    let result = tool_call(
        &ctx.server,
        "cred-a",
        "request_approval",
        json!({"scope": "read", "reason": "x", "path": "secret/data/app"}),
    )
    .await;
    assert!(is_error(&result));
}

#[tokio::test]
async fn default_agent_rate_matches_plugin() {
    let ctx = test_context_with(|cfg| {
        cfg.agents[0].rate_per_minute = 0;
        cfg.agents[0].max_concurrent = 10;
    })
    .await;
    for i in 0..6 {
        let result = tool_call(
            &ctx.server,
            "cred-a",
            "request_approval",
            json!({"scope": "read", "reason": "x", "path": "secret/data/app"}),
        )
        .await;
        assert!(!is_error(&result), "default request {i} refused");
    }
    let result = tool_call(
        &ctx.server,
        "cred-a",
        "request_approval",
        json!({"scope": "read", "reason": "x", "path": "secret/data/app"}),
    )
    .await;
    assert!(is_error(&result));
}

#[tokio::test]
async fn concurrent_agents_race_clean() {
    let ctx = test_context().await;
    let mut tasks = Vec::new();
    for i in 0..16 {
        let server = Arc::clone(&ctx.server);
        tasks.push(tokio::spawn(async move {
            let (cred, scope, path) = if i % 2 == 1 {
                ("cred-b", "deploy", "secret/data/deploy")
            } else {
                ("cred-a", "read", "secret/data/app")
            };
            let (status, _) = call_http(
                &server,
                cred,
                "tools/call",
                json!({
                    "name": "request_approval",
                    "arguments": {"scope": scope, "reason": "x", "path": path},
                }),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
}

#[tokio::test]
async fn request_approval_requires_path_and_binds_read() {
    let ctx = test_context().await;
    for args in [
        json!({"scope": "read", "reason": "x"}),
        json!({"scope": "read", "reason": "x", "path": ""}),
        json!({"scope": "read", "reason": "x", "path": "secret/other"}),
        json!({"scope": "read", "reason": "x", "path": "auth/token"}),
    ] {
        let result = tool_call(&ctx.server, "cred-a", "request_approval", args).await;
        assert!(is_error(&result));
    }
    assert_eq!(ctx.bao.logins.lock().unwrap().len(), 0);

    let result = tool_call(
        &ctx.server,
        "cred-a",
        "request_approval",
        json!({
            "scope": "read",
            "reason": "read app secret",
            "path": "secret/data/app",
            "claims": {"target": "app", "path": "secret/data/other"},
        }),
    )
    .await;
    assert!(!is_error(&result));
    let handle = structured(&result)["handle"].as_str().unwrap().to_string();
    assert_eq!(ctx.bao.logins.lock().unwrap().len(), 1);
    let login = ctx.bao.logins.lock().unwrap()[0].clone();
    assert_eq!(login["claims"]["path"], "secret/data/app");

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
        json!({"handle": handle, "path": "secret/data/app/other"}),
    )
    .await;
    assert!(is_error(&result));
    assert!(result_text(&result).contains("path does not match"));

    let result = tool_call(
        &ctx.server,
        "cred-a",
        "read_secret",
        json!({"handle": handle, "path": "secret/data/app"}),
    )
    .await;
    assert_eq!(structured(&result)["data"]["data"]["password"], "hunter2");
}

#[tokio::test]
async fn read_secret_refuses_path_outside_allowlist() {
    let ctx = test_context().await;
    let result = tool_call(
        &ctx.server,
        "cred-a",
        "request_approval",
        json!({"scope": "read", "reason": "read app secret", "path": "secret/data/app"}),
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
    assert!(!is_error(&result));

    for path in [
        "auth/token/lookup-self",
        "sys/mounts",
        "identity/entity/id/1",
        "cubbyhole/app",
        "secret/data/other",
        "secret/data/application",
    ] {
        let result = tool_call(
            &ctx.server,
            "cred-a",
            "read_secret",
            json!({"handle": handle, "path": path}),
        )
        .await;
        assert!(is_error(&result), "path {path} was allowed");
    }
}

#[tokio::test]
async fn scope_without_allowed_paths_refuses_request() {
    let ctx = test_context_with(|cfg| {
        cfg.agents[1].allowed_paths = BTreeMap::new();
    })
    .await;
    let result = tool_call(
        &ctx.server,
        "cred-b",
        "request_approval",
        json!({"scope": "deploy", "reason": "x", "path": "secret/data/deploy"}),
    )
    .await;
    assert!(is_error(&result));
}

#[tokio::test]
async fn poll_approval_uses_agent_rate_limit() {
    let ctx = test_context_with(|cfg| {
        cfg.agents[0].rate_per_minute = 1;
        cfg.agents[0].max_concurrent = 10;
    })
    .await;
    let result = tool_call(
        &ctx.server,
        "cred-a",
        "request_approval",
        json!({"scope": "read", "reason": "x", "path": "secret/data/app"}),
    )
    .await;
    assert!(!is_error(&result));
    let handle = structured(&result)["handle"].as_str().unwrap().to_string();
    let result = tool_call(
        &ctx.server,
        "cred-a",
        "poll_approval",
        json!({"handle": handle}),
    )
    .await;
    assert!(is_error(&result));
}

#[tokio::test]
async fn read_secret_uses_agent_rate_limit() {
    let ctx = test_context_with(|cfg| {
        cfg.agents[0].rate_per_minute = 2;
        cfg.agents[0].max_concurrent = 10;
    })
    .await;
    let result = tool_call(
        &ctx.server,
        "cred-a",
        "request_approval",
        json!({"scope": "read", "reason": "x", "path": "secret/data/app"}),
    )
    .await;
    assert!(!is_error(&result));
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
    assert!(is_error(&result));
}

#[tokio::test]
async fn proxy_does_not_follow_redirect() {
    let (redirect_url, target_called) = start_redirect_bao().await;
    let dir = tempfile::tempdir().unwrap();
    let token = write_token(&dir, "a.token", "enroll-a");
    let mut cfg = base_config(&redirect_url, &token, &token);
    cfg.agents.truncate(1);
    cfg.agents[0].credential_sha256 = hash_hex("cred-a");
    let audit = Arc::new(MemoryAudit::default());
    let audit_sink: Arc<dyn AuditSink> = audit.clone();
    let server = Arc::new(Server::new(cfg, audit_sink).unwrap());
    let result = tool_call(
        &server,
        "cred-a",
        "request_approval",
        json!({"scope": "read", "reason": "x", "path": "secret/data/app"}),
    )
    .await;
    assert!(is_error(&result));
    assert!(!target_called.load(Ordering::SeqCst));
}
