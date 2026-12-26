use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use proxyd_core::HandleStatus;
use serde_json::json;
use tempfile::TempDir;

use crate::audit::AuditSink;
use crate::server::{lock, Clock, Server, HANDLE_COLLECT_GRACE};

use super::support::{
    base_config, is_error, start_delayed_bao, structured, test_context, test_context_with,
    tool_call, write_token, DelayedBaoState, MemoryAudit, TestClock,
};

async fn delayed_context() -> (
    Arc<Server>,
    Arc<MemoryAudit>,
    Arc<DelayedBaoState>,
    Arc<TestClock>,
    TempDir,
) {
    let (bao_url, bao) = start_delayed_bao().await;
    let dir = tempfile::tempdir().unwrap();
    let token_a = write_token(&dir, "a.token", "enroll-a");
    let token_b = write_token(&dir, "b.token", "enroll-b");
    let cfg = base_config(&bao_url, &token_a, &token_b);
    let audit = Arc::new(MemoryAudit::default());
    let audit_sink: Arc<dyn AuditSink> = audit.clone();
    let clock = TestClock::new(std::time::Instant::now());
    let clock_trait: Arc<dyn Clock> = clock.clone();
    let server = Arc::new(Server::new_with_clock(cfg, audit_sink, clock_trait).unwrap());
    (server, audit, bao, clock, dir)
}

#[tokio::test]
async fn expired_handle_releases_concurrency_slot() {
    let ctx = test_context_with(|cfg| {
        cfg.agents[0].max_concurrent = 1;
        cfg.agents[0].rate_per_minute = 60;
    })
    .await;
    let result = tool_call(
        &ctx.server,
        "cred-a",
        "request_approval",
        json!({"scope": "read", "reason": "first", "path": "secret/data/app"}),
    )
    .await;
    assert!(!is_error(&result));
    let handle = structured(&result)["handle"].as_str().unwrap().to_string();

    let result = tool_call(
        &ctx.server,
        "cred-a",
        "request_approval",
        json!({"scope": "read", "reason": "second", "path": "secret/data/app"}),
    )
    .await;
    assert!(is_error(&result));

    ctx.clock
        .advance(Duration::from_secs(45) + Duration::from_secs(6 * 60));
    let result = tool_call(
        &ctx.server,
        "cred-a",
        "request_approval",
        json!({"scope": "read", "reason": "third", "path": "secret/data/app"}),
    )
    .await;
    assert!(!is_error(&result));

    let result = tool_call(
        &ctx.server,
        "cred-a",
        "poll_approval",
        json!({"handle": handle}),
    )
    .await;
    assert_eq!(structured(&result)["status"], "expired");
}

#[tokio::test]
async fn read_secret_refuses_expired_approved_handle() {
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

    ctx.clock
        .advance(Duration::from_secs(48) + HANDLE_COLLECT_GRACE);
    let result = tool_call(
        &ctx.server,
        "cred-a",
        "read_secret",
        json!({"handle": handle, "path": "secret/data/app"}),
    )
    .await;
    assert!(is_error(&result));

    let handles = lock(&ctx.server.handles);
    let entry = handles.get(&handle).unwrap();
    assert_eq!(entry.status, HandleStatus::Expired);
    assert!(entry.token.is_none());
}

#[tokio::test]
async fn background_sweep_expires_handle_without_tool_call() {
    let ctx = test_context_with(|cfg| {
        cfg.agents[0].max_concurrent = 1;
        cfg.agents[0].rate_per_minute = 60;
    })
    .await;
    let result = tool_call(
        &ctx.server,
        "cred-a",
        "request_approval",
        json!({"scope": "read", "reason": "x", "path": "secret/data/app"}),
    )
    .await;
    let handle = structured(&result)["handle"].as_str().unwrap().to_string();
    let task = ctx
        .server
        .start_expiry_task_with_interval(Duration::from_millis(10));
    ctx.clock
        .advance(Duration::from_secs(45) + HANDLE_COLLECT_GRACE + Duration::from_secs(1));
    tokio::time::sleep(Duration::from_millis(40)).await;
    task.abort();

    let handles = lock(&ctx.server.handles);
    let entry = handles.get(&handle).unwrap();
    assert_eq!(entry.status, HandleStatus::Expired);
    assert!(entry.token.is_none());
    let agent = ctx.server.agents.get("bot-a").unwrap();
    assert_eq!(agent.pending_count(), 0);
}

#[tokio::test]
async fn poll_allows_one_in_flight_per_handle() {
    let (server, _audit, bao, _clock, _dir) = delayed_context().await;
    let result = tool_call(
        &server,
        "cred-a",
        "request_approval",
        json!({"scope": "read", "reason": "x", "path": "secret/data/app"}),
    )
    .await;
    let handle = structured(&result)["handle"].as_str().unwrap().to_string();

    let first_server = Arc::clone(&server);
    let first_handle = handle.clone();
    let first = tokio::spawn(async move {
        tool_call(
            &first_server,
            "cred-a",
            "poll_approval",
            json!({"handle": first_handle}),
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(5), bao.started.notified())
        .await
        .unwrap();

    let result = tool_call(
        &server,
        "cred-a",
        "poll_approval",
        json!({"handle": handle}),
    )
    .await;
    assert!(is_error(&result));
    assert_eq!(bao.poll_calls.load(Ordering::SeqCst), 1);

    bao.release.notify_one();
    let result = tokio::time::timeout(Duration::from_secs(5), first)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(structured(&result)["status"], "approved");
    let agent = server.agents.get("bot-a").unwrap();
    assert_eq!(agent.pending_count(), 0);
}

#[tokio::test]
async fn poll_does_not_overwrite_expired_handle() {
    let (server, _audit, bao, clock, _dir) = delayed_context().await;
    let result = tool_call(
        &server,
        "cred-a",
        "request_approval",
        json!({"scope": "read", "reason": "x", "path": "secret/data/app"}),
    )
    .await;
    let handle = structured(&result)["handle"].as_str().unwrap().to_string();

    let first_server = Arc::clone(&server);
    let first_handle = handle.clone();
    let first = tokio::spawn(async move {
        tool_call(
            &first_server,
            "cred-a",
            "poll_approval",
            json!({"handle": first_handle}),
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(5), bao.started.notified())
        .await
        .unwrap();
    clock.advance(Duration::from_secs(48) + HANDLE_COLLECT_GRACE);
    let _ = server.expire_handles_at(clock.now());
    bao.release.notify_one();

    let result = tokio::time::timeout(Duration::from_secs(5), first)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(structured(&result)["status"], "expired");

    let handles = lock(&server.handles);
    let entry = handles.get(&handle).unwrap();
    assert_eq!(entry.status, HandleStatus::Expired);
    assert!(entry.token.is_none());
    let agent = server.agents.get("bot-a").unwrap();
    assert_eq!(agent.pending_count(), 0);
}
