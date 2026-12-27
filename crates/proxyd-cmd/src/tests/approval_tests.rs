use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use proxyd_core::{
    AgentConfig, ApprovalConfig, ApprovalTierConfig, Config, ExecutorConfig, NotificationConfig,
    NtfyConfig, WebhookConfig,
};
use serde_json::{json, Value};
use tower::ServiceExt;

use crate::audit::AuditSink;
use crate::config::validate_approval;
use crate::server::Server;

use super::support::{hash_hex, is_error, result_text, structured, tool_call, MemoryAudit};

const LOCAL_PURPOSE: &str = "Low-risk <local> approval";

async fn capture_server(status: StatusCode) -> (String, Arc<Mutex<Vec<Value>>>) {
    async fn handler(
        State(state): State<(Arc<Mutex<Vec<Value>>>, StatusCode)>,
        body: Bytes,
    ) -> Response {
        let value: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        state.0.lock().unwrap().push(value);
        state.1.into_response()
    }
    let captured = Arc::new(Mutex::new(Vec::new()));
    let state = (Arc::clone(&captured), status);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().route("/", post(handler)).with_state(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}/"), captured)
}

fn test_config(token_file: &str, notification: NotificationConfig) -> Config {
    let mut allowed_paths = BTreeMap::new();
    allowed_paths.insert("read".to_string(), vec!["secret/data/app".to_string()]);
    allowed_paths.insert("weather".to_string(), vec!["weather/current".to_string()]);
    let mut executors = BTreeMap::new();
    executors.insert(
        "weather".to_string(),
        ExecutorConfig {
            kind: "curl".to_string(),
            allowed_hosts: vec!["wttr.example".to_string()],
            allow_http: false,
            allowed_users: Vec::new(),
            known_hosts_file: String::new(),
            credential_path: String::new(),
            timeout_seconds: 15,
            max_stdout_bytes: 1024,
            max_stderr_bytes: 1024,
        },
    );
    Config {
        listen: "127.0.0.1:0".to_string(),
        metrics_listen: "127.0.0.1:0".to_string(),
        tiers: BTreeMap::from([(
            "local".to_string(),
            ApprovalTierConfig {
                purpose: LOCAL_PURPOSE.to_string(),
                approval: "local".to_string(),
                credential: String::new(),
                settings: BTreeMap::new(),
            },
        )]),
        default_tier: "local".to_string(),
        agents: vec![AgentConfig {
            name: "bot-a".to_string(),
            credential_sha256: hash_hex("cred-a"),
            enrollment_token_file: token_file.to_string(),
            approval_tier: "local".to_string(),
            allowed_scopes: vec!["read".to_string(), "weather".to_string()],
            allowed_paths,
            max_concurrent: 2,
            rate_per_minute: 60,
            ..AgentConfig::default()
        }],
        approval: ApprovalConfig {
            listen: "127.0.0.1:18472".to_string(),
            public_url: "http://127.0.0.1:18472".to_string(),
            timeout_seconds: 60,
            notification,
        },
        executors,
        ..Config::default()
    }
}

fn local_context(
    notification: NotificationConfig,
) -> (Arc<Server>, Arc<MemoryAudit>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let token = dir.path().join("a.token");
    fs::write(&token, "enroll-a").unwrap();
    fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
    let cfg = test_config(&token.to_string_lossy(), notification);
    let audit = Arc::new(MemoryAudit::default());
    let audit_sink: Arc<dyn AuditSink> = audit.clone();
    let server = Arc::new(Server::new(cfg, audit_sink).unwrap());
    (server, audit, dir)
}

async fn request(server: &Arc<Server>, scope: &str, path: &str, claims: Value) -> String {
    let result = tool_call(
        server,
        "cred-a",
        "request_approval",
        json!({
            "scope": scope,
            "path": path,
            "reason": "private reason <b>tag</b>",
            "claims": claims,
        }),
    )
    .await;
    assert!(!is_error(&result), "request failed: {result}");
    structured(&result)["handle"].as_str().unwrap().to_string()
}

async fn approval_get(server: &Arc<Server>, uri: &str) -> (StatusCode, String) {
    let app = server.approval_router().unwrap();
    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

async fn decision_post(server: &Arc<Server>, uri: &str, body: Value) -> StatusCode {
    let app = server.approval_router().unwrap();
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    response.status()
}

fn path_of(url: &str) -> String {
    let rest = url.split_once("://").unwrap().1;
    let path = rest.split_once('/').unwrap().1;
    format!("/{path}")
}

fn webhook_only(url: &str) -> NotificationConfig {
    NotificationConfig {
        primary: "webhook".to_string(),
        fallback: String::new(),
        ntfy: NtfyConfig::default(),
        webhook: WebhookConfig {
            url: url.to_string(),
            token_file: String::new(),
        },
    }
}

#[tokio::test]
async fn local_approval_review_and_no_credential_read_secret_flow() {
    let (url, captured) = capture_server(StatusCode::OK).await;
    let (server, audit, _dir) = local_context(webhook_only(&url));
    let handle = request(&server, "read", "secret/data/app", json!({})).await;

    let entries = captured.lock().unwrap().clone();
    assert_eq!(entries.len(), 1, "captured: {entries:?}");
    let entry = &entries[0];
    assert_eq!(entry["tier"], "local");
    assert_eq!(entry["tier_purpose"], LOCAL_PURPOSE);
    assert_eq!(entry["agent"], "bot-a");
    assert_eq!(entry["scope"], "read");
    assert_eq!(entry["path"], "secret/data/app");
    let review_url = entry["review_url"].as_str().unwrap();
    let decision_url = entry["approve"]["url"].as_str().unwrap();

    let poll = tool_call(
        &server,
        "cred-a",
        "poll_approval",
        json!({"handle": handle}),
    )
    .await;
    assert_eq!(structured(&poll)["status"], "pending");

    let (status, page) = approval_get(&server, &path_of(review_url)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Pending"), "{page}");
    assert!(page.contains("Low-risk &lt;local&gt; approval"), "{page}");
    assert!(!page.contains("Low-risk <local> approval"), "{page}");
    assert!(
        page.contains("private reason &lt;b&gt;tag&lt;/b&gt;"),
        "{page}"
    );
    assert!(!page.contains("<b>tag</b>"), "{page}");

    let (status, _) = approval_get(&server, "/approval/not-a-real-id?token=bad").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let approve_body = entry["approve"]["body"].clone();
    let status = decision_post(&server, &path_of(decision_url), approve_body).await;
    assert_eq!(status, StatusCode::OK);

    let poll = tool_call(
        &server,
        "cred-a",
        "poll_approval",
        json!({"handle": handle}),
    )
    .await;
    assert_eq!(structured(&poll)["status"], "approved");

    let result = tool_call(
        &server,
        "cred-a",
        "read_secret",
        json!({"handle": handle, "path": "secret/data/app"}),
    )
    .await;
    assert!(
        is_error(&result),
        "local tier read_secret must fail: {result}"
    );
    assert_eq!(result_text(&result), "read secret failed");

    let (status, page) = approval_get(&server, &path_of(review_url)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Approved"), "{page}");

    let audit_text = audit.text();
    assert!(!audit_text.contains("private reason"));
    assert!(!audit_text.contains("token="));
    assert!(audit_text.contains("\"tier\":\"local\""));
    assert!(audit_text.contains("\"no_credential_provider\""));
}

#[tokio::test]
async fn local_approval_deny_is_terminal() {
    let (url, captured) = capture_server(StatusCode::OK).await;
    let (server, _audit, _dir) = local_context(webhook_only(&url));
    let handle = request(
        &server,
        "weather",
        "weather/current",
        json!({"url": "https://wttr.example/"}),
    )
    .await;
    let entry = captured.lock().unwrap()[0].clone();
    let decision_url = entry["deny"]["url"].as_str().unwrap();
    let deny_body = entry["deny"]["body"].clone();
    assert_eq!(
        decision_post(&server, &path_of(decision_url), deny_body).await,
        StatusCode::OK
    );
    let poll = tool_call(
        &server,
        "cred-a",
        "poll_approval",
        json!({"handle": handle}),
    )
    .await;
    assert_eq!(structured(&poll)["status"], "denied");
    let again = tool_call(&server, "cred-a", "execute", json!({"handle": handle})).await;
    assert!(is_error(&again));
}

#[tokio::test]
async fn ntfy_primary_sends_actions_without_fallback() {
    let (ntfy_url, ntfy_captured) = capture_server(StatusCode::OK).await;
    let (webhook_url, webhook_captured) = capture_server(StatusCode::OK).await;
    let notification = NotificationConfig {
        primary: "ntfy".to_string(),
        fallback: "webhook".to_string(),
        ntfy: NtfyConfig {
            url: ntfy_url.trim_end_matches('/').to_string(),
            topic: "proxyd-approvals".to_string(),
            token_file: String::new(),
            priority: 4,
        },
        webhook: WebhookConfig {
            url: webhook_url,
            token_file: String::new(),
        },
    };
    let (server, _audit, _dir) = local_context(notification);
    let _ = request(
        &server,
        "weather",
        "weather/current",
        json!({"url": "https://wttr.example/"}),
    )
    .await;
    let ntfy = ntfy_captured.lock().unwrap().clone();
    assert_eq!(ntfy.len(), 1);
    assert_eq!(ntfy[0]["topic"], "proxyd-approvals");
    assert_eq!(ntfy[0]["priority"], 4);
    let message = ntfy[0]["message"].as_str().unwrap();
    assert!(message.contains("Tier: local"), "{message}");
    assert!(message.contains(LOCAL_PURPOSE), "{message}");
    assert!(ntfy[0]["click"].as_str().unwrap().contains("/approval/"));
    assert_eq!(ntfy[0]["actions"].as_array().unwrap().len(), 3);
    assert!(webhook_captured.lock().unwrap().is_empty());
}

#[tokio::test]
async fn failed_primary_notifier_uses_fallback_once() {
    let (primary_url, primary_captured) = capture_server(StatusCode::INTERNAL_SERVER_ERROR).await;
    let (fallback_url, fallback_captured) = capture_server(StatusCode::OK).await;
    let notification = NotificationConfig {
        primary: "webhook".to_string(),
        fallback: "ntfy".to_string(),
        ntfy: NtfyConfig {
            url: fallback_url.trim_end_matches('/').to_string(),
            topic: "proxyd-fallback".to_string(),
            token_file: String::new(),
            priority: 3,
        },
        webhook: WebhookConfig {
            url: primary_url,
            token_file: String::new(),
        },
    };
    let (server, _audit, _dir) = local_context(notification);
    let handle = request(
        &server,
        "weather",
        "weather/current",
        json!({"url": "https://wttr.example/"}),
    )
    .await;
    assert!(!handle.is_empty());
    assert_eq!(primary_captured.lock().unwrap().len(), 1);
    let fallback = fallback_captured.lock().unwrap().clone();
    assert_eq!(fallback.len(), 1);
    assert_eq!(fallback[0]["topic"], "proxyd-fallback");
    assert_eq!(fallback[0]["priority"], 3);
    assert!(fallback[0]["message"]
        .as_str()
        .unwrap()
        .contains("Tier: local"));
}

#[tokio::test]
async fn both_notifiers_fail_returns_error_and_removes_request() {
    let (first_url, _) = capture_server(StatusCode::INTERNAL_SERVER_ERROR).await;
    let (second_url, _) = capture_server(StatusCode::INTERNAL_SERVER_ERROR).await;
    let notification = NotificationConfig {
        primary: "webhook".to_string(),
        fallback: "ntfy".to_string(),
        ntfy: NtfyConfig {
            url: second_url.trim_end_matches('/').to_string(),
            topic: "proxyd".to_string(),
            token_file: String::new(),
            priority: 3,
        },
        webhook: WebhookConfig {
            url: first_url,
            token_file: String::new(),
        },
    };
    let (server, _audit, _dir) = local_context(notification);
    let result = tool_call(
        &server,
        "cred-a",
        "request_approval",
        json!({
            "scope": "weather",
            "path": "weather/current",
            "reason": "r",
            "claims": {"url": "https://wttr.example/"},
        }),
    )
    .await;
    assert!(is_error(&result));
    assert!(result_text(&result).contains("approval login failed"));
}

#[test]
fn validate_approval_rejects_bad_states() {
    let mut cfg = test_config(
        "/tmp/token",
        webhook_only("https://bridge.example/approval"),
    );
    assert!(validate_approval(&cfg).is_ok());

    let mut missing_public = cfg.clone();
    missing_public.approval.public_url = String::new();
    assert!(validate_approval(&missing_public).is_err());

    let mut same_fallback = cfg.clone();
    same_fallback.approval.notification.fallback = "webhook".to_string();
    assert!(validate_approval(&same_fallback).is_err());

    let mut bad_primary = cfg.clone();
    bad_primary.approval.notification.primary = "email".to_string();
    assert!(validate_approval(&bad_primary).is_err());

    let mut bad_ntfy = cfg.clone();
    bad_ntfy.approval.notification.primary = "ntfy".to_string();
    bad_ntfy.approval.notification.ntfy.url = "https://ntfy.example".to_string();
    bad_ntfy.approval.notification.ntfy.topic = String::new();
    assert!(validate_approval(&bad_ntfy).is_err());

    let mut bad_priority = cfg.clone();
    bad_priority.approval.notification.primary = "ntfy".to_string();
    bad_priority.approval.notification.ntfy.url = "https://ntfy.example".to_string();
    bad_priority.approval.notification.ntfy.topic = "proxyd".to_string();
    bad_priority.approval.notification.ntfy.priority = 9;
    assert!(validate_approval(&bad_priority).is_err());

    cfg.approval.listen = String::new();
    assert!(validate_approval(&cfg).is_err());
}

#[tokio::test]
async fn approval_listener_is_separate_from_mcp_routes() {
    let (url, _captured) = capture_server(StatusCode::OK).await;
    let (server, _audit, _dir) = local_context(webhook_only(&url));
    let approval = server.approval_router().unwrap();
    let response = approval
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let mcp = crate::mcp::router(Arc::clone(&server));
    let response = mcp
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/approval/abc")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[test]
fn local_context_has_executor_config() {
    let (server, _audit, _dir) = local_context(NotificationConfig::default());
    assert!(server.metrics_text().contains("proxyd_cmd_build_info"));
}
