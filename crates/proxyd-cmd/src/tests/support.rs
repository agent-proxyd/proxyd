use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{header, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use proxyd_core::{AgentConfig, ApprovalTierConfig, Config};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tower::ServiceExt;

use crate::audit::AuditSink;
use crate::server::{lock, Clock, Server};

#[derive(Default)]
pub(crate) struct FakeBaoState {
    pub(crate) logins: Mutex<Vec<Value>>,
}

async fn fake_login(State(state): State<Arc<FakeBaoState>>, body: Bytes) -> Response {
    let value: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    lock(&state.logins).push(value);
    Json(json!({
        "data": {
            "request_id": "req-1",
            "poll_token": "poll-secret",
            "status": "pending",
            "expires_in_seconds": 45,
        }
    }))
    .into_response()
}

async fn fake_poll(body: Bytes) -> Response {
    let value: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    if value.get("poll_token").and_then(Value::as_str) != Some("poll-secret") {
        return StatusCode::BAD_REQUEST.into_response();
    }
    Json(json!({
        "data": {"status": "approved"},
        "auth": {"client_token": "issued-token-secret"},
    }))
    .into_response()
}

fn token_ok(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get("X-Vault-Token")
        .and_then(|value| value.to_str().ok())
        == Some("issued-token-secret")
}

async fn read_app(headers: axum::http::HeaderMap) -> Response {
    if !token_ok(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    Json(json!({"data": {"data": {"password": "hunter2"}}})).into_response()
}

async fn read_deploy(headers: axum::http::HeaderMap) -> Response {
    if !token_ok(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    Json(json!({"data": {"data": {"kubeconfig": "example"}}})).into_response()
}

async fn lookup_self(headers: axum::http::HeaderMap) -> Response {
    if !token_ok(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    Json(json!({"data": {"id": "issued-token-secret"}})).into_response()
}

pub(crate) async fn start_fake_bao() -> (String, Arc<FakeBaoState>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(FakeBaoState::default());
    let app = Router::new()
        .route("/v1/auth/approval/login", post(fake_login))
        .route("/v1/auth/approval/poll", post(fake_poll))
        .route("/v1/auth/token/lookup-self", get(lookup_self))
        .route("/v1/secret/data/app", get(read_app))
        .route("/v1/secret/data/deploy", get(read_deploy))
        .with_state(Arc::clone(&state));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), state)
}

pub(crate) struct DelayedBaoState {
    pub(crate) poll_calls: AtomicUsize,
    pub(crate) started: tokio::sync::Notify,
    pub(crate) release: tokio::sync::Notify,
    pub(crate) status: Mutex<String>,
}

async fn delayed_login() -> Json<Value> {
    Json(json!({
        "data": {
            "request_id": "req-1",
            "poll_token": "poll-secret",
            "status": "pending",
            "expires_in_seconds": 45,
        }
    }))
}

async fn delayed_poll(State(state): State<Arc<DelayedBaoState>>) -> Json<Value> {
    let call = state.poll_calls.fetch_add(1, Ordering::SeqCst);
    if call == 0 {
        state.started.notify_one();
        state.release.notified().await;
    }
    let status = lock(&state.status).clone();
    let status = if status.is_empty() {
        "approved".to_string()
    } else {
        status
    };
    Json(json!({
        "data": {"status": status},
        "auth": {"client_token": "issued-token-secret"},
    }))
}

pub(crate) async fn start_delayed_bao() -> (String, Arc<DelayedBaoState>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(DelayedBaoState {
        poll_calls: AtomicUsize::new(0),
        started: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
        status: Mutex::new(String::new()),
    });
    let app = Router::new()
        .route("/v1/auth/approval/login", post(delayed_login))
        .route("/v1/auth/approval/poll", post(delayed_poll))
        .with_state(Arc::clone(&state));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), state)
}

async fn target_handler(State(called): State<Arc<AtomicBool>>) -> Response {
    called.store(true, Ordering::SeqCst);
    StatusCode::OK.into_response()
}

async fn redirect_handler(State(target): State<String>) -> Response {
    (StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, target)]).into_response()
}

pub(crate) async fn start_redirect_bao() -> (String, Arc<AtomicBool>) {
    let target_called = Arc::new(AtomicBool::new(false));
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_app = Router::new()
        .fallback(target_handler)
        .with_state(Arc::clone(&target_called));
    tokio::spawn(async move {
        let _ = axum::serve(target_listener, target_app).await;
    });
    let target_url = format!("http://{target_addr}/v1/auth/approval/login");

    let redirect_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirect_addr = redirect_listener.local_addr().unwrap();
    let redirect_app = Router::new()
        .fallback(redirect_handler)
        .with_state(target_url);
    tokio::spawn(async move {
        let _ = axum::serve(redirect_listener, redirect_app).await;
    });
    (format!("http://{redirect_addr}"), target_called)
}

#[derive(Default)]
pub(crate) struct MemoryAudit {
    buffer: Mutex<String>,
}

impl AuditSink for MemoryAudit {
    fn write_line(&self, line: &str) {
        let mut buffer = lock(&self.buffer);
        buffer.push_str(line);
        buffer.push('\n');
    }
}

impl MemoryAudit {
    pub(crate) fn text(&self) -> String {
        lock(&self.buffer).clone()
    }
}

pub(crate) struct TestClock {
    current: Mutex<Instant>,
}

impl TestClock {
    pub(crate) fn new(base: Instant) -> Arc<Self> {
        Arc::new(Self {
            current: Mutex::new(base),
        })
    }

    pub(crate) fn advance(&self, duration: Duration) {
        let mut current = lock(&self.current);
        *current += duration;
    }
}

impl Clock for TestClock {
    fn now(&self) -> Instant {
        *lock(&self.current)
    }
}

pub(crate) fn hash_hex(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    hex::encode(digest)
}

pub(crate) fn write_token(dir: &TempDir, name: &str, content: &str) -> String {
    let path = dir.path().join(name);
    fs::write(&path, content).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    path.to_string_lossy().into_owned()
}

pub(crate) fn openbao_tier(bao_url: &str) -> ApprovalTierConfig {
    ApprovalTierConfig {
        purpose: "External policy approval for secrets".to_string(),
        approval: "openbao".to_string(),
        credential: "openbao".to_string(),
        settings: BTreeMap::from([(
            "openbao".to_string(),
            json!({
                "bao_addr": bao_url,
                "mount": "auth/approval",
                "ca_cert_file": ""
            }),
        )]),
    }
}

pub(crate) fn openbao_tiers(bao_url: &str) -> BTreeMap<String, ApprovalTierConfig> {
    BTreeMap::from([("remote".to_string(), openbao_tier(bao_url))])
}

pub(crate) fn base_config(bao_url: &str, token_a: &str, token_b: &str) -> Config {
    let mut paths_a = BTreeMap::new();
    paths_a.insert("read".to_string(), vec!["secret/data/app".to_string()]);
    let mut paths_b = BTreeMap::new();
    paths_b.insert("deploy".to_string(), vec!["secret/data/deploy".to_string()]);
    Config {
        listen: String::new(),
        metrics_listen: String::new(),
        tiers: openbao_tiers(bao_url),
        default_tier: "remote".to_string(),
        tls_cert_file: String::new(),
        tls_key_file: String::new(),
        client_ca_file: String::new(),
        allow_plain_http: false,
        agents: vec![
            AgentConfig {
                name: "bot-a".to_string(),
                credential_sha256: hash_hex("cred-a"),
                credential_file: String::new(),
                client_cert_sha256: String::new(),
                enrollment_token_file: token_a.to_string(),
                approval_tier: "remote".to_string(),
                allowed_scopes: vec!["read".to_string()],
                allowed_paths: paths_a,
                max_concurrent: 2,
                rate_per_minute: 60,
            },
            AgentConfig {
                name: "bot-b".to_string(),
                credential_sha256: hash_hex("cred-b"),
                credential_file: String::new(),
                client_cert_sha256: String::new(),
                enrollment_token_file: token_b.to_string(),
                approval_tier: "remote".to_string(),
                allowed_scopes: vec!["deploy".to_string()],
                allowed_paths: paths_b,
                max_concurrent: 2,
                rate_per_minute: 60,
            },
        ],
        minions: Default::default(),
        executors: Default::default(),
        approval: Default::default(),
    }
}

pub(crate) struct TestContext {
    pub(crate) server: Arc<Server>,
    pub(crate) audit: Arc<MemoryAudit>,
    pub(crate) bao: Arc<FakeBaoState>,
    pub(crate) clock: Arc<TestClock>,
    pub(crate) _dir: TempDir,
}

pub(crate) async fn test_context_with<F>(mutate: F) -> TestContext
where
    F: FnOnce(&mut Config),
{
    let (bao_url, bao) = start_fake_bao().await;
    let dir = tempfile::tempdir().unwrap();
    let token_a = write_token(&dir, "a.token", "enroll-a");
    let token_b = write_token(&dir, "b.token", "enroll-b");
    let mut cfg = base_config(&bao_url, &token_a, &token_b);
    mutate(&mut cfg);
    let audit = Arc::new(MemoryAudit::default());
    let audit_sink: Arc<dyn AuditSink> = audit.clone();
    let clock = TestClock::new(Instant::now());
    let clock_trait: Arc<dyn Clock> = clock.clone();
    let server = Arc::new(Server::new_with_clock(cfg, audit_sink, clock_trait).unwrap());
    TestContext {
        server,
        audit,
        bao,
        clock,
        _dir: dir,
    }
}

pub(crate) async fn test_context() -> TestContext {
    test_context_with(|_| {}).await
}

pub(crate) async fn call_http(
    server: &Arc<Server>,
    cred: &str,
    method: &str,
    params: Value,
) -> (StatusCode, Value) {
    let app = crate::mcp::router(Arc::clone(server));
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    })
    .to_string();
    let mut builder = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("content-type", "application/json");
    if !cred.is_empty() {
        builder = builder.header("authorization", format!("Bearer {cred}"));
    }
    let request = builder.body(Body::from(body)).unwrap();
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

pub(crate) async fn tool_call(server: &Arc<Server>, cred: &str, name: &str, args: Value) -> Value {
    let (_, response) = call_http(
        server,
        cred,
        "tools/call",
        json!({"name": name, "arguments": args}),
    )
    .await;
    response.get("result").cloned().unwrap_or(Value::Null)
}

pub(crate) fn structured(result: &Value) -> Value {
    result
        .get("structuredContent")
        .cloned()
        .unwrap_or(Value::Null)
}

pub(crate) fn result_text(result: &Value) -> String {
    result
        .pointer("/content/0/text")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

pub(crate) fn is_error(result: &Value) -> bool {
    result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}
