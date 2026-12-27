//! Logging OpenBao test provider for proxyd.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use proxyd_core::{validate_label_value, validate_scope, validate_secret_path, HandleStatus};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub mod logging;
mod metrics;

const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_LOG_ENTRIES: usize = 256;
const EXPIRES_SECONDS: u64 = 45;
const SSH_CREDENTIAL_PATH: &str = "secret/ssh/proxyd";

#[derive(Clone)]
struct SshKey {
    private_key: String,
    public_key: String,
}

/// Logging OpenBao provider test service.
#[derive(Clone)]
pub struct ProxydAuditor {
    state: Arc<Mutex<AuditorState>>,
    ssh_key: Arc<Mutex<Option<SshKey>>>,
    agent_token_hash: Option<[u8; 32]>,
    mirror_stdout: bool,
    metrics: Arc<metrics::AuditorMetrics>,
}

impl Default for ProxydAuditor {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Default)]
struct AuditorState {
    next: u64,
    log: VecDeque<Value>,
    requests: BTreeMap<String, PendingRequest>,
    grants: BTreeSet<String>,
}

#[derive(Debug)]
struct PendingRequest {
    poll_token: String,
    grant: String,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn add_log_fields(object: &mut Map<String, Value>) {
    object.insert("time".to_string(), Value::String(logging::now_rfc3339()));
    object.insert("level".to_string(), Value::String("info".to_string()));
    object.insert(
        "service".to_string(),
        Value::String(logging::SERVICE.to_string()),
    );
    object.insert("event".to_string(), Value::String("request".to_string()));
}

impl ProxydAuditor {
    /// Build one auditor with an empty request log.
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(AuditorState::default())),
            ssh_key: Arc::new(Mutex::new(None)),
            agent_token_hash: None,
            mirror_stdout: false,
            metrics: Arc::new(metrics::AuditorMetrics::new()),
        }
    }

    /// Require one configured agent enrollment token hash.
    pub fn with_agent_token_hash(mut self, hash: [u8; 32]) -> Self {
        self.agent_token_hash = Some(hash);
        self
    }

    /// Print each sanitized request record as one JSON line on stdout.
    pub fn with_stdout(mut self) -> Self {
        self.mirror_stdout = true;
        self
    }

    /// Build the HTTP router for the auditor endpoints.
    pub fn router(&self) -> Router {
        Router::new()
            .route("/healthz", get(healthz))
            .route("/requests", get(handle_requests))
            .route("/ssh-public-key", get(handle_ssh_public_key))
            .route("/v1/auth/approval/login", post(handle_login))
            .route("/v1/auth/approval/poll", post(handle_poll))
            .route("/v1/secret/{*path}", get(handle_secret))
            .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
            .with_state(self.clone())
    }

    fn ensure_ssh_key(&self) -> Option<SshKey> {
        let mut guard = lock(&self.ssh_key);
        if let Some(key) = guard.as_ref() {
            return Some(key.clone());
        }
        let dir = tempfile::Builder::new()
            .prefix("proxyd-auditor-ssh-")
            .tempdir()
            .ok()?;
        let key_path = dir.path().join("id_ed25519");
        let public_path = dir.path().join("id_ed25519.pub");
        let status = std::process::Command::new("ssh-keygen")
            .args([
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "proxyd-auditor",
                "-f",
            ])
            .arg(&key_path)
            .status()
            .ok()?;
        if !status.success() {
            return None;
        }
        let private_key = std::fs::read_to_string(&key_path).ok()?;
        let public_key = std::fs::read_to_string(&public_path).ok()?;
        let key = SshKey {
            private_key,
            public_key: public_key.trim().to_string(),
        };
        *guard = Some(key.clone());
        Some(key)
    }

    /// Build the private metrics router.
    pub fn metrics_router(&self) -> Router {
        metrics::router(self.clone())
    }

    /// Return a copy of the bounded request log.
    pub fn snapshot(&self) -> Vec<Value> {
        lock(&self.state).log.iter().cloned().collect()
    }

    fn record(&self, state: &mut AuditorState, mut entry: Value) {
        if let Value::Object(object) = &mut entry {
            add_log_fields(object);
        }
        if self.mirror_stdout {
            if let Ok(line) = serde_json::to_string(&entry) {
                println!("{line}");
            }
        }
        if state.log.len() >= MAX_LOG_ENTRIES {
            state.log.pop_front();
        }
        state.log.push_back(entry);
    }
}

async fn healthz() -> &'static str {
    "ok\n"
}

async fn handle_requests(State(auditor): State<ProxydAuditor>) -> Json<Value> {
    Json(json!({"requests": auditor.snapshot()}))
}

async fn handle_ssh_public_key(State(auditor): State<ProxydAuditor>) -> Response {
    let Some(key) = auditor.ensure_ssh_key() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "ssh key unavailable\n").into_response();
    };
    (
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        format!("{}\n", key.public_key),
    )
        .into_response()
}

async fn handle_login(State(auditor): State<ProxydAuditor>, body: Bytes) -> Response {
    let value: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            auditor.metrics.request("login", "bad_json");
            return bad_request("invalid login JSON");
        }
    };
    let agent_id = value.get("agent_id").and_then(Value::as_str).unwrap_or("");
    let scope = value.get("scope").and_then(Value::as_str).unwrap_or("");
    let reason = value.get("reason").and_then(Value::as_str).unwrap_or("");
    let agent_token = value
        .get("agent_token")
        .and_then(Value::as_str)
        .unwrap_or("");
    let claims = value.get("claims").and_then(Value::as_object);
    let path = claims
        .and_then(|claims| claims.get("path"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let claim_keys: Vec<String> = claims
        .map(|claims| claims.keys().cloned().collect())
        .unwrap_or_default();
    let agent_valid = validate_label_value(agent_id).is_ok();
    let scope_valid = validate_scope(scope).is_ok();
    let path_valid = validate_secret_path(path).is_ok();
    let agent_token_ok = match &auditor.agent_token_hash {
        Some(expected) => {
            let actual: [u8; 32] = Sha256::digest(agent_token.as_bytes()).into();
            bool::from(actual.ct_eq(expected))
        }
        None => true,
    };
    let entry = json!({
        "request": "login",
        "method": "POST",
        "path": "/v1/auth/approval/login",
        "agent_id": agent_id,
        "agent_valid": agent_valid,
        "scope": scope,
        "scope_valid": scope_valid,
        "path_valid": path_valid,
        "claim_keys": claim_keys,
        "reason_bytes": reason.len(),
        "agent_token_present": !agent_token.is_empty(),
        "agent_token_ok": agent_token_ok,
    });

    let mut state = lock(&auditor.state);
    state.next = state.next.saturating_add(1);
    let number = state.next;
    let request_id = format!("req-{number}");
    let poll_token = format!("poll-{number}");
    let grant = format!("grant-{number}");
    state.requests.insert(
        request_id.clone(),
        PendingRequest {
            poll_token: poll_token.clone(),
            grant,
        },
    );
    auditor.record(&mut state, entry);
    drop(state);

    if !agent_valid || !scope_valid || !path_valid || !agent_token_ok {
        auditor.metrics.request("login", "invalid_request");
        return bad_request("invalid login request");
    }
    auditor.metrics.request("login", "ok");
    Json(json!({
        "data": {
            "request_id": request_id,
            "poll_token": poll_token,
            "status": HandleStatus::Pending.as_str(),
            "expires_in_seconds": EXPIRES_SECONDS
        }
    }))
    .into_response()
}

async fn handle_poll(State(auditor): State<ProxydAuditor>, body: Bytes) -> Response {
    let value: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            auditor.metrics.request("poll", "bad_json");
            return bad_request("invalid poll JSON");
        }
    };
    let request_id = value
        .get("request_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    let poll_token = value
        .get("poll_token")
        .and_then(Value::as_str)
        .unwrap_or("");

    let mut state = lock(&auditor.state);
    let poll_token_ok = state
        .requests
        .get(request_id)
        .is_some_and(|entry| entry.poll_token == poll_token);
    let grant = if poll_token_ok {
        let grant = state
            .requests
            .get(request_id)
            .map(|entry| entry.grant.clone());
        if let Some(grant) = &grant {
            state.grants.insert(grant.clone());
        }
        grant
    } else {
        None
    };
    let entry = json!({
        "request": "poll",
        "method": "POST",
        "path": "/v1/auth/approval/poll",
        "request_id": request_id,
        "poll_token_ok": poll_token_ok,
        "status": if grant.is_some() {
            HandleStatus::Approved.as_str()
        } else {
            "refused"
        },
    });
    auditor.record(&mut state, entry);
    drop(state);

    match grant {
        Some(grant) => {
            auditor.metrics.request("poll", "ok");
            Json(json!({
                "data": {"status": HandleStatus::Approved.as_str()},
                "auth": {"client_token": grant}
            }))
            .into_response()
        }
        None => {
            auditor.metrics.request("poll", "forbidden");
            forbidden("poll token refused")
        }
    }
}

async fn handle_secret(
    State(auditor): State<ProxydAuditor>,
    Path(path): Path<String>,
    headers: HeaderMap,
) -> Response {
    let full_path = format!("secret/{path}");
    let path_valid = validate_secret_path(&full_path).is_ok();
    let token = headers
        .get("X-Vault-Token")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let token_ok = lock(&auditor.state).grants.contains(token);
    let entry = json!({
        "request": "secret",
        "method": "GET",
        "path": "/v1/secret",
        "path_valid": path_valid,
        "token_ok": token_ok,
    });
    {
        let mut state = lock(&auditor.state);
        auditor.record(&mut state, entry);
    }
    if !token_ok {
        auditor.metrics.request("secret", "forbidden");
        return forbidden("permission denied");
    }
    if !path_valid {
        auditor.metrics.request("secret", "bad_request");
        return bad_request("invalid secret path");
    }
    if full_path == SSH_CREDENTIAL_PATH {
        let Some(key) = auditor.ensure_ssh_key() else {
            auditor.metrics.request("secret", "error");
            return (StatusCode::INTERNAL_SERVER_ERROR, "ssh key unavailable").into_response();
        };
        auditor.metrics.request("secret", "ok");
        return Json(json!({
            "data": {
                "data": {
                    "path": full_path,
                    "private_key": key.private_key
                }
            }
        }))
        .into_response();
    }
    auditor.metrics.request("secret", "ok");
    Json(json!({
        "data": {
            "data": {
                "path": full_path,
                "value": "proxyd-auditor"
            }
        }
    }))
    .into_response()
}

fn bad_request(message: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({"errors": [message]}))).into_response()
}

fn forbidden(message: &str) -> Response {
    (StatusCode::FORBIDDEN, Json(json!({"errors": [message]}))).into_response()
}

#[cfg(test)]
mod tests;
