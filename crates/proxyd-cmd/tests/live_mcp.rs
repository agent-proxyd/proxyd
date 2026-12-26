#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use proxyd_core::{validate_scope, validate_secret_path, HandleStatus};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{ChildStdin, ChildStdout, Command};

const REASON: &str = "capture live request";
const CLAIM_VALUE: &str = "web01-live";

// ProxydAuditor is the logging OpenBao test fixture.
// It records the request fields that proxyd sends.
struct ProxydAuditor {
    addr: String,
    log: AuditorLog,
}

type AuditorLog = Arc<Mutex<Vec<Value>>>;

fn push_log(log: &AuditorLog, entry: Value) {
    log.lock().unwrap().push(entry);
}

async fn auditor_login(State(log): State<AuditorLog>, body: Bytes) -> Response {
    let value: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let scope = value.get("scope").and_then(Value::as_str).unwrap_or("");
    let path = value
        .get("claims")
        .and_then(|claims| claims.get("path"))
        .and_then(Value::as_str)
        .unwrap_or("");
    push_log(
        &log,
        json!({
            "request": "login",
            "method": "POST",
            "path": "/v1/auth/approval/login",
            "agent_id": value.get("agent_id").cloned().unwrap_or(Value::Null),
            "scope": value.get("scope").cloned().unwrap_or(Value::Null),
            "scope_valid": validate_scope(scope).is_ok(),
            "path_valid": validate_secret_path(path).is_ok(),
            "reason": value.get("reason").cloned().unwrap_or(Value::Null),
            "claims": value.get("claims").cloned().unwrap_or(Value::Null),
            "agent_token_ok": value.get("agent_token").and_then(Value::as_str)
                == Some("enroll-live"),
        }),
    );
    Json(json!({
        "data": {
            "request_id": "req-live",
            "poll_token": "poll-live",
            "status": HandleStatus::Pending.as_str(),
            "expires_in_seconds": 45
        }
    }))
    .into_response()
}

async fn auditor_poll(State(log): State<AuditorLog>, body: Bytes) -> Response {
    let value: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    push_log(
        &log,
        json!({
            "request": "poll",
            "method": "POST",
            "path": "/v1/auth/approval/poll",
            "request_id": value.get("request_id").cloned().unwrap_or(Value::Null),
            "poll_token_ok": value.get("poll_token").and_then(Value::as_str)
                == Some("poll-live"),
        }),
    );
    Json(json!({
        "data": {"status": HandleStatus::Approved.as_str()},
        "auth": {"client_token": "issued-live-secret"}
    }))
    .into_response()
}

async fn auditor_secret(State(log): State<AuditorLog>, headers: HeaderMap) -> Response {
    let token_ok = headers
        .get("X-Vault-Token")
        .and_then(|value| value.to_str().ok())
        == Some("issued-live-secret");
    push_log(
        &log,
        json!({
            "request": "secret",
            "method": "GET",
            "path": "/v1/secret/data/app",
            "token_ok": token_ok,
        }),
    );
    if !token_ok {
        return StatusCode::FORBIDDEN.into_response();
    }
    Json(json!({"data": {"data": {"password": "hunter2"}}})).into_response()
}

async fn start_proxyd_auditor() -> ProxydAuditor {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log: AuditorLog = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route("/v1/auth/approval/login", post(auditor_login))
        .route("/v1/auth/approval/poll", post(auditor_poll))
        .route("/v1/secret/data/app", get(auditor_secret))
        .with_state(Arc::clone(&log));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    ProxydAuditor {
        addr: format!("http://{addr}"),
        log,
    }
}

fn hash_hex(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    hex::encode(digest)
}

fn write_config(dir: &Path, bao_url: &str, listen: &str) -> PathBuf {
    let token = dir.join("bot-live.token");
    fs::write(&token, "enroll-live").unwrap();
    fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
    let cfg = json!({
        "listen": listen,
        "providers": {
            "approval": "openbao",
            "credential": "openbao",
            "settings": {
                "openbao": {
                    "bao_addr": bao_url,
                    "mount": "auth/approval",
                    "ca_cert_file": ""
                }
            }
        },
        "agents": [{
            "name": "bot-live",
            "credential_sha256": hash_hex("cred-live"),
            "enrollment_token_file": token.to_string_lossy(),
            "allowed_scopes": ["read"],
            "allowed_paths": {"read": ["secret/data/app"]},
            "max_concurrent": 2,
            "rate_per_minute": 60
        }]
    });
    let path = dir.join("config.json");
    fs::write(&path, serde_json::to_vec(&cfg).unwrap()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    path
}

fn show_captured(log: &AuditorLog, stderr: &str) {
    if std::env::var_os("PROXYD_LIVE_SHOW").is_none() {
        return;
    }
    let entries = log.lock().unwrap().clone();
    println!(
        "proxyd-auditor requests:\n{}",
        serde_json::to_string_pretty(&entries).unwrap()
    );
    println!("audit stderr:\n{stderr}");
}

fn assert_auditor_log(log: &AuditorLog, reason: &str) {
    let entries = log.lock().unwrap().clone();
    assert_eq!(entries.len(), 3, "requests: {entries:?}");

    let login = &entries[0];
    assert_eq!(login["request"], "login");
    assert_eq!(login["agent_id"], "bot-live");
    assert_eq!(login["scope"], "read");
    assert_eq!(login["scope_valid"], true);
    assert_eq!(login["path_valid"], true);
    assert_eq!(login["reason"], reason);
    assert_eq!(login["claims"]["path"], "secret/data/app");
    assert_eq!(login["claims"]["target"], CLAIM_VALUE);
    assert_eq!(login["agent_token_ok"], true);

    let poll = &entries[1];
    assert_eq!(poll["request"], "poll");
    assert_eq!(poll["request_id"], "req-live");
    assert_eq!(poll["poll_token_ok"], true);

    let secret = &entries[2];
    assert_eq!(secret["request"], "secret");
    assert_eq!(secret["path"], "/v1/secret/data/app");
    assert_eq!(secret["token_ok"], true);
}

fn assert_audit(stderr: &str, reason: &str) {
    let lines: Vec<Value> = stderr
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap_or_else(|_| panic!("bad audit line: {line}")))
        .collect();
    assert!(
        lines.iter().any(|event| {
            event["event"] == "request"
                && event["agent"] == "bot-live"
                && event["scope"] == "read"
                && event["status"] == "pending"
        }),
        "missing request audit event: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|event| event["event"] == "poll" && event["status"] == "approved"),
        "missing poll audit event: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|event| event["event"] == "read_secret" && event["status"] == "ok"),
        "missing read audit event: {lines:?}"
    );
    for secret in [
        "issued-live-secret",
        "poll-live",
        "enroll-live",
        "cred-live",
        reason,
        CLAIM_VALUE,
        "secret/data/app",
    ] {
        assert!(!stderr.contains(secret), "audit leaked {secret}: {stderr}");
    }
}

async fn send_rpc(
    stdin: &mut ChildStdin,
    stdout: &mut Lines<BufReader<ChildStdout>>,
    request: Value,
) -> Value {
    let line = serde_json::to_string(&request).unwrap();
    stdin.write_all(line.as_bytes()).await.unwrap();
    stdin.write_all(b"\n").await.unwrap();
    stdin.flush().await.unwrap();
    let response = tokio::time::timeout(Duration::from_secs(5), stdout.next_line())
        .await
        .expect("stdio response timeout")
        .expect("read stdout")
        .expect("stdout closed");
    serde_json::from_str(&response).unwrap()
}

async fn post_mcp(client: &reqwest::Client, url: &str, request: Value) -> Value {
    let response = client
        .post(url)
        .bearer_auth("cred-live")
        .json(&request)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    response.json().await.unwrap()
}

#[tokio::test]
async fn stdio_mcp_process_captures_requests() {
    let auditor = start_proxyd_auditor().await;
    let dir = tempfile::tempdir().unwrap();
    let cfg = write_config(dir.path(), &auditor.addr, "127.0.0.1:8471");
    let mut child = Command::new(env!("CARGO_BIN_EXE_proxyd-cmd"))
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--stdio-agent",
            "bot-live",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let mut stdout = BufReader::new(stdout).lines();

    let init = send_rpc(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-03-26"}
        }),
    )
    .await;
    assert_eq!(init["result"]["serverInfo"]["name"], "proxyd-cmd");

    let tools = send_rpc(
        &mut stdin,
        &mut stdout,
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    )
    .await;
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    for name in ["request_approval", "poll_approval", "read_secret"] {
        assert!(names.contains(&name), "tools: {names:?}");
    }

    let requested = send_rpc(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "request_approval",
                "arguments": {
                    "scope": "read",
                    "path": "secret/data/app",
                    "reason": REASON,
                    "claims": {"target": CLAIM_VALUE}
                }
            }
        }),
    )
    .await;
    let handle = requested["result"]["structuredContent"]["handle"]
        .as_str()
        .unwrap()
        .to_string();

    let polled = send_rpc(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "poll_approval", "arguments": {"handle": handle}}
        }),
    )
    .await;
    assert_eq!(polled["result"]["structuredContent"]["status"], "approved");

    let secret = send_rpc(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "read_secret",
                "arguments": {"handle": handle, "path": "secret/data/app"}
            }
        }),
    )
    .await;
    assert_eq!(
        secret["result"]["structuredContent"]["data"]["data"]["password"],
        "hunter2"
    );

    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("server exit timeout")
        .unwrap();
    assert!(status.success(), "server exited with {status}");
    let mut stderr_text = String::new();
    stderr.read_to_string(&mut stderr_text).await.unwrap();
    assert_auditor_log(&auditor.log, REASON);
    assert_audit(&stderr_text, REASON);
    show_captured(&auditor.log, &stderr_text);
}

#[tokio::test]
async fn http_mcp_process_captures_requests() {
    let auditor = start_proxyd_auditor().await;
    let dir = tempfile::tempdir().unwrap();
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let cfg = write_config(dir.path(), &auditor.addr, &addr.to_string());
    let mut child = Command::new(env!("CARGO_BIN_EXE_proxyd-cmd"))
        .args(["--config", cfg.to_str().unwrap()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let base = format!("http://{addr}");
    let mut ready = false;
    for _ in 0..100 {
        if let Ok(response) = client.get(format!("{base}/healthz")).send().await {
            if response.status().is_success() {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "server did not become ready");

    let url = format!("{base}/mcp");
    let init = post_mcp(
        &client,
        &url,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-03-26"}
        }),
    )
    .await;
    assert_eq!(init["result"]["serverInfo"]["name"], "proxyd-cmd");

    let requested = post_mcp(
        &client,
        &url,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "request_approval",
                "arguments": {
                    "scope": "read",
                    "path": "secret/data/app",
                    "reason": REASON,
                    "claims": {"target": CLAIM_VALUE}
                }
            }
        }),
    )
    .await;
    let handle = requested["result"]["structuredContent"]["handle"]
        .as_str()
        .unwrap()
        .to_string();

    let polled = post_mcp(
        &client,
        &url,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "poll_approval", "arguments": {"handle": handle}}
        }),
    )
    .await;
    assert_eq!(polled["result"]["structuredContent"]["status"], "approved");

    let secret = post_mcp(
        &client,
        &url,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "read_secret",
                "arguments": {"handle": handle, "path": "secret/data/app"}
            }
        }),
    )
    .await;
    assert_eq!(
        secret["result"]["structuredContent"]["data"]["data"]["password"],
        "hunter2"
    );

    child.start_kill().unwrap();
    let _ = child.wait().await;
    let mut stderr_text = String::new();
    stderr.read_to_string(&mut stderr_text).await.unwrap();
    assert_auditor_log(&auditor.log, REASON);
    assert_audit(&stderr_text, REASON);
    show_captured(&auditor.log, &stderr_text);
}
