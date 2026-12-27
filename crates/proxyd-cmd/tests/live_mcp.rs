#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use proxyd_auditor::ProxydAuditor;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{ChildStdin, ChildStdout, Command};

const REASON: &str = "capture live request";
const CLAIM_VALUE: &str = "web01-live";

async fn start_proxyd_auditor() -> (String, ProxydAuditor) {
    let auditor = ProxydAuditor::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = auditor.router();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), auditor)
}

fn hash_hex(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    hex::encode(digest)
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn write_config(dir: &Path, bao_url: &str, listen: &str) -> PathBuf {
    let token = dir.join("bot-live.token");
    fs::write(&token, "enroll-live").unwrap();
    fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
    let cfg = json!({
        "listen": listen,
        "metrics_listen": format!("127.0.0.1:{}", free_port()),
        "default_tier": "remote",
        "tiers": {
            "remote": {
                "purpose": "External policy approval for secrets",
                "approval": "openbao",
                "credential": "openbao",
                "settings": {
                    "openbao": {
                        "bao_addr": bao_url,
                        "mount": "auth/approval",
                        "ca_cert_file": ""
                    }
                }
            }
        },
        "agents": [{
            "name": "bot-live",
            "credential_sha256": hash_hex("cred-live"),
            "enrollment_token_file": token.to_string_lossy(),
            "approval_tier": "remote",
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

fn show_captured(auditor: &ProxydAuditor, stderr: &str) {
    if std::env::var_os("PROXYD_LIVE_SHOW").is_none() {
        return;
    }
    println!(
        "proxyd-auditor requests:\n{}",
        serde_json::to_string_pretty(&auditor.snapshot()).unwrap()
    );
    println!("audit stderr:\n{stderr}");
}

fn assert_auditor_log(auditor: &ProxydAuditor, reason: &str) {
    let entries = auditor.snapshot();
    assert_eq!(entries.len(), 3, "requests: {entries:?}");

    let login = &entries[0];
    assert_eq!(login["request"], "login");
    assert_eq!(login["agent_id"], "bot-live");
    assert_eq!(login["agent_valid"], true);
    assert_eq!(login["scope"], "read");
    assert_eq!(login["scope_valid"], true);
    assert_eq!(login["path_valid"], true);
    let claim_keys = login["claim_keys"].as_array().unwrap();
    assert!(claim_keys.iter().any(|key| key == "path"));
    assert!(claim_keys.iter().any(|key| key == "target"));
    assert_eq!(login["reason_bytes"], reason.len());
    assert_eq!(login["agent_token_present"], true);

    let poll = &entries[1];
    assert_eq!(poll["request"], "poll");
    assert_eq!(poll["poll_token_ok"], true);
    assert_eq!(poll["status"], "approved");

    let secret = &entries[2];
    assert_eq!(secret["request"], "secret");
    assert_eq!(secret["path_valid"], true);
    assert_eq!(secret["token_ok"], true);

    let captured = serde_json::to_string(&entries).unwrap();
    for forbidden in [reason, CLAIM_VALUE, "secret/data/app", "enroll-live"] {
        assert!(
            !captured.contains(forbidden),
            "auditor log leaked {forbidden}: {captured}"
        );
    }
}

fn assert_audit(stderr: &str, reason: &str) {
    let lines: Vec<Value> = stderr
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap_or_else(|_| panic!("bad audit line: {line}")))
        .collect();
    for line in &lines {
        assert_eq!(line["service"], "proxyd-cmd", "missing service: {line}");
        assert!(line["time"].as_str().is_some_and(|time| !time.is_empty()));
        assert!(
            matches!(line["level"].as_str(), Some("info" | "warn" | "error")),
            "bad level: {line}"
        );
    }
    assert!(
        lines.iter().any(|event| {
            event["event"] == "request"
                && event["tier"] == "remote"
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
    let (bao_url, auditor) = start_proxyd_auditor().await;
    let dir = tempfile::tempdir().unwrap();
    let cfg = write_config(dir.path(), &bao_url, "127.0.0.1:8471");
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
        secret["result"]["structuredContent"]["data"]["data"]["value"],
        "proxyd-auditor"
    );

    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("server exit timeout")
        .unwrap();
    assert!(status.success(), "server exited with {status}");
    let mut stderr_text = String::new();
    stderr.read_to_string(&mut stderr_text).await.unwrap();
    assert_auditor_log(&auditor, REASON);
    assert_audit(&stderr_text, REASON);
    assert!(stderr_text
        .lines()
        .any(|line| serde_json::from_str::<Value>(line)
            .is_ok_and(|value| value["event"] == "starting")));
    show_captured(&auditor, &stderr_text);
}

#[tokio::test]
async fn http_mcp_process_captures_requests() {
    let (bao_url, auditor) = start_proxyd_auditor().await;
    let dir = tempfile::tempdir().unwrap();
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let cfg = write_config(dir.path(), &bao_url, &addr.to_string());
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
        secret["result"]["structuredContent"]["data"]["data"]["value"],
        "proxyd-auditor"
    );

    child.start_kill().unwrap();
    let _ = child.wait().await;
    let mut stderr_text = String::new();
    stderr.read_to_string(&mut stderr_text).await.unwrap();
    assert_auditor_log(&auditor, REASON);
    assert_audit(&stderr_text, REASON);
    assert!(stderr_text
        .lines()
        .any(|line| serde_json::from_str::<Value>(line)
            .is_ok_and(|value| value["event"] == "listening")));
    show_captured(&auditor, &stderr_text);
}
