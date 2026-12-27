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
use tokio::io::AsyncReadExt;
use tokio::process::Command;

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn hash_hex(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    hex::encode(digest)
}

async fn start_auditor() -> String {
    let auditor = ProxydAuditor::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = auditor.router();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn write_config(dir: &Path, bao_url: &str, listen: &str, metrics_listen: &str) -> PathBuf {
    let token = dir.join("bot-metrics.token");
    fs::write(&token, "enroll-metrics").unwrap();
    fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
    let cfg = json!({
        "listen": listen,
        "metrics_listen": metrics_listen,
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
            "name": "bot-metrics",
            "credential_sha256": hash_hex("cred-metrics"),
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

#[tokio::test]
async fn cmd_serves_private_prometheus_metrics() {
    let bao_url = start_auditor().await;
    let dir = tempfile::tempdir().unwrap();
    let listen = format!("127.0.0.1:{}", free_port());
    let metrics_listen = format!("127.0.0.1:{}", free_port());
    let cfg = write_config(dir.path(), &bao_url, &listen, &metrics_listen);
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
    let base = format!("http://{listen}");
    let mut ready = false;
    for _ in 0..100 {
        match client.get(format!("{base}/healthz")).send().await {
            Ok(response) if response.status().is_success() => {
                ready = true;
                break;
            }
            _ => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
    if !ready {
        child.start_kill().unwrap();
        let _ = child.wait().await;
        let mut text = String::new();
        stderr.read_to_string(&mut text).await.unwrap();
        panic!("proxyd-cmd did not become ready: {text}");
    }

    let mcp = format!("{base}/mcp");
    let unauthorized = client
        .post(&mcp)
        .bearer_auth("wrong")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unauthorized.status(), reqwest::StatusCode::UNAUTHORIZED);

    let post = |request: Value| {
        let client = client.clone();
        let url = mcp.clone();
        async move {
            let response = client
                .post(url)
                .bearer_auth("cred-metrics")
                .json(&request)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), reqwest::StatusCode::OK);
            response.json::<Value>().await.unwrap()
        }
    };
    post(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "initialize",
        "params": {"protocolVersion": "2025-03-26"}
    }))
    .await;
    let requested = post(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "request_approval",
            "arguments": {
                "scope": "read",
                "path": "secret/data/app",
                "reason": "metrics live reason",
                "claims": {"target": "metrics-claim-value"}
            }
        }
    }))
    .await;
    let handle = requested["result"]["structuredContent"]["handle"]
        .as_str()
        .unwrap()
        .to_string();
    post(json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {"name": "poll_approval", "arguments": {"handle": handle}}
    }))
    .await;
    post(json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "read_secret",
            "arguments": {"handle": handle, "path": "secret/data/app"}
        }
    }))
    .await;

    let public_metrics = client.get(format!("{base}/metrics")).send().await.unwrap();
    assert_eq!(public_metrics.status(), reqwest::StatusCode::NOT_FOUND);

    let response = client
        .get(format!("http://{metrics_listen}/metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let content_type = response
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(content_type.starts_with("text/plain"), "{content_type}");
    let metrics = response.text().await.unwrap();
    for want in [
        "proxyd_cmd_build_info{version=\"0.0.1-alpha.0\"} 1",
        "proxyd_cmd_mcp_requests_total{method=\"initialize\",outcome=\"ok\"} 1",
        "proxyd_cmd_mcp_requests_total{method=\"tools/call\",outcome=\"ok\"} 3",
        "proxyd_cmd_mcp_tool_calls_total{tool=\"request_approval\",outcome=\"ok\"} 1",
        "proxyd_cmd_mcp_tool_calls_total{tool=\"poll_approval\",outcome=\"ok\"} 1",
        "proxyd_cmd_mcp_tool_calls_total{tool=\"read_secret\",outcome=\"ok\"} 1",
        "proxyd_cmd_auth_refused_total 1",
        "proxyd_cmd_audit_events_total{event=\"auth_refused\",status=\"unauthorized\"} 1",
        "proxyd_cmd_audit_events_total{event=\"request\",status=\"pending\"} 1",
        "proxyd_cmd_audit_events_total{event=\"poll\",status=\"approved\"} 1",
        "proxyd_cmd_audit_events_total{event=\"read_secret\",status=\"ok\"} 1",
    ] {
        assert!(metrics.contains(want), "missing {want} in:\n{metrics}");
    }
    for forbidden in [
        "cred-metrics",
        "enroll-metrics",
        "metrics live reason",
        "metrics-claim-value",
        "secret/data/app",
        "proxyd-auditor",
        &handle,
    ] {
        assert!(
            !metrics.contains(forbidden),
            "metrics leaked {forbidden}:\n{metrics}"
        );
    }
    child.start_kill().unwrap();
    let _ = child.wait().await;
}
