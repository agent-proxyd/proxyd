#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::TcpListener;
use std::process::Stdio;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

#[tokio::test]
async fn auditor_serves_private_prometheus_metrics() {
    let listen = format!("127.0.0.1:{}", free_port());
    let metrics_listen = format!("127.0.0.1:{}", free_port());
    let mut child = Command::new(env!("CARGO_BIN_EXE_proxyd-auditor"))
        .args(["--listen", &listen, "--metrics-listen", &metrics_listen])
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
        panic!("proxyd-auditor did not become ready: {text}");
    }

    let bad = client
        .post(format!("{base}/v1/auth/approval/login"))
        .body("not json")
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), reqwest::StatusCode::BAD_REQUEST);

    let login = client
        .post(format!("{base}/v1/auth/approval/login"))
        .json(&json!({
            "agent_id": "bot-metrics",
            "agent_token": "agent-token-secret",
            "scope": "read",
            "reason": "auditor reason text",
            "claims": {"path": "secret/data/app"}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), reqwest::StatusCode::OK);
    let login: Value = login.json().await.unwrap();
    let request_id = login["data"]["request_id"].as_str().unwrap().to_string();
    let poll_token = login["data"]["poll_token"].as_str().unwrap().to_string();

    let poll = client
        .post(format!("{base}/v1/auth/approval/poll"))
        .json(&json!({"request_id": request_id, "poll_token": poll_token}))
        .send()
        .await
        .unwrap();
    assert_eq!(poll.status(), reqwest::StatusCode::OK);
    let poll: Value = poll.json().await.unwrap();
    let grant = poll["auth"]["client_token"].as_str().unwrap().to_string();

    let secret = client
        .get(format!("{base}/v1/secret/data/app"))
        .header("X-Vault-Token", &grant)
        .send()
        .await
        .unwrap();
    assert_eq!(secret.status(), reqwest::StatusCode::OK);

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
        "proxyd_auditor_build_info{version=\"0.0.1-alpha.0\"} 1",
        "proxyd_auditor_requests_total{request=\"login\",outcome=\"bad_json\"} 1",
        "proxyd_auditor_requests_total{request=\"login\",outcome=\"ok\"} 1",
        "proxyd_auditor_requests_total{request=\"poll\",outcome=\"ok\"} 1",
        "proxyd_auditor_requests_total{request=\"secret\",outcome=\"ok\"} 1",
    ] {
        assert!(metrics.contains(want), "missing {want} in:\n{metrics}");
    }
    for forbidden in [
        "agent-token-secret",
        "auditor reason text",
        "secret/data/app",
        "bot-metrics",
        "req-1",
        "poll-1",
        "grant-1",
    ] {
        assert!(
            !metrics.contains(forbidden),
            "metrics leaked {forbidden}:\n{metrics}"
        );
    }
    child.start_kill().unwrap();
    let _ = child.wait().await;
}
