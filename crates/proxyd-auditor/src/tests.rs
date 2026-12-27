use axum::body::Bytes;
use axum::extract::State;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{handle_login, ProxydAuditor};

#[tokio::test]
async fn request_records_have_loki_fields_and_no_secret_text() {
    let auditor = ProxydAuditor::new();
    let body = serde_json::to_vec(&json!({
        "agent_id": "bot-a",
        "agent_token": "secret-agent-token",
        "scope": "read",
        "reason": "private reason text",
        "claims": {"path": "secret/data/app"},
    }))
    .unwrap();
    let _ = handle_login(State(auditor.clone()), Bytes::from(body)).await;

    let snapshot = auditor.snapshot();
    assert_eq!(snapshot.len(), 1);
    let entry = &snapshot[0];
    assert_eq!(entry["service"], "proxyd-auditor");
    assert_eq!(entry["level"], "info");
    assert_eq!(entry["event"], "request");
    assert!(entry["time"].as_str().is_some_and(|time| !time.is_empty()));

    let text = serde_json::to_string(&snapshot).unwrap();
    for secret in [
        "secret-agent-token",
        "private reason text",
        "secret/data/app",
    ] {
        assert!(!text.contains(secret), "record leaked {secret}: {text}");
    }
}

#[tokio::test]
async fn ssh_public_key_and_credential_use_one_provider_key() {
    let auditor = ProxydAuditor::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = auditor.router();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    let base = format!("http://{addr}");

    let public_key = client
        .get(format!("{base}/ssh-public-key"))
        .send()
        .await
        .unwrap();
    assert_eq!(public_key.status(), reqwest::StatusCode::OK);
    let public_key = public_key.text().await.unwrap();
    assert!(public_key.starts_with("ssh-ed25519 "), "{public_key}");

    let login = client
        .post(format!("{base}/v1/auth/approval/login"))
        .json(&json!({
            "agent_id": "bot-a",
            "agent_token": "enroll-a",
            "scope": "ssh",
            "reason": "ssh test",
            "claims": {"path": "ssh/opencode00"}
        }))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let request_id = login["data"]["request_id"].as_str().unwrap();
    let poll_token = login["data"]["poll_token"].as_str().unwrap();
    let poll = client
        .post(format!("{base}/v1/auth/approval/poll"))
        .json(&json!({"request_id": request_id, "poll_token": poll_token}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let grant = poll["auth"]["client_token"].as_str().unwrap();

    let secret = client
        .get(format!("{base}/v1/secret/ssh/proxyd"))
        .header("X-Vault-Token", grant)
        .send()
        .await
        .unwrap();
    assert_eq!(secret.status(), reqwest::StatusCode::OK);
    let secret = secret.json::<Value>().await.unwrap();
    let private_key = secret["data"]["data"]["private_key"].as_str().unwrap();
    assert!(
        private_key.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"),
        "missing private key"
    );

    let text = serde_json::to_string(&auditor.snapshot()).unwrap();
    assert!(!text.contains("OPENSSH PRIVATE KEY"));
    assert!(!text.contains(grant));
}

#[tokio::test]
async fn configured_agent_token_is_checked() {
    const TOKEN: &str = "expected-enrollment-token";
    let hash: [u8; 32] = Sha256::digest(TOKEN.as_bytes()).into();
    let auditor = ProxydAuditor::new().with_agent_token_hash(hash);
    for (token, want_status) in [(TOKEN, 200), ("wrong-token", 400), ("", 400)] {
        let body = serde_json::to_vec(&json!({
            "agent_id": "bot-a",
            "agent_token": token,
            "scope": "read",
            "reason": "token test",
            "claims": {"path": "secret/data/app"}
        }))
        .unwrap();
        let response = handle_login(State(auditor.clone()), Bytes::from(body)).await;
        assert_eq!(response.status().as_u16(), want_status, "token {token:?}");
    }
    let text = serde_json::to_string(&auditor.snapshot()).unwrap();
    assert!(!text.contains(TOKEN));
    assert!(!text.contains("wrong-token"));
}
