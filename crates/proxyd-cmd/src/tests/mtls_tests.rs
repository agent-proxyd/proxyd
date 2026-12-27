use std::sync::Arc;

use axum::body::Body;
use axum::extract::Extension;
use axum::http::{Request, StatusCode};
use axum_server::tls::TlsInfo;
use proxyd_core::{AgentConfig, Config};
use serde_json::{json, Value};
use tower::ServiceExt;

use crate::audit::AuditSink;
use crate::config::validate_agents;
use crate::server::Server;

use super::support::{hash_hex, openbao_tiers, test_context_with, MemoryAudit};

fn cert_config(agent: AgentConfig, client_ca_file: &str) -> Config {
    Config {
        tiers: openbao_tiers("http://127.0.0.1:1"),
        default_tier: "remote".to_string(),
        tls_cert_file: "cert.pem".to_string(),
        tls_key_file: "key.pem".to_string(),
        client_ca_file: client_ca_file.to_string(),
        agents: vec![agent],
        ..Config::default()
    }
}

fn cert_agent(name: &str, cert: &str) -> AgentConfig {
    AgentConfig {
        name: name.to_string(),
        enrollment_token_file: "/tmp/a.token".to_string(),
        client_cert_sha256: hash_hex(cert),
        ..AgentConfig::default()
    }
}

fn mcp_request(credential: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("content-type", "application/json");
    if let Some(credential) = credential {
        builder = builder.header("authorization", format!("Bearer {credential}"));
    }
    builder
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26"}
            })
            .to_string(),
        ))
        .unwrap()
}

fn tls_info(cert: &[u8]) -> Arc<TlsInfo> {
    let mut info = TlsInfo::default();
    info.peer_certificates.push(cert.to_vec());
    Arc::new(info)
}

#[test]
fn config_parses_client_cert_sha256() {
    let hash = hash_hex("cert-a");
    let raw = format!(
        r#"{{"agents":[{{"name":"bot-a","enrollment_token_file":"/tmp/a.token","client_cert_sha256":"{hash}"}}]}}"#
    );
    let cfg: Config = serde_json::from_str(&raw).unwrap();
    assert_eq!(cfg.agents[0].client_cert_sha256, hash);
}

#[test]
fn mtls_config_requires_client_ca_and_one_auth_method() {
    let agent = cert_agent("bot-a", "cert-a");
    assert!(validate_agents(&cert_config(agent.clone(), "ca.pem")).is_ok());
    assert!(validate_agents(&cert_config(agent.clone(), "")).is_err());

    let mut both = agent.clone();
    both.credential_sha256 = hash_hex("cred-a");
    assert!(validate_agents(&cert_config(both, "ca.pem")).is_err());

    let mut bad_hash = agent.clone();
    bad_hash.client_cert_sha256 = "not-a-sha256".to_string();
    assert!(validate_agents(&cert_config(bad_hash, "ca.pem")).is_err());

    let mut no_auth = AgentConfig {
        name: "bot-a".to_string(),
        enrollment_token_file: "/tmp/a.token".to_string(),
        ..AgentConfig::default()
    };
    no_auth.credential_sha256.clear();
    assert!(validate_agents(&cert_config(no_auth, "ca.pem")).is_err());
}

#[test]
fn duplicate_client_cert_hashes_rejected() {
    let mut cfg = cert_config(cert_agent("bot-a", "same-cert"), "ca.pem");
    cfg.agents.push(cert_agent("bot-b", "same-cert"));
    let audit: Arc<dyn AuditSink> = Arc::new(MemoryAudit::default());
    assert!(Server::new(cfg, audit).is_err());
}

#[tokio::test]
async fn certificate_agent_authenticates_and_bearer_agent_stays_bearer() {
    let ctx = test_context_with(|cfg| {
        cfg.tls_cert_file = "cert.pem".to_string();
        cfg.tls_key_file = "key.pem".to_string();
        cfg.client_ca_file = "ca.pem".to_string();
        cfg.agents[0].credential_sha256.clear();
        cfg.agents[0].client_cert_sha256 = hash_hex("cert-a");
    })
    .await;

    let agent = ctx.server.authenticate_certificate(b"cert-a").unwrap();
    assert_eq!(agent.cfg.name, "bot-a");
    assert!(ctx.server.authenticate_certificate(b"wrong").is_none());
    assert!(ctx.server.authenticate("cred-a").is_none());
    let bearer = ctx.server.authenticate("cred-b").unwrap();
    assert_eq!(bearer.cfg.name, "bot-b");
}

#[tokio::test]
async fn mcp_accepts_matching_client_certificate_without_bearer() {
    let ctx = test_context_with(|cfg| {
        cfg.tls_cert_file = "cert.pem".to_string();
        cfg.tls_key_file = "key.pem".to_string();
        cfg.client_ca_file = "ca.pem".to_string();
        cfg.agents[0].credential_sha256.clear();
        cfg.agents[0].client_cert_sha256 = hash_hex("cert-a");
    })
    .await;

    let app = crate::mcp::router(Arc::clone(&ctx.server)).layer(Extension(tls_info(b"cert-a")));
    let response = app.oneshot(mcp_request(None)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let app = crate::mcp::router(Arc::clone(&ctx.server)).layer(Extension(tls_info(b"wrong")));
    let response = app.oneshot(mcp_request(None)).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // A bearer agent still works when a client certificate is present but unmapped.
    let app = crate::mcp::router(Arc::clone(&ctx.server)).layer(Extension(tls_info(b"wrong")));
    let response = app.oneshot(mcp_request(Some("cred-b"))).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let _ = Value::Null;
}
