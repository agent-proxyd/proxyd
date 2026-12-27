use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use async_trait::async_trait;
use proxyd_core::{
    AgentConfig, ApprovalProvider, ApprovalRequest, ApprovalStart, ApprovalTierConfig, Config,
    CredentialProvider, CredentialRequest, HandleStatus, PollResponse, ProviderError, SecretString,
    TargetCredential,
};
use serde_json::json;

use crate::audit::AuditSink;
use crate::server::Server;

use super::support::{hash_hex, openbao_tiers, structured, tool_call, MemoryAudit};

struct FakeApproval;

#[async_trait]
impl ApprovalProvider for FakeApproval {
    async fn request_approval(
        &self,
        request: ApprovalRequest,
    ) -> Result<ApprovalStart, ProviderError> {
        assert_eq!(request.agent_id, "bot-a");
        assert_eq!(request.agent_token.expose(), "secret-agent-token");
        assert_eq!(request.scope, "read");
        assert_eq!(
            request.claims.get("target").map(String::as_str),
            Some("app")
        );
        Ok(ApprovalStart {
            request_id: "fake-request".to_string(),
            poll_token: SecretString::new("fake-poll".to_string()),
            expires_in_seconds: 60,
        })
    }

    async fn poll_approval(
        &self,
        request_id: &str,
        poll_token: &SecretString,
    ) -> Result<PollResponse, ProviderError> {
        assert_eq!(request_id, "fake-request");
        assert_eq!(poll_token.expose(), "fake-poll");
        Ok(PollResponse {
            status: HandleStatus::Approved,
            grant: Some(SecretString::new("fake-grant".to_string())),
        })
    }
}

struct FakeCredential;

#[async_trait]
impl CredentialProvider for FakeCredential {
    async fn resolve_credential(
        &self,
        request: CredentialRequest,
    ) -> Result<TargetCredential, ProviderError> {
        assert_eq!(request.grant.expose(), "fake-grant");
        assert_eq!(request.scope, "read");
        assert_eq!(request.path, "secret/data/app");
        assert_eq!(
            request.claims.get("target").map(String::as_str),
            Some("app")
        );
        Ok(TargetCredential::new(
            json!({"data": {"password": "fake-secret"}}),
        ))
    }
}

#[test]
fn config_parses_tier_selection_and_rejects_unknown_fields() {
    let raw = r#"{
        "default_tier": "remote",
        "tiers": {
            "local": {
                "purpose": "Proxy-owned approval",
                "approval": "local"
            },
            "remote": {
                "purpose": "External policy approval",
                "approval": "openbao",
                "credential": "openbao",
                "settings": {
                    "openbao": {"bao_addr": "https://bao.mesh.example:8200"}
                }
            }
        },
        "agents": []
    }"#;
    let cfg: Config = serde_json::from_str(raw).unwrap();
    assert_eq!(cfg.default_tier, "remote");
    assert_eq!(cfg.tiers["local"].approval, "local");
    assert!(cfg.tiers["local"].credential.is_empty());
    assert_eq!(cfg.tiers["remote"].credential, "openbao");
    assert!(cfg.tiers["remote"].settings.contains_key("openbao"));

    let old = r#"{"providers":{"approval":"openbao","credential":"openbao"}}"#;
    assert!(serde_json::from_str::<Config>(old).is_err());

    let bad = r#"{
        "tiers": {
            "local": {
                "purpose": "Proxy-owned approval",
                "approval": "local",
                "extra": true
            }
        }
    }"#;
    assert!(serde_json::from_str::<Config>(bad).is_err());
}

#[test]
fn providers_refuse_missing_or_invalid_tiers() {
    let cfg = Config::default();
    let err = crate::providers::build(&cfg).unwrap_err().to_string();
    assert!(err.contains("approval tier"), "error: {err}");

    let mut cfg = Config {
        tiers: BTreeMap::from([(
            "local".to_string(),
            ApprovalTierConfig {
                purpose: "Proxy-owned approval".to_string(),
                approval: "local".to_string(),
                ..ApprovalTierConfig::default()
            },
        )]),
        default_tier: "local".to_string(),
        ..Config::default()
    };
    let err = crate::providers::build(&cfg).unwrap_err().to_string();
    assert!(err.contains("approval.listen"), "error: {err}");

    cfg.approval.listen = "127.0.0.1:18472".to_string();
    assert!(crate::providers::build(&cfg).is_ok());

    cfg.tiers.get_mut("local").unwrap().credential = "openbao".to_string();
    let err = crate::providers::build(&cfg).unwrap_err().to_string();
    assert!(
        err.contains("must not have a credential provider"),
        "error: {err}"
    );
}

#[cfg(not(feature = "openbao"))]
#[test]
fn openbao_provider_is_unavailable_without_feature() {
    let cfg = Config {
        tiers: openbao_tiers("https://bao.mesh.example:8200"),
        default_tier: "remote".to_string(),
        ..Config::default()
    };
    let err = crate::providers::build(&cfg).unwrap_err().to_string();
    assert!(err.contains("not available"), "error: {err}");
}

#[cfg(feature = "openbao")]
#[test]
fn openbao_tier_builds_and_rejects_bad_settings() {
    let cfg = Config {
        tiers: openbao_tiers("https://bao.mesh.example:8200"),
        default_tier: "remote".to_string(),
        ..Config::default()
    };
    let providers = crate::providers::build(&cfg).unwrap();
    assert!(providers.tiers["remote"].credential.is_some());
    assert!(providers.approval_ui.is_none());

    let mut bad = cfg.clone();
    bad.tiers.insert(
        "remote".to_string(),
        ApprovalTierConfig {
            settings: BTreeMap::from([(
                "openbao".to_string(),
                json!({"bao_addr": "https://bao.mesh.example:8200", "extra": true}),
            )]),
            ..super::support::openbao_tier("https://bao.mesh.example:8200")
        },
    );
    assert!(crate::providers::build(&bad).is_err());

    let mut bad = cfg.clone();
    bad.tiers.get_mut("remote").unwrap().approval = "missing".to_string();
    assert!(crate::providers::build(&bad).is_err());

    let mut bad = cfg;
    bad.tiers.get_mut("remote").unwrap().credential = "missing".to_string();
    assert!(crate::providers::build(&bad).is_err());
}

#[test]
fn new_server_refuses_missing_tiers() {
    let cfg = Config {
        listen: "127.0.0.1:8471".to_string(),
        agents: vec![AgentConfig {
            name: "bot-a".to_string(),
            credential_sha256: hash_hex("cred-a"),
            enrollment_token_file: "/tmp/a.token".to_string(),
            allowed_scopes: vec!["read".to_string()],
            ..AgentConfig::default()
        }],
        ..Config::default()
    };
    let audit: Arc<dyn AuditSink> = Arc::new(MemoryAudit::default());
    assert!(Server::new(cfg, audit).is_err());
}

#[tokio::test]
async fn fake_providers_serve_mcp_without_openbao() {
    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("a.token");
    fs::write(&token_path, "secret-agent-token").unwrap();
    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
    let cfg = Config {
        listen: "127.0.0.1:8471".to_string(),
        tiers: openbao_tiers("https://bao.mesh.example:8200"),
        default_tier: "remote".to_string(),
        agents: vec![AgentConfig {
            name: "bot-a".to_string(),
            credential_sha256: hash_hex("cred-a"),
            enrollment_token_file: token_path.to_string_lossy().into_owned(),
            allowed_scopes: vec!["read".to_string()],
            allowed_paths: BTreeMap::from([(
                "read".to_string(),
                vec!["secret/data/app".to_string()],
            )]),
            approval_tier: "remote".to_string(),
            max_concurrent: 2,
            rate_per_minute: 60,
            ..AgentConfig::default()
        }],
        ..Config::default()
    };
    let audit = Arc::new(MemoryAudit::default());
    let audit_sink: Arc<dyn AuditSink> = audit.clone();
    let server = Arc::new(
        Server::new_with_providers(
            cfg,
            audit_sink,
            Arc::new(FakeApproval),
            Arc::new(FakeCredential),
        )
        .unwrap(),
    );
    let result = tool_call(
        &server,
        "cred-a",
        "request_approval",
        json!({
            "scope": "read",
            "reason": "fake provider test",
            "path": "secret/data/app",
            "claims": {"target": "app"},
        }),
    )
    .await;
    let handle = structured(&result)["handle"].as_str().unwrap().to_string();

    let result = tool_call(
        &server,
        "cred-a",
        "poll_approval",
        json!({"handle": handle}),
    )
    .await;
    assert_eq!(structured(&result)["status"], "approved");

    let result = tool_call(
        &server,
        "cred-a",
        "read_secret",
        json!({"handle": handle, "path": "secret/data/app"}),
    )
    .await;
    assert_eq!(
        structured(&result)["data"]["data"]["password"],
        "fake-secret"
    );
    let blob = result.to_string();
    for secret in ["fake-grant", "fake-poll", "secret-agent-token"] {
        assert!(!blob.contains(secret), "response leaked {secret}");
    }
    assert!(!audit.text().contains("fake-grant"));
}
