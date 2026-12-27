use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use proxyd_core::{
    AgentConfig, ApprovalConfig, ApprovalProvider, ApprovalRequest, ApprovalStart,
    ApprovalTierConfig, Config, CredentialProvider, CredentialRequest, HandleStatus, PollResponse,
    ProviderError, SecretString, TargetCredential,
};
use serde_json::json;

use crate::audit::AuditSink;
use crate::config::validate_tiers;
use crate::providers::{Providers, TierRuntime};
use crate::server::{Clock, Server, SystemClock};

use super::support::{hash_hex, is_error, result_text, structured, tool_call, MemoryAudit};

fn local_tier(purpose: &str) -> ApprovalTierConfig {
    ApprovalTierConfig {
        purpose: purpose.to_string(),
        approval: "local".to_string(),
        credential: String::new(),
        settings: BTreeMap::new(),
    }
}

fn remote_tier() -> ApprovalTierConfig {
    let mut settings = BTreeMap::new();
    settings.insert(
        "openbao".to_string(),
        json!({
            "bao_addr": "https://bao.mesh.example:8200",
            "mount": "auth/approval",
            "ca_cert_file": ""
        }),
    );
    ApprovalTierConfig {
        purpose: "External policy approval for secrets".to_string(),
        approval: "openbao".to_string(),
        credential: "openbao".to_string(),
        settings,
    }
}

fn tier_config() -> Config {
    Config {
        tiers: BTreeMap::from([(
            "local".to_string(),
            local_tier("Proxy-owned approval for low-risk actions"),
        )]),
        default_tier: "local".to_string(),
        approval: ApprovalConfig {
            listen: "127.0.0.1:18472".to_string(),
            ..ApprovalConfig::default()
        },
        ..Config::default()
    }
}

fn server_agent(name: &str, tier: &str, scopes: &[&str], token: &str) -> AgentConfig {
    let mut allowed_paths = BTreeMap::new();
    for scope in scopes {
        let path = match *scope {
            "read" => "secret/data/app",
            "weather" => "weather/current",
            _ => "secret/data/app",
        };
        allowed_paths.insert((*scope).to_string(), vec![path.to_string()]);
    }
    AgentConfig {
        name: name.to_string(),
        credential_sha256: hash_hex(&format!("cred-{name}")),
        enrollment_token_file: token.to_string(),
        allowed_scopes: scopes.iter().map(|scope| (*scope).to_string()).collect(),
        allowed_paths,
        approval_tier: tier.to_string(),
        max_concurrent: 2,
        rate_per_minute: 60,
        ..AgentConfig::default()
    }
}

fn write_token(dir: &tempfile::TempDir, name: &str) -> String {
    let path = dir.path().join(name);
    fs::write(&path, format!("enroll-{name}")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    path.to_string_lossy().into_owned()
}

struct RecordingApproval {
    label: &'static str,
    calls: Mutex<Vec<String>>,
}

impl RecordingApproval {
    fn new(label: &'static str) -> Arc<Self> {
        Arc::new(Self {
            label,
            calls: Mutex::new(Vec::new()),
        })
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl ApprovalProvider for RecordingApproval {
    async fn request_approval(
        &self,
        request: ApprovalRequest,
    ) -> Result<ApprovalStart, ProviderError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("request:{}:{}", request.agent_id, request.scope));
        Ok(ApprovalStart {
            request_id: format!("{}-request", self.label),
            poll_token: SecretString::new(format!("{}-poll", self.label)),
            expires_in_seconds: 60,
        })
    }

    async fn poll_approval(
        &self,
        request_id: &str,
        poll_token: &SecretString,
    ) -> Result<PollResponse, ProviderError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("poll:{request_id}:{}", poll_token.expose()));
        Ok(PollResponse {
            status: HandleStatus::Approved,
            grant: Some(SecretString::new(format!("{}-grant", self.label))),
        })
    }
}

struct FailingApproval {
    calls: Mutex<usize>,
}

impl FailingApproval {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(0),
        })
    }

    fn calls(&self) -> usize {
        *self.calls.lock().unwrap()
    }
}

#[async_trait]
impl ApprovalProvider for FailingApproval {
    async fn request_approval(
        &self,
        _request: ApprovalRequest,
    ) -> Result<ApprovalStart, ProviderError> {
        *self.calls.lock().unwrap() += 1;
        Err(ProviderError::LoginFailed)
    }

    async fn poll_approval(
        &self,
        _request_id: &str,
        _poll_token: &SecretString,
    ) -> Result<PollResponse, ProviderError> {
        Err(ProviderError::PollFailed)
    }
}

struct FakeCredential;

#[async_trait]
impl CredentialProvider for FakeCredential {
    async fn resolve_credential(
        &self,
        _request: CredentialRequest,
    ) -> Result<TargetCredential, ProviderError> {
        Ok(TargetCredential::new(json!({"ok": true})))
    }
}

fn tier_runtime(
    name: &str,
    purpose: &str,
    approval: Arc<dyn ApprovalProvider>,
    credential: Option<Arc<dyn CredentialProvider>>,
) -> Arc<TierRuntime> {
    Arc::new(TierRuntime {
        name: name.to_string(),
        purpose: purpose.to_string(),
        approval,
        credential,
    })
}

fn build_injected_server(cfg: Config, providers: Providers) -> Arc<Server> {
    let audit = Arc::new(MemoryAudit::default());
    let audit_sink: Arc<dyn AuditSink> = audit;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    Arc::new(Server::new_with_providers_and_clock(cfg, audit_sink, clock, providers).unwrap())
}

#[test]
fn tier_validation_accepts_named_local_and_remote_tiers() {
    let mut cfg = tier_config();
    cfg.tiers.insert("remote".to_string(), remote_tier());
    cfg.default_tier = "remote".to_string();
    assert!(validate_tiers(&cfg).is_ok());

    let mut custom = tier_config();
    custom
        .tiers
        .insert("high-assurance".to_string(), remote_tier());
    custom.default_tier = "high-assurance".to_string();
    assert!(validate_tiers(&custom).is_ok());
}

#[test]
fn tier_validation_rejects_bad_names_purposes_and_empty_tiers() {
    let mut cfg = tier_config();
    cfg.tiers.clear();
    assert!(validate_tiers(&cfg).is_err());

    let long_tier = "a".repeat(64);
    for bad in ["", "Bad Name", "-bad", "bad/name", long_tier.as_str()] {
        let mut cfg = tier_config();
        cfg.tiers.clear();
        cfg.tiers.insert(bad.to_string(), local_tier("Purpose"));
        cfg.default_tier = bad.to_string();
        assert!(validate_tiers(&cfg).is_err(), "accepted tier name {bad:?}");
    }

    let long_purpose = "a".repeat(257);
    for purpose in ["", "   ", long_purpose.as_str(), "line\nbreak"] {
        let mut cfg = tier_config();
        cfg.tiers.get_mut("local").unwrap().purpose = purpose.to_string();
        assert!(
            validate_tiers(&cfg).is_err(),
            "accepted purpose {purpose:?}"
        );
    }
}

type ConfigMutation = Box<dyn Fn(&mut Config)>;

#[test]
fn tier_validation_rejects_loose_provider_pairs() {
    let cases: Vec<(&str, ConfigMutation)> = vec![
        (
            "local with credential",
            Box::new(|cfg: &mut Config| {
                cfg.tiers.get_mut("local").unwrap().credential = "openbao".to_string();
            }),
        ),
        (
            "local with settings",
            Box::new(|cfg: &mut Config| {
                cfg.tiers.get_mut("local").unwrap().settings.insert(
                    "local".to_string(),
                    json!({"secret_files": {"secret/data/app": "/tmp/app.json"}}),
                );
            }),
        ),
        (
            "empty approval",
            Box::new(|cfg: &mut Config| {
                cfg.tiers.get_mut("local").unwrap().approval.clear();
            }),
        ),
        (
            "openbao with no credential",
            Box::new(|cfg: &mut Config| {
                cfg.tiers.insert(
                    "remote".to_string(),
                    ApprovalTierConfig {
                        credential: String::new(),
                        ..remote_tier()
                    },
                );
            }),
        ),
        (
            "openbao with other credential",
            Box::new(|cfg: &mut Config| {
                cfg.tiers.insert(
                    "remote".to_string(),
                    ApprovalTierConfig {
                        credential: "local".to_string(),
                        ..remote_tier()
                    },
                );
            }),
        ),
        (
            "openbao with extra settings",
            Box::new(|cfg: &mut Config| {
                let mut tier = remote_tier();
                tier.settings.insert("other".to_string(), json!({}));
                cfg.tiers.insert("remote".to_string(), tier);
            }),
        ),
        (
            "unknown approval",
            Box::new(|cfg: &mut Config| {
                let mut tier = remote_tier();
                tier.approval = "missing".to_string();
                cfg.tiers.insert("remote".to_string(), tier);
            }),
        ),
    ];
    for (name, mutate) in cases {
        let mut cfg = tier_config();
        mutate(&mut cfg);
        assert!(validate_tiers(&cfg).is_err(), "accepted {name}");
    }
}

#[test]
fn tier_validation_requires_known_default_and_agent_tiers() {
    let mut cfg = tier_config();
    cfg.default_tier = "missing".to_string();
    assert!(validate_tiers(&cfg).is_err());

    let mut cfg = tier_config();
    cfg.tiers.clear();
    cfg.tiers.insert("remote".to_string(), remote_tier());
    cfg.default_tier.clear();
    assert!(validate_tiers(&cfg).is_err());

    let mut cfg = tier_config();
    cfg.agents = vec![server_agent("bot-a", "missing", &["read"], "/tmp/a.token")];
    assert!(validate_tiers(&cfg).is_err());

    let mut cfg = tier_config();
    cfg.agents = vec![server_agent("bot-a", "", &["read"], "/tmp/a.token")];
    assert!(validate_tiers(&cfg).is_ok());
    assert_eq!(cfg.agents[0].effective_approval_tier(&cfg), "local");
}

#[test]
fn provider_build_local_tier_has_no_credential_provider() {
    let cfg = tier_config();
    let providers = crate::providers::build(&cfg).unwrap();
    assert!(providers.tiers["local"].credential.is_none());
    assert!(providers.approval_ui.is_some());
}

#[test]
fn provider_build_local_tier_needs_approval_listener() {
    let mut cfg = tier_config();
    cfg.approval.listen.clear();
    assert!(crate::providers::build(&cfg).is_err());
}

#[test]
fn agent_without_explicit_tier_uses_default_tier() {
    let mut cfg = tier_config();
    cfg.tiers.insert("remote".to_string(), remote_tier());
    cfg.default_tier = "remote".to_string();
    cfg.agents = vec![server_agent("bot-a", "", &["read"], "/tmp/a.token")];
    let approval = RecordingApproval::new("default");
    let providers = Providers {
        tiers: BTreeMap::from([
            (
                "local".to_string(),
                tier_runtime(
                    "local",
                    "Proxy-owned approval",
                    RecordingApproval::new("local"),
                    None,
                ),
            ),
            (
                "remote".to_string(),
                tier_runtime(
                    "remote",
                    "External policy approval",
                    approval,
                    Some(Arc::new(FakeCredential)),
                ),
            ),
        ]),
        approval_ui: None,
    };
    let server = build_injected_server(cfg, providers);
    let agent = server.agents.get("bot-a").unwrap();
    assert_eq!(agent.tier.name, "remote");
}

#[tokio::test]
async fn agent_requests_dispatch_only_to_the_bound_tier() {
    let dir = tempfile::tempdir().unwrap();
    let token_a = write_token(&dir, "a.token");
    let token_b = write_token(&dir, "b.token");
    let mut cfg = tier_config();
    cfg.tiers.insert("remote".to_string(), remote_tier());
    cfg.agents = vec![
        server_agent("bot-a", "local", &["weather"], &token_a),
        server_agent("bot-b", "remote", &["read"], &token_b),
    ];
    let local = RecordingApproval::new("local");
    let remote = RecordingApproval::new("remote");
    let providers = Providers {
        tiers: BTreeMap::from([
            (
                "local".to_string(),
                tier_runtime("local", "Proxy-owned approval", local.clone(), None),
            ),
            (
                "remote".to_string(),
                tier_runtime(
                    "remote",
                    "External policy approval",
                    remote.clone(),
                    Some(Arc::new(FakeCredential)),
                ),
            ),
        ]),
        approval_ui: None,
    };
    let server = build_injected_server(cfg, providers);

    let result = tool_call(
        &server,
        "cred-bot-a",
        "request_approval",
        json!({
            "scope": "weather",
            "path": "weather/current",
            "reason": "tier dispatch test",
            "claims": {"url": "https://weather.test/"},
            "tier": "remote"
        }),
    )
    .await;
    assert!(!is_error(&result), "local request failed: {result}");
    let local_handle = structured(&result)["handle"].as_str().unwrap().to_string();
    {
        let handles = crate::server::lock(&server.handles);
        let entry = handles.get(&local_handle).unwrap();
        assert_eq!(entry.request_id, "local-request");
    }

    let result = tool_call(
        &server,
        "cred-bot-b",
        "request_approval",
        json!({
            "scope": "read",
            "path": "secret/data/app",
            "reason": "tier dispatch test",
            "claims": {},
            "tier": "local"
        }),
    )
    .await;
    assert!(!is_error(&result), "remote request failed: {result}");
    let remote_handle = structured(&result)["handle"].as_str().unwrap().to_string();
    {
        let handles = crate::server::lock(&server.handles);
        let entry = handles.get(&remote_handle).unwrap();
        assert_eq!(entry.request_id, "remote-request");
    }

    let result = tool_call(
        &server,
        "cred-bot-a",
        "poll_approval",
        json!({"handle": local_handle}),
    )
    .await;
    assert_eq!(structured(&result)["status"], "approved");
    let result = tool_call(
        &server,
        "cred-bot-b",
        "poll_approval",
        json!({"handle": remote_handle}),
    )
    .await;
    assert_eq!(structured(&result)["status"], "approved");

    assert_eq!(
        local.calls(),
        vec![
            "request:bot-a:weather".to_string(),
            "poll:local-request:local-poll".to_string()
        ]
    );
    assert_eq!(
        remote.calls(),
        vec![
            "request:bot-b:read".to_string(),
            "poll:remote-request:remote-poll".to_string()
        ]
    );
}

#[tokio::test]
async fn remote_failure_does_not_fall_back_to_local_tier() {
    let dir = tempfile::tempdir().unwrap();
    let token = write_token(&dir, "a.token");
    let mut cfg = tier_config();
    cfg.tiers.insert("remote".to_string(), remote_tier());
    cfg.agents = vec![server_agent("bot-a", "remote", &["read"], &token)];
    let local = RecordingApproval::new("local");
    let remote = FailingApproval::new();
    let providers = Providers {
        tiers: BTreeMap::from([
            (
                "local".to_string(),
                tier_runtime("local", "Proxy-owned approval", local.clone(), None),
            ),
            (
                "remote".to_string(),
                tier_runtime(
                    "remote",
                    "External policy approval",
                    remote.clone(),
                    Some(Arc::new(FakeCredential)),
                ),
            ),
        ]),
        approval_ui: None,
    };
    let server = build_injected_server(cfg, providers);

    let result = tool_call(
        &server,
        "cred-bot-a",
        "request_approval",
        json!({
            "scope": "read",
            "path": "secret/data/app",
            "reason": "remote failure test",
            "claims": {}
        }),
    )
    .await;
    assert!(is_error(&result));
    let text = result_text(&result);
    assert_eq!(text, "approval login failed");
    assert_eq!(remote.calls(), 1);
    assert!(local.calls().is_empty());
}
