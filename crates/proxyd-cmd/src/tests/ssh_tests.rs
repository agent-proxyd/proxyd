use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use proxyd_core::{
    AgentConfig, ApprovalConfig, ApprovalProvider, ApprovalRequest, ApprovalStart,
    ApprovalTierConfig, Config, CredentialProvider, CredentialRequest, ExecutorConfig,
    HandleStatus, PollResponse, ProviderError, SecretString, TargetCredential,
};
use serde_json::json;

use crate::audit::AuditSink;
use crate::config::{validate_agents, validate_executors};
use crate::executor::{CommandExecutor, ExecuteRequest};
use crate::providers::{Providers, TierRuntime};
use crate::server::{Clock, Server, SystemClock};
use crate::ssh::{ssh_argv, ssh_private_key, validate_ssh_request};

use super::support::{hash_hex, is_error, structured, tool_call, MemoryAudit};

fn ssh_executor(hosts: &[&str], users: &[&str]) -> ExecutorConfig {
    ExecutorConfig {
        kind: "ssh".to_string(),
        allowed_hosts: hosts.iter().map(|host| (*host).to_string()).collect(),
        allow_http: false,
        allowed_users: users.iter().map(|user| (*user).to_string()).collect(),
        known_hosts_file: "/etc/proxyd-cmd/known_hosts".to_string(),
        credential_path: "secret/ssh/proxyd".to_string(),
        timeout_seconds: 30,
        max_stdout_bytes: 16384,
        max_stderr_bytes: 4096,
    }
}

fn claims(host: &str, user: &str, command: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("host".to_string(), host.to_string()),
        ("user".to_string(), user.to_string()),
        ("command".to_string(), command.to_string()),
    ])
}

struct RecordApproval;

#[async_trait]
impl ApprovalProvider for RecordApproval {
    async fn request_approval(
        &self,
        _request: ApprovalRequest,
    ) -> Result<ApprovalStart, ProviderError> {
        Ok(ApprovalStart {
            request_id: "req-1".to_string(),
            poll_token: SecretString::new("poll-1".to_string()),
            expires_in_seconds: 60,
        })
    }

    async fn poll_approval(
        &self,
        _request_id: &str,
        _poll_token: &SecretString,
    ) -> Result<PollResponse, ProviderError> {
        Ok(PollResponse {
            status: HandleStatus::Approved,
            grant: Some(SecretString::new("grant-1".to_string())),
        })
    }
}

struct RecordCredential {
    paths: Mutex<Vec<String>>,
}

#[async_trait]
impl CredentialProvider for RecordCredential {
    async fn resolve_credential(
        &self,
        request: CredentialRequest,
    ) -> Result<TargetCredential, ProviderError> {
        self.paths.lock().unwrap().push(request.path);
        Ok(TargetCredential::new(
            json!({"data": {"private_key": "test-private-key"}}),
        ))
    }
}

struct CaptureExecutor {
    calls: Mutex<Vec<ExecuteRequest>>,
}

#[async_trait]
impl CommandExecutor for CaptureExecutor {
    async fn execute(
        &self,
        _config: &ExecutorConfig,
        request: &ExecuteRequest,
    ) -> proxyd_core::MinionResult {
        self.calls.lock().unwrap().push(request.clone());
        proxyd_core::MinionResult {
            version: proxyd_core::TASK_VERSION,
            request_id: request.request_id.clone(),
            status: proxyd_core::TaskStatus::Success,
            exit_code: Some(0),
            stdout: "ssh-ok".to_string(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: 3,
            error: None,
        }
    }
}

#[test]
fn validate_executors_accepts_ssh_and_rejects_bad_ssh_config() {
    let good = BTreeMap::from([(
        "ssh".to_string(),
        ssh_executor(&["10.26.15.3:2222", "host.example"], &["brentano"]),
    )]);
    assert!(validate_executors(&good).is_ok());

    let bads = vec![
        (
            "ssh allow_http",
            ExecutorConfig {
                allow_http: true,
                ..ssh_executor(&["10.26.15.3"], &["brentano"])
            },
        ),
        ("ssh no users", ssh_executor(&["10.26.15.3"], &[])),
        ("ssh bad user", ssh_executor(&["10.26.15.3"], &["-root"])),
        (
            "ssh no known hosts",
            ExecutorConfig {
                known_hosts_file: String::new(),
                ..ssh_executor(&["10.26.15.3"], &["brentano"])
            },
        ),
        (
            "ssh relative known hosts",
            ExecutorConfig {
                known_hosts_file: "known_hosts".to_string(),
                ..ssh_executor(&["10.26.15.3"], &["brentano"])
            },
        ),
        (
            "ssh bad credential path",
            ExecutorConfig {
                credential_path: "auth/token".to_string(),
                ..ssh_executor(&["10.26.15.3"], &["brentano"])
            },
        ),
        (
            "ssh empty credential path",
            ExecutorConfig {
                credential_path: String::new(),
                ..ssh_executor(&["10.26.15.3"], &["brentano"])
            },
        ),
        (
            "curl with ssh fields",
            ExecutorConfig {
                kind: "curl".to_string(),
                allowed_users: vec!["brentano".to_string()],
                ..ssh_executor(&["wttr.in"], &["brentano"])
            },
        ),
    ];
    for (name, executor) in bads {
        let map = BTreeMap::from([("ssh".to_string(), executor)]);
        assert!(validate_executors(&map).is_err(), "accepted {name}");
    }
}

#[test]
fn validate_ssh_request_checks_claims() {
    let config = ssh_executor(&["10.26.15.3:2222", "host.example"], &["brentano"]);
    let target =
        validate_ssh_request(&config, &claims("10.26.15.3:2222", "brentano", "hostname")).unwrap();
    assert_eq!(target.host, "10.26.15.3");
    assert_eq!(target.port, 2222);
    assert_eq!(target.user, "brentano");
    assert_eq!(target.command, "hostname");

    let default_port =
        validate_ssh_request(&config, &claims("host.example", "brentano", "id")).unwrap();
    assert_eq!(default_port.port, 22);

    for bad in [
        claims("10.26.15.3:2223", "brentano", "hostname"),
        claims("host.example", "root", "hostname"),
        claims("host.example", "brentano", ""),
        claims("host.example", "brentano", "a\0b"),
        claims("user@host.example", "brentano", "hostname"),
    ] {
        assert!(
            validate_ssh_request(&config, &bad).is_err(),
            "accepted {bad:?}"
        );
    }
    let mut long_command = claims("host.example", "brentano", "x");
    long_command.insert("command".to_string(), "x".repeat(4097));
    assert!(validate_ssh_request(&config, &long_command).is_err());
}

#[test]
fn ssh_argv_is_fixed_and_checks_host_keys() {
    let config = ssh_executor(&["10.26.15.3:2222"], &["brentano"]);
    let target = validate_ssh_request(
        &config,
        &claims("10.26.15.3:2222", "brentano", "echo ssh-ok"),
    )
    .unwrap();
    let argv = ssh_argv(&config, &target, "/tmp/key");
    assert_eq!(argv[0], "ssh");
    for want in [
        "-F",
        "/dev/null",
        "-T",
        "-x",
        "-a",
        "BatchMode=yes",
        "StrictHostKeyChecking=yes",
        "UserKnownHostsFile=/etc/proxyd-cmd/known_hosts",
        "GlobalKnownHostsFile=/dev/null",
        "IdentitiesOnly=yes",
        "IdentityAgent=none",
        "PasswordAuthentication=no",
        "KbdInteractiveAuthentication=no",
        "ForwardAgent=no",
        "ClearAllForwardings=yes",
        "ProxyCommand=none",
        "ProxyJump=none",
        "/tmp/key",
        "10.26.15.3",
        "echo ssh-ok",
    ] {
        assert!(
            argv.iter().any(|arg| arg == want),
            "missing {want} in {argv:?}"
        );
    }
    assert!(argv.windows(2).any(|pair| pair == ["-p", "2222"]));
    assert!(argv.windows(2).any(|pair| pair == ["-l", "brentano"]));
    assert!(argv.windows(2).any(|pair| pair == ["-i", "/tmp/key"]));
    assert!(argv.windows(2).any(|pair| pair == ["--", "10.26.15.3"]));
}

#[test]
fn ssh_private_key_reads_provider_credential() {
    let credential = TargetCredential::new(
        json!({"data": {"private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n"}}),
    );
    assert_eq!(
        ssh_private_key(&credential).as_deref(),
        Some("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n")
    );
    assert!(ssh_private_key(&TargetCredential::new(json!({"data": {}}))).is_none());
    assert!(ssh_private_key(&TargetCredential::new(json!({"private_key": ""}))).is_none());
}

#[tokio::test]
async fn server_resolves_ssh_key_from_tier_credential_provider() {
    let cfg = Config {
        listen: "127.0.0.1:8471".to_string(),
        metrics_listen: "127.0.0.1:0".to_string(),
        tiers: BTreeMap::from([(
            "remote".to_string(),
            ApprovalTierConfig {
                purpose: "External policy approval".to_string(),
                approval: "openbao".to_string(),
                credential: "openbao".to_string(),
                ..ApprovalTierConfig::default()
            },
        )]),
        default_tier: "remote".to_string(),
        agents: vec![AgentConfig {
            name: "bot-a".to_string(),
            credential_sha256: hash_hex("cred-a"),
            enrollment_token_file: "/tmp/a.token".to_string(),
            approval_tier: "remote".to_string(),
            allowed_scopes: vec!["ssh".to_string()],
            allowed_paths: BTreeMap::from([(
                "ssh".to_string(),
                vec!["ssh/opencode00".to_string()],
            )]),
            max_concurrent: 2,
            rate_per_minute: 60,
            ..AgentConfig::default()
        }],
        approval: ApprovalConfig::default(),
        executors: BTreeMap::from([(
            "ssh".to_string(),
            ssh_executor(&["10.26.15.3:2222"], &["brentano"]),
        )]),
        ..Config::default()
    };
    let credential = Arc::new(RecordCredential {
        paths: Mutex::new(Vec::new()),
    });
    let executor = Arc::new(CaptureExecutor {
        calls: Mutex::new(Vec::new()),
    });
    let token_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(token_file.path(), "enroll-a").unwrap();
    let mut cfg = cfg;
    cfg.agents[0].enrollment_token_file = token_file.path().to_string_lossy().into_owned();
    let tier = Arc::new(TierRuntime {
        name: "remote".to_string(),
        purpose: "External policy approval".to_string(),
        approval: Arc::new(RecordApproval),
        credential: Some(credential.clone()),
    });
    let providers = Providers {
        tiers: BTreeMap::from([("remote".to_string(), tier)]),
        approval_ui: None,
    };
    let audit = Arc::new(MemoryAudit::default());
    let audit_sink: Arc<dyn AuditSink> = audit.clone();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let server = Arc::new(
        Server::new_with_providers_and_clock_and_executor(
            cfg,
            audit_sink,
            clock,
            providers,
            executor.clone(),
        )
        .unwrap(),
    );

    let result = tool_call(
        &server,
        "cred-a",
        "request_approval",
        json!({
            "scope": "ssh",
            "path": "ssh/opencode00",
            "reason": "run ssh command",
            "claims": {"host": "10.26.15.3:2222", "user": "brentano", "command": "hostname"},
        }),
    )
    .await;
    let handle = structured(&result)["handle"].as_str().unwrap().to_string();
    let poll = tool_call(
        &server,
        "cred-a",
        "poll_approval",
        json!({"handle": handle}),
    )
    .await;
    assert_eq!(structured(&poll)["status"], "approved");
    let executed = tool_call(&server, "cred-a", "execute", json!({"handle": handle})).await;
    assert!(!is_error(&executed), "execute failed: {executed}");
    assert_eq!(structured(&executed)["stdout"], "ssh-ok");
    assert_eq!(
        credential.paths.lock().unwrap().as_slice(),
        ["secret/ssh/proxyd"]
    );
    let calls = executor.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].claims["host"], "10.26.15.3:2222");
    assert_eq!(calls[0].claims["user"], "brentano");
    assert_eq!(calls[0].claims["command"], "hostname");
    assert!(calls[0].credential.is_some());
    drop(calls);
    assert!(!audit.text().contains("test-private-key"));
}

#[test]
fn agent_allowed_paths_must_not_cover_ssh_credential_path() {
    let cfg = Config {
        tiers: BTreeMap::from([(
            "remote".to_string(),
            ApprovalTierConfig {
                purpose: "External policy approval".to_string(),
                approval: "openbao".to_string(),
                credential: "openbao".to_string(),
                ..ApprovalTierConfig::default()
            },
        )]),
        default_tier: "remote".to_string(),
        agents: vec![AgentConfig {
            name: "bot-a".to_string(),
            credential_sha256: hash_hex("cred-a"),
            enrollment_token_file: "/tmp/a.token".to_string(),
            approval_tier: "remote".to_string(),
            allowed_scopes: vec!["ssh".to_string()],
            allowed_paths: BTreeMap::from([("ssh".to_string(), vec!["secret/ssh".to_string()])]),
            ..AgentConfig::default()
        }],
        executors: BTreeMap::from([(
            "ssh".to_string(),
            ssh_executor(&["10.26.15.3:2222"], &["brentano"]),
        )]),
        ..Config::default()
    };
    assert!(validate_agents(&cfg).is_err());
    let mut cfg = cfg;
    cfg.agents[0]
        .allowed_paths
        .insert("ssh".to_string(), vec!["ssh/opencode00".to_string()]);
    assert!(validate_agents(&cfg).is_ok());
}
