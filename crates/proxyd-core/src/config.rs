use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

/// Default metrics listener address.
pub const DEFAULT_METRICS_LISTEN: &str = "127.0.0.1:9091";

/// Configuration for the command proxy master.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Listener address.
    #[serde(default)]
    pub listen: String,

    /// Metrics listener address.
    #[serde(default)]
    pub metrics_listen: String,

    /// Named approval tiers keyed by tier name.
    #[serde(default)]
    pub tiers: BTreeMap<String, ApprovalTierConfig>,

    /// Default approval tier for agents without an explicit tier.
    #[serde(default)]
    pub default_tier: String,

    /// TLS certificate file for the listener.
    #[serde(default)]
    pub tls_cert_file: String,

    /// TLS key file for the listener.
    #[serde(default)]
    pub tls_key_file: String,

    /// Client CA file for mTLS on the listener.
    #[serde(default)]
    pub client_ca_file: String,

    /// Allow plain HTTP on a non-loopback listener.
    #[serde(default)]
    pub allow_plain_http: bool,

    /// Configured agents.
    #[serde(default)]
    pub agents: Vec<AgentConfig>,

    /// Minion catalog and scope mapping.
    #[serde(default)]
    pub minions: MinionConfig,

    /// Typed command executors keyed by scope.
    #[serde(default)]
    pub executors: BTreeMap<String, ExecutorConfig>,

    /// Human approval listener and notification settings.
    #[serde(default)]
    pub approval: ApprovalConfig,
}

impl Config {
    /// Return the configured listen address or the loopback default.
    pub fn effective_listen(&self) -> &str {
        if self.listen.is_empty() {
            "127.0.0.1:8471"
        } else {
            &self.listen
        }
    }

    /// Return the configured metrics listen address or the loopback default.
    pub fn effective_metrics_listen(&self) -> &str {
        if self.metrics_listen.is_empty() {
            DEFAULT_METRICS_LISTEN
        } else {
            &self.metrics_listen
        }
    }

    /// Return the configured default approval tier name.
    pub fn effective_default_tier(&self) -> &str {
        let name = self.default_tier.trim();
        if name.is_empty() {
            "local"
        } else {
            name
        }
    }
}

/// One named approval tier and its provider pair.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalTierConfig {
    /// Operator-visible purpose shown on the review page.
    #[serde(default)]
    pub purpose: String,

    /// Approval and policy provider adapter name.
    #[serde(default)]
    pub approval: String,

    /// Credential provider adapter name. Empty when the tier has no credentials.
    #[serde(default)]
    pub credential: String,

    /// Opaque provider settings keyed by provider adapter name.
    #[serde(default)]
    pub settings: BTreeMap<String, Value>,
}

/// One agent and its allowed scopes and paths.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// Agent name.
    #[serde(default)]
    pub name: String,

    /// Hex SHA-256 of the agent bearer credential.
    #[serde(default)]
    pub credential_sha256: String,

    /// File holding the agent bearer credential.
    #[serde(default)]
    pub credential_file: String,

    /// Hex SHA-256 of the DER client certificate for mTLS authentication.
    #[serde(default)]
    pub client_cert_sha256: String,

    /// File holding the OpenBao enrollment token.
    #[serde(default)]
    pub enrollment_token_file: String,

    /// Approval tier selected by the master for this agent.
    #[serde(default)]
    pub approval_tier: String,

    /// Scopes this agent may request.
    #[serde(default)]
    pub allowed_scopes: Vec<String>,

    /// Allowed read path prefixes by scope.
    #[serde(default)]
    pub allowed_paths: BTreeMap<String, Vec<String>>,

    /// Maximum pending requests for this agent.
    #[serde(default)]
    pub max_concurrent: i64,

    /// Maximum requests each minute for this agent.
    #[serde(default)]
    pub rate_per_minute: i64,
}

impl AgentConfig {
    /// Return the effective concurrency cap.
    pub fn effective_max_concurrent(&self) -> u64 {
        if self.max_concurrent <= 0 {
            2
        } else {
            self.max_concurrent as u64
        }
    }

    /// Return the effective per-minute request rate.
    pub fn effective_rate_per_minute(&self) -> u64 {
        if self.rate_per_minute <= 0 {
            6
        } else {
            self.rate_per_minute as u64
        }
    }

    /// Return the configured tier name, or the master default when empty.
    pub fn effective_approval_tier<'a>(&'a self, cfg: &'a Config) -> &'a str {
        let name = self.approval_tier.trim();
        if name.is_empty() {
            cfg.effective_default_tier()
        } else {
            name
        }
    }
}

/// Minion catalog and scope-to-type map.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MinionConfig {
    /// Kubernetes namespace for minion Jobs.
    #[serde(default)]
    pub namespace: String,

    /// Minion types by name.
    #[serde(default)]
    pub catalog: BTreeMap<String, MinionType>,

    /// Scope names mapped to one minion type.
    #[serde(default)]
    pub scope_types: BTreeMap<String, String>,
}

/// Human approval listener and notification settings.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalConfig {
    /// Human approval listener address.
    #[serde(default)]
    pub listen: String,

    /// Public base URL for approval links.
    #[serde(default)]
    pub public_url: String,

    /// Approval request timeout in seconds.
    #[serde(default)]
    pub timeout_seconds: i64,

    /// Notification delivery settings.
    #[serde(default)]
    pub notification: NotificationConfig,
}

impl ApprovalConfig {
    /// Return the effective approval timeout in seconds.
    pub fn effective_timeout_seconds(&self) -> u64 {
        if self.timeout_seconds <= 0 {
            300
        } else {
            self.timeout_seconds as u64
        }
    }
}

/// Approval notification settings.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationConfig {
    /// Primary notifier name: `ntfy` or `webhook`.
    #[serde(default)]
    pub primary: String,

    /// Optional fallback notifier name.
    #[serde(default)]
    pub fallback: String,

    /// NTFY notifier settings.
    #[serde(default)]
    pub ntfy: NtfyConfig,

    /// Webhook notifier settings.
    #[serde(default)]
    pub webhook: WebhookConfig,
}

/// NTFY notifier settings.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NtfyConfig {
    /// NTFY server base URL.
    #[serde(default)]
    pub url: String,

    /// NTFY topic name.
    #[serde(default)]
    pub topic: String,

    /// Optional bearer token file.
    #[serde(default)]
    pub token_file: String,

    /// NTFY message priority, 1 to 5.
    #[serde(default)]
    pub priority: i64,
}

/// Webhook notifier settings.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    /// Webhook endpoint URL.
    #[serde(default)]
    pub url: String,

    /// Optional bearer token file.
    #[serde(default)]
    pub token_file: String,
}

/// One typed executor and its bounds.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutorConfig {
    /// Executor kind. The only supported kind is `curl`.
    #[serde(default)]
    pub kind: String,

    /// Allowed HTTPS or HTTP authorities (`host` or `host:port`) for curl.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,

    /// Allow plain HTTP URLs for allowed authorities. Default false.
    #[serde(default)]
    pub allow_http: bool,

    /// Allowed SSH user names for ssh executors.
    #[serde(default)]
    pub allowed_users: Vec<String>,

    /// Known hosts file for ssh executors.
    #[serde(default)]
    pub known_hosts_file: String,

    /// Credential provider path for ssh executors.
    #[serde(default)]
    pub credential_path: String,

    /// Maximum wall-clock seconds.
    #[serde(default)]
    pub timeout_seconds: i64,

    /// Maximum stdout bytes to keep.
    #[serde(default)]
    pub max_stdout_bytes: i64,

    /// Maximum stderr bytes to keep.
    #[serde(default)]
    pub max_stderr_bytes: i64,
}

impl ExecutorConfig {
    /// Return the effective timeout in seconds.
    pub fn effective_timeout_seconds(&self) -> u64 {
        if self.timeout_seconds <= 0 {
            15
        } else {
            self.timeout_seconds as u64
        }
    }

    /// Return the effective stdout byte limit.
    pub fn effective_max_stdout_bytes(&self) -> u64 {
        if self.max_stdout_bytes <= 0 {
            16 * 1024
        } else {
            self.max_stdout_bytes as u64
        }
    }

    /// Return the effective stderr byte limit.
    pub fn effective_max_stderr_bytes(&self) -> u64 {
        if self.max_stderr_bytes <= 0 {
            4 * 1024
        } else {
            self.max_stderr_bytes as u64
        }
    }
}

/// One typed minion image and its bounds.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MinionType {
    /// Digest-pinned container image.
    #[serde(default)]
    pub image: String,

    /// Maximum wall-clock seconds.
    #[serde(default)]
    pub deadline_seconds: i64,

    /// CPU limit.
    #[serde(default)]
    pub cpu_limit: String,

    /// Memory limit.
    #[serde(default)]
    pub memory_limit: String,
}
