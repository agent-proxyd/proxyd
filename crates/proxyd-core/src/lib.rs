//! Shared provider-neutral types and state for proxyd.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod config;
pub mod error;
pub mod handle;
pub mod metrics;
pub mod minion;
pub mod provider;
pub mod secret;
pub mod task;
pub mod validation;

pub use config::{
    AgentConfig, ApprovalConfig, ApprovalTierConfig, Config, ExecutorConfig, MinionConfig,
    MinionType, NotificationConfig, NtfyConfig, WebhookConfig, DEFAULT_METRICS_LISTEN,
};
pub use error::CoreError;
pub use handle::{HandleEntry, HandleStatus, PollStart};
pub use metrics::{MetricKind, MetricVec, MetricsRegistry};
pub use minion::{minion_job_spec, MinionRequest, KNOWN_MINION_TYPES};
pub use provider::{
    ApprovalProvider, ApprovalRequest, ApprovalStart, CredentialProvider, CredentialRequest,
    PollResponse, ProviderError, TargetCredential,
};
pub use secret::SecretString;
pub use task::{
    MinionResult, MinionTask, TaskStatus, MAX_OUTPUT_BYTES_LIMIT, MAX_TASK_BYTES,
    MAX_TIMEOUT_SECONDS, TASK_VERSION,
};
pub use validation::{
    is_valid_label_value, is_valid_pinned_image, is_valid_scope, path_denied, path_under_prefix,
    validate_allowed_read_path, validate_claims, validate_label_value, validate_scope,
    validate_secret_path, DENIED_PATH_ROOTS,
};
