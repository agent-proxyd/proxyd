use std::collections::BTreeMap;
use std::fmt;

use async_trait::async_trait;
use serde_json::Value;
use thiserror::Error;

use crate::handle::HandleStatus;
use crate::secret::SecretString;

/// One approval request sent to a provider.
#[derive(Debug)]
pub struct ApprovalRequest {
    /// Agent name.
    pub agent_id: String,
    /// Agent enrollment secret.
    pub agent_token: SecretString,
    /// Human-readable reason.
    pub reason: String,
    /// Requested scope.
    pub scope: String,
    /// Claims including the path claim.
    pub claims: BTreeMap<String, String>,
    /// Optional requested token TTL.
    pub requested_ttl_seconds: Option<u64>,
}

/// One started approval request.
#[derive(Debug)]
pub struct ApprovalStart {
    /// Provider request id.
    pub request_id: String,
    /// Provider poll token.
    pub poll_token: SecretString,
    /// Remaining approval timeout in seconds.
    pub expires_in_seconds: u64,
}

/// One provider poll result.
#[derive(Debug)]
pub struct PollResponse {
    /// Current handle status.
    pub status: HandleStatus,
    /// Approved grant, when approved.
    pub grant: Option<SecretString>,
}

/// One credential lookup for an approved grant.
pub struct CredentialRequest {
    /// Approved grant from the approval provider.
    pub grant: SecretString,
    /// Approved scope name.
    pub scope: String,
    /// Approved secret path or target.
    pub path: String,
    /// Approved claims.
    pub claims: BTreeMap<String, String>,
}

/// One target credential resolved by a credential provider.
/// It never prints its value in debug output.
#[derive(Clone)]
pub struct TargetCredential {
    value: Value,
}

impl TargetCredential {
    /// Wrap one resolved credential value.
    pub fn new(value: Value) -> Self {
        Self { value }
    }

    /// Borrow the resolved credential value for one use.
    pub fn expose(&self) -> &Value {
        &self.value
    }

    /// Return the resolved credential value.
    pub fn into_value(self) -> Value {
        self.value
    }
}

impl fmt::Debug for TargetCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[redacted]")
    }
}

/// Generic provider failure. Details do not reveal secrets.
#[derive(Debug, Error)]
pub enum ProviderError {
    /// Approval login failed.
    #[error("approval login failed")]
    LoginFailed,
    /// Approval poll failed.
    #[error("approval poll failed")]
    PollFailed,
    /// Secret read failed.
    #[error("read secret failed")]
    ReadFailed,
    /// Provider returned an invalid response.
    #[error("approval provider returned an invalid response")]
    InvalidResponse,
    /// Provider setup failed.
    #[error("provider setup failed: {0}")]
    Setup(String),
}

/// Approval and policy provider interface.
#[async_trait]
pub trait ApprovalProvider: Send + Sync {
    /// Start one approval request.
    async fn request_approval(
        &self,
        request: ApprovalRequest,
    ) -> Result<ApprovalStart, ProviderError>;

    /// Poll one approval request.
    async fn poll_approval(
        &self,
        request_id: &str,
        poll_token: &SecretString,
    ) -> Result<PollResponse, ProviderError>;
}

/// Credential provider interface.
#[async_trait]
pub trait CredentialProvider: Send + Sync {
    /// Resolve one target credential for an approved grant.
    async fn resolve_credential(
        &self,
        request: CredentialRequest,
    ) -> Result<TargetCredential, ProviderError>;
}
