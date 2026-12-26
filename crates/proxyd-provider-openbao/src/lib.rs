//! Optional OpenBao approval and secret provider adapter.

use std::fs;
use std::time::Duration;

use async_trait::async_trait;
use proxyd_core::{
    ApprovalProvider, ApprovalRequest, ApprovalStart, HandleStatus, PollResponse, ProviderError,
    SecretReader, SecretString,
};
use reqwest::redirect::Policy;
use reqwest::{Client, Method, Response, StatusCode};
use serde_json::{json, Map, Value};

const MAX_REPLY_BYTES: usize = 1 << 20;
const DEFAULT_EXPIRES_SECONDS: u64 = 3600;

/// HTTP client for the optional OpenBao approval plugin.
#[derive(Debug, Clone)]
pub struct OpenBaoProvider {
    client: Client,
    base_url: String,
    mount: String,
}

impl OpenBaoProvider {
    /// Build one OpenBao provider client.
    pub fn new(bao_addr: &str, mount: &str, ca_cert_file: &str) -> Result<Self, ProviderError> {
        let mut builder = Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(Policy::none());

        if !ca_cert_file.is_empty() {
            let pem = fs::read(ca_cert_file)
                .map_err(|err| ProviderError::Setup(format!("read ca_cert_file: {err}")))?;
            let cert = reqwest::Certificate::from_pem(&pem).map_err(|_| {
                ProviderError::Setup("ca_cert_file holds no certificate".to_string())
            })?;
            builder = builder.add_root_certificate(cert);
        }

        let client = builder
            .build()
            .map_err(|err| ProviderError::Setup(err.to_string()))?;
        let trimmed_mount = mount.trim_matches('/');
        let mount = if trimmed_mount.is_empty() {
            "auth/approval".to_string()
        } else {
            trimmed_mount.to_string()
        };
        Ok(Self {
            client,
            base_url: bao_addr.trim_end_matches('/').to_string(),
            mount,
        })
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        token: Option<&SecretString>,
        body: Option<&Value>,
        on_error: fn() -> ProviderError,
    ) -> Result<Value, ProviderError> {
        let url = format!("{}/v1/{}", self.base_url, path);
        let mut request = self.client.request(method, url);
        if let Some(token) = token {
            request = request.header("X-Vault-Token", token.expose());
        }
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await.map_err(|_| on_error())?;
        self.read_reply(response, on_error).await
    }

    async fn read_reply(
        &self,
        mut response: Response,
        on_error: fn() -> ProviderError,
    ) -> Result<Value, ProviderError> {
        if response.status() != StatusCode::OK && !response.status().is_success() {
            return Err(on_error());
        }
        let mut raw = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| on_error())? {
            if raw.len().saturating_add(chunk.len()) > MAX_REPLY_BYTES {
                return Err(ProviderError::InvalidResponse);
            }
            raw.extend_from_slice(&chunk);
        }
        if raw.is_empty() {
            return Ok(Value::Object(Map::new()));
        }
        serde_json::from_slice(&raw).map_err(|_| ProviderError::InvalidResponse)
    }
}

fn login_failed() -> ProviderError {
    ProviderError::LoginFailed
}

fn poll_failed() -> ProviderError {
    ProviderError::PollFailed
}

fn read_failed() -> ProviderError {
    ProviderError::ReadFailed
}

fn expires_seconds(data: &Map<String, Value>) -> u64 {
    data.get("expires_in_seconds")
        .and_then(Value::as_u64)
        .filter(|value| *value > 0)
        .unwrap_or(DEFAULT_EXPIRES_SECONDS)
}

#[async_trait]
impl ApprovalProvider for OpenBaoProvider {
    async fn request_approval(
        &self,
        request: ApprovalRequest,
    ) -> Result<ApprovalStart, ProviderError> {
        let mut body = json!({
            "agent_id": request.agent_id,
            "agent_token": request.agent_token.expose(),
            "reason": request.reason,
            "scope": request.scope,
            "async": true,
            "claims": request.claims,
        });
        if let Some(ttl) = request.requested_ttl_seconds {
            if let Some(object) = body.as_object_mut() {
                object.insert("requested_ttl".to_string(), json!(ttl));
            }
        }
        let path = format!("{}/login", self.mount);
        let reply = self
            .send(Method::POST, &path, None, Some(&body), login_failed)
            .await?;
        let data = reply
            .get("data")
            .and_then(Value::as_object)
            .ok_or(ProviderError::LoginFailed)?;
        let request_id = data
            .get("request_id")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or(ProviderError::LoginFailed)?;
        let poll_token = data
            .get("poll_token")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or(ProviderError::LoginFailed)?;
        Ok(ApprovalStart {
            request_id: request_id.to_string(),
            poll_token: SecretString::new(poll_token.to_string()),
            expires_in_seconds: expires_seconds(data),
        })
    }

    async fn poll_approval(
        &self,
        request_id: &str,
        poll_token: &SecretString,
    ) -> Result<PollResponse, ProviderError> {
        let body = json!({
            "request_id": request_id,
            "poll_token": poll_token.expose(),
        });
        let path = format!("{}/poll", self.mount);
        let reply = self
            .send(Method::POST, &path, None, Some(&body), poll_failed)
            .await?;
        let data = reply
            .get("data")
            .and_then(Value::as_object)
            .ok_or(ProviderError::PollFailed)?;
        let status_text = data
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("pending");
        let status = if status_text.is_empty() {
            HandleStatus::Pending
        } else {
            HandleStatus::parse(status_text).ok_or(ProviderError::InvalidResponse)?
        };
        let token = if status == HandleStatus::Approved {
            reply
                .get("auth")
                .and_then(Value::as_object)
                .and_then(|auth| auth.get("client_token"))
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .map(|value| SecretString::new(value.to_string()))
        } else {
            None
        };
        Ok(PollResponse { status, token })
    }
}

#[async_trait]
impl SecretReader for OpenBaoProvider {
    async fn read_secret(&self, token: &SecretString, path: &str) -> Result<Value, ProviderError> {
        let reply = self
            .send(Method::GET, path, Some(token), None, read_failed)
            .await?;
        Ok(reply.get("data").cloned().unwrap_or(Value::Null))
    }
}
