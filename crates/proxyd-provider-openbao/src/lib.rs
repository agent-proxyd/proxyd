//! Optional OpenBao approval and secret provider adapter.

use std::fs;
use std::path::Path;
use std::time::Duration;

use async_trait::async_trait;
use proxyd_core::{
    ApprovalProvider, ApprovalRequest, ApprovalStart, CredentialProvider, CredentialRequest,
    HandleStatus, PollResponse, ProviderError, SecretString, TargetCredential,
};
use reqwest::redirect::Policy;
use reqwest::{Client, Method, Response, StatusCode};
use serde::Deserialize;
use serde_json::{json, Map, Value};

const MAX_REPLY_BYTES: usize = 1 << 20;
const DEFAULT_EXPIRES_SECONDS: u64 = 3600;

/// OpenBao provider settings from the master provider config.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenBaoConfig {
    /// OpenBao server URL.
    #[serde(default)]
    pub bao_addr: String,

    /// OpenBao auth mount path.
    #[serde(default)]
    pub mount: String,

    /// Optional CA certificate file for OpenBao calls.
    #[serde(default)]
    pub ca_cert_file: String,

    /// Allow plain HTTP on a non-loopback provider URL.
    #[serde(default)]
    pub allow_http: bool,
}

impl OpenBaoConfig {
    /// Parse one provider settings value.
    pub fn from_value(value: &Value) -> Result<Self, ProviderError> {
        serde_json::from_value(value.clone())
            .map_err(|_| ProviderError::Setup("OpenBao provider settings are invalid".to_string()))
    }

    /// Return the normalized auth mount path.
    pub fn effective_mount(&self) -> String {
        let trimmed = self.mount.trim_matches('/');
        if trimmed.is_empty() {
            "auth/approval".to_string()
        } else {
            trimmed.to_string()
        }
    }

    /// Validate the URL and the optional CA certificate file.
    pub fn validate(&self) -> Result<(), ProviderError> {
        validate_bao_addr(&self.bao_addr, self.allow_http)?;
        if !self.ca_cert_file.is_empty() {
            check_trusted_file(Path::new(&self.ca_cert_file))?;
        }
        Ok(())
    }
}

/// Validate the OpenBao URL. HTTPS needs a host. HTTP needs loopback or allow_http.
fn validate_bao_addr(addr: &str, allow_http: bool) -> Result<(), ProviderError> {
    let bad = || ProviderError::Setup(format!("bao_addr {addr:?} is not a valid URL"));
    let Some((scheme, rest)) = addr.split_once("://") else {
        return Err(bad());
    };
    if !matches!(scheme, "https" | "http") {
        return Err(bad());
    }
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.chars().any(char::is_whitespace) || authority.contains('@')
    {
        return Err(bad());
    }
    let host = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((host, _)) = after_bracket.split_once(']') else {
            return Err(bad());
        };
        host
    } else {
        authority
            .rsplit_once(':')
            .map(|(host, _)| host)
            .unwrap_or(authority)
    };
    if host.is_empty() {
        return Err(bad());
    }
    if scheme == "http" && !allow_http {
        let Ok(ip) = host.parse::<std::net::IpAddr>() else {
            return Err(ProviderError::Setup(
                "bao_addr must use https, or http on loopback only".to_string(),
            ));
        };
        if !ip.is_loopback() {
            return Err(ProviderError::Setup(
                "bao_addr must use https, or http on loopback only".to_string(),
            ));
        }
    }
    Ok(())
}

/// Refuse a CA file that another user can change.
#[cfg(unix)]
fn check_trusted_file(path: &Path) -> Result<(), ProviderError> {
    use std::os::unix::fs::MetadataExt;

    let info = fs::metadata(path)
        .map_err(|err| ProviderError::Setup(format!("read ca_cert_file: {err}")))?;
    if !info.is_file() {
        return Err(ProviderError::Setup(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    let uid = rustix::process::geteuid().as_raw();
    if info.uid() != 0 && info.uid() != uid {
        return Err(ProviderError::Setup(format!(
            "{} is owned by another user",
            path.display()
        )));
    }
    if info.mode() & 0o022 != 0 {
        return Err(ProviderError::Setup(format!(
            "{} is group or world writable",
            path.display()
        )));
    }
    Ok(())
}

/// Refuse a CA file that is not a regular file.
#[cfg(not(unix))]
fn check_trusted_file(path: &Path) -> Result<(), ProviderError> {
    let info = fs::metadata(path)
        .map_err(|err| ProviderError::Setup(format!("read ca_cert_file: {err}")))?;
    if !info.is_file() {
        return Err(ProviderError::Setup(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    Ok(())
}

/// HTTP client for the optional OpenBao approval plugin.
#[derive(Debug, Clone)]
pub struct OpenBaoProvider {
    client: Client,
    base_url: String,
    mount: String,
}

impl OpenBaoProvider {
    /// Build one OpenBao provider from provider settings.
    pub fn from_settings(settings: Option<&Value>) -> Result<Self, ProviderError> {
        let value = settings.ok_or_else(|| {
            ProviderError::Setup("missing settings for OpenBao provider".to_string())
        })?;
        let config = OpenBaoConfig::from_value(value)?;
        config.validate()?;
        Self::new(
            &config.bao_addr,
            &config.effective_mount(),
            &config.ca_cert_file,
        )
    }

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
        let grant = if status == HandleStatus::Approved {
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
        Ok(PollResponse { status, grant })
    }
}

#[async_trait]
impl CredentialProvider for OpenBaoProvider {
    async fn resolve_credential(
        &self,
        request: CredentialRequest,
    ) -> Result<TargetCredential, ProviderError> {
        let reply = self
            .send(
                Method::GET,
                &request.path,
                Some(&request.grant),
                None,
                read_failed,
            )
            .await?;
        Ok(TargetCredential::new(
            reply.get("data").cloned().unwrap_or(Value::Null),
        ))
    }
}
