use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use proxyd_core::{
    validate_secret_path, ApprovalProvider, Config, CredentialProvider, CredentialRequest,
    ProviderError, TargetCredential,
};
use serde::Deserialize;
use serde_json::Value;

use crate::approval::{build_approval_ui, ApprovalUi, LocalApprovalProvider};
use crate::config::check_secret_file;
use crate::error::{AppError, AppResult};

/// One selected approval provider and one selected credential provider.
pub struct Providers {
    /// Approval and policy provider.
    pub approval: Arc<dyn ApprovalProvider>,
    /// Credential provider.
    pub credential: Arc<dyn CredentialProvider>,
    /// Optional proxyd-owned approval UI.
    pub(crate) approval_ui: Option<Arc<ApprovalUi>>,
}

impl std::fmt::Debug for Providers {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Providers")
    }
}

fn selected_names(cfg: &Config) -> AppResult<(&str, &str)> {
    let approval = cfg.providers.approval.trim();
    if approval.is_empty() {
        return Err(AppError::Message(
            "no approval provider is configured".to_string(),
        ));
    }
    let credential = cfg.providers.credential.trim();
    if credential.is_empty() {
        return Err(AppError::Message(
            "no credential provider is configured".to_string(),
        ));
    }
    Ok((approval, credential))
}

/// Refuse startup when either provider selection is missing.
pub(crate) fn validate_selection(cfg: &Config) -> AppResult<()> {
    selected_names(cfg).map(|_| ())
}

/// Build the configured approval and credential providers.
pub fn build(cfg: &Config) -> AppResult<Providers> {
    let (approval_name, credential_name) = selected_names(cfg)?;
    let mut approval_ui = None;
    let approval: Arc<dyn ApprovalProvider> = match approval_name {
        "local" => {
            let Some(ui) = build_approval_ui(cfg)? else {
                return Err(AppError::Message(
                    "local approval provider needs approval.listen".to_string(),
                ));
            };
            let provider: Arc<dyn ApprovalProvider> =
                Arc::new(LocalApprovalProvider::new(ui.clone()));
            approval_ui = Some(ui);
            provider
        }
        _ => build_approval(approval_name, &cfg.providers.settings)?,
    };
    let credential = match credential_name {
        "local" => build_local_credential(cfg.providers.settings.get("local"))?,
        _ => build_credential(credential_name, &cfg.providers.settings)?,
    };
    Ok(Providers {
        approval,
        credential,
        approval_ui,
    })
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalCredentialSettings {
    #[serde(default)]
    secret_files: BTreeMap<String, String>,
}

#[derive(Debug)]
pub(crate) struct LocalCredentialProvider {
    files: BTreeMap<String, PathBuf>,
}

fn build_local_credential(settings: Option<&Value>) -> AppResult<Arc<dyn CredentialProvider>> {
    let value = settings
        .cloned()
        .unwrap_or_else(|| Value::Object(Default::default()));
    let config: LocalCredentialSettings = serde_json::from_value(value).map_err(|_| {
        AppError::Message("local credential provider settings are invalid".to_string())
    })?;
    if config.secret_files.is_empty() {
        return Err(AppError::Message(
            "local credential provider needs secret_files".to_string(),
        ));
    }
    let mut files = BTreeMap::new();
    for (path, file) in config.secret_files {
        validate_secret_path(&path)
            .map_err(|_| AppError::Message(format!("local secret path {path:?} is invalid")))?;
        if file.is_empty() {
            return Err(AppError::Message(format!(
                "local secret path {path:?} needs a file path"
            )));
        }
        check_secret_file(Path::new(&file))?;
        files.insert(path, PathBuf::from(file));
    }
    let provider: Arc<dyn CredentialProvider> = Arc::new(LocalCredentialProvider { files });
    Ok(provider)
}

#[async_trait]
impl CredentialProvider for LocalCredentialProvider {
    async fn resolve_credential(
        &self,
        request: CredentialRequest,
    ) -> Result<TargetCredential, ProviderError> {
        let Some(file) = self.files.get(&request.path) else {
            return Err(ProviderError::ReadFailed);
        };
        let raw = tokio::fs::read_to_string(file)
            .await
            .map_err(|_| ProviderError::ReadFailed)?;
        let value: Value = serde_json::from_str(&raw).map_err(|_| ProviderError::ReadFailed)?;
        Ok(TargetCredential::new(value))
    }
}

#[cfg(feature = "openbao")]
fn build_openbao(
    settings: &BTreeMap<String, Value>,
) -> AppResult<Arc<proxyd_provider_openbao::OpenBaoProvider>> {
    let provider =
        proxyd_provider_openbao::OpenBaoProvider::from_settings(settings.get("openbao"))?;
    Ok(Arc::new(provider))
}

#[cfg(feature = "openbao")]
fn build_approval(
    name: &str,
    settings: &BTreeMap<String, Value>,
) -> AppResult<Arc<dyn ApprovalProvider>> {
    match name {
        "openbao" => {
            let provider: Arc<dyn ApprovalProvider> = build_openbao(settings)?;
            Ok(provider)
        }
        _ => Err(AppError::Message(format!(
            "unknown approval provider {name:?}"
        ))),
    }
}

#[cfg(feature = "openbao")]
fn build_credential(
    name: &str,
    settings: &BTreeMap<String, Value>,
) -> AppResult<Arc<dyn CredentialProvider>> {
    match name {
        "openbao" => {
            let provider: Arc<dyn CredentialProvider> = build_openbao(settings)?;
            Ok(provider)
        }
        _ => Err(AppError::Message(format!(
            "unknown credential provider {name:?}"
        ))),
    }
}

#[cfg(not(feature = "openbao"))]
fn build_approval(
    name: &str,
    _settings: &BTreeMap<String, Value>,
) -> AppResult<Arc<dyn ApprovalProvider>> {
    Err(AppError::Message(format!(
        "approval provider {name:?} is not available in this build"
    )))
}

#[cfg(not(feature = "openbao"))]
fn build_credential(
    name: &str,
    _settings: &BTreeMap<String, Value>,
) -> AppResult<Arc<dyn CredentialProvider>> {
    Err(AppError::Message(format!(
        "credential provider {name:?} is not available in this build"
    )))
}
