use std::collections::BTreeMap;
use std::sync::Arc;

use proxyd_core::{ApprovalProvider, Config, CredentialProvider};
use serde_json::Value;

use crate::error::{AppError, AppResult};

/// One selected approval provider and one selected credential provider.
pub struct Providers {
    /// Approval and policy provider.
    pub approval: Arc<dyn ApprovalProvider>,
    /// Credential provider.
    pub credential: Arc<dyn CredentialProvider>,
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
    let (approval, credential) = selected_names(cfg)?;
    Ok(Providers {
        approval: build_approval(approval, &cfg.providers.settings)?,
        credential: build_credential(credential, &cfg.providers.settings)?,
    })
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
