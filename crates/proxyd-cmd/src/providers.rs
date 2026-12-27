use std::collections::BTreeMap;
use std::sync::Arc;

use proxyd_core::{ApprovalProvider, Config, CredentialProvider};
use serde_json::Value;

use crate::approval::{build_approval_ui, ApprovalUi, LocalApprovalProvider};
use crate::config::validate_tiers;
use crate::error::{AppError, AppResult};

/// One built tier with its selected approval provider and optional credential provider.
pub(crate) struct TierRuntime {
    /// Configured tier name.
    pub(crate) name: String,
    /// Operator-visible tier purpose.
    pub(crate) purpose: String,
    /// Approval and policy provider.
    pub(crate) approval: Arc<dyn ApprovalProvider>,
    /// Credential provider. Local tiers have none.
    pub(crate) credential: Option<Arc<dyn CredentialProvider>>,
}

impl std::fmt::Debug for TierRuntime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TierRuntime")
            .field("name", &self.name)
            .field("purpose", &self.purpose)
            .finish_non_exhaustive()
    }
}

/// Built approval tiers and the optional shared approval UI.
pub struct Providers {
    /// Runtime tiers keyed by tier name.
    pub(crate) tiers: BTreeMap<String, Arc<TierRuntime>>,
    /// Shared proxyd-owned approval UI.
    pub(crate) approval_ui: Option<Arc<ApprovalUi>>,
}

impl std::fmt::Debug for Providers {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Providers")
            .field("tiers", &self.tiers.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// Wrap one injected provider pair for each configured tier.
pub(crate) fn injected(
    cfg: &Config,
    approval: Arc<dyn ApprovalProvider>,
    credential: Arc<dyn CredentialProvider>,
) -> Providers {
    let mut tiers = BTreeMap::new();
    for (name, tier_cfg) in &cfg.tiers {
        let is_local = tier_cfg.approval.trim() == "local";
        let tier_credential: Option<Arc<dyn CredentialProvider>> = if is_local {
            None
        } else {
            Some(Arc::clone(&credential))
        };
        tiers.insert(
            name.clone(),
            Arc::new(TierRuntime {
                name: name.clone(),
                purpose: tier_cfg.purpose.trim().to_string(),
                approval: Arc::clone(&approval),
                credential: tier_credential,
            }),
        );
    }
    Providers {
        tiers,
        approval_ui: None,
    }
}

/// Build all configured approval tiers and the shared approval UI.
pub fn build(cfg: &Config) -> AppResult<Providers> {
    validate_tiers(cfg)?;
    let approval_ui = build_approval_ui(cfg)?;
    let mut tiers = BTreeMap::new();
    for (name, tier_cfg) in &cfg.tiers {
        let purpose = tier_cfg.purpose.trim().to_string();
        let approval_name = tier_cfg.approval.trim();
        let (approval, credential): (
            Arc<dyn ApprovalProvider>,
            Option<Arc<dyn CredentialProvider>>,
        ) = match approval_name {
            "local" => {
                let Some(ui) = &approval_ui else {
                    return Err(AppError::Message(format!(
                        "tier {name:?} uses local approval and needs approval.listen"
                    )));
                };
                (
                    Arc::new(LocalApprovalProvider::new(Arc::clone(ui), name, &purpose)),
                    None,
                )
            }
            "openbao" => build_openbao_tier(&tier_cfg.settings)?,
            other => {
                return Err(AppError::Message(format!(
                    "tier {name:?} has unknown approval provider {other:?}"
                )));
            }
        };
        tiers.insert(
            name.clone(),
            Arc::new(TierRuntime {
                name: name.clone(),
                purpose,
                approval,
                credential,
            }),
        );
    }
    Ok(Providers { tiers, approval_ui })
}

type OpenBaoTier = (
    Arc<dyn ApprovalProvider>,
    Option<Arc<dyn CredentialProvider>>,
);

#[cfg(feature = "openbao")]
fn build_openbao_tier(settings: &BTreeMap<String, Value>) -> AppResult<OpenBaoTier> {
    let provider = Arc::new(proxyd_provider_openbao::OpenBaoProvider::from_settings(
        settings.get("openbao"),
    )?);
    let approval: Arc<dyn ApprovalProvider> = provider.clone();
    let credential: Arc<dyn CredentialProvider> = provider;
    Ok((approval, Some(credential)))
}

#[cfg(not(feature = "openbao"))]
fn build_openbao_tier(_settings: &BTreeMap<String, Value>) -> AppResult<OpenBaoTier> {
    Err(AppError::Message(
        "approval provider \"openbao\" is not available in this build".to_string(),
    ))
}
