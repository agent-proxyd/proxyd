use serde_json::{json, Value};

use crate::config::{Config, MinionType};
use crate::error::CoreError;
use crate::validation::{is_valid_pinned_image, validate_label_value};

/// Known minion types.
pub const KNOWN_MINION_TYPES: [&str; 5] = ["ssh", "kubectl", "git", "kv-read", "priv-command"];

impl Config {
    /// Resolve one scope to its one minion type.
    pub fn minion_for_scope(&self, scope: &str) -> Result<(String, MinionType), CoreError> {
        validate_label_value(scope)?;
        let Some(kind) = self.minions.scope_types.get(scope) else {
            return Err(CoreError::Validation(format!(
                "scope {scope:?} has no minion type"
            )));
        };
        if !KNOWN_MINION_TYPES.contains(&kind.as_str()) {
            return Err(CoreError::Validation(format!(
                "unknown minion type {kind:?}"
            )));
        }
        let Some(minion_type) = self.minions.catalog.get(kind) else {
            return Err(CoreError::Validation(format!(
                "minion type {kind:?} is not in the catalog"
            )));
        };
        if !is_valid_pinned_image(&minion_type.image) {
            return Err(CoreError::Validation(
                "minion image must pin a full sha256 digest".to_string(),
            ));
        }
        Ok((kind.clone(), minion_type.clone()))
    }
}

/// One minion Job request. It contains no token value.
#[derive(Debug, Clone)]
pub struct MinionRequest {
    /// Agent name.
    pub agent: String,
    /// Approval handle.
    pub handle: String,
    /// Approval scope.
    pub scope: String,
    /// Minion type.
    pub kind: String,
    /// Digest-pinned image.
    pub image: String,
    /// Short-lived secret name.
    pub secret_name: String,
    /// Kubernetes namespace.
    pub namespace: String,
    /// Max wall-clock seconds.
    pub deadline_seconds: i64,
    /// CPU limit.
    pub cpu_limit: String,
    /// Memory limit.
    pub memory_limit: String,
}

/// Build one minion Job manifest. The token stays in a short-lived secret.
pub fn minion_job_spec(request: &MinionRequest) -> Result<Value, CoreError> {
    for (field, value) in [
        ("agent", request.agent.as_str()),
        ("handle", request.handle.as_str()),
        ("scope", request.scope.as_str()),
        ("minion type", request.kind.as_str()),
    ] {
        validate_label_value(value).map_err(|err| {
            CoreError::Validation(format!("minion {field} label is invalid: {err}"))
        })?;
    }
    let deadline = if request.deadline_seconds <= 0 || request.deadline_seconds > 600 {
        120
    } else {
        request.deadline_seconds
    };
    let cpu = if request.cpu_limit.is_empty() {
        "250m"
    } else {
        request.cpu_limit.as_str()
    };
    let memory = if request.memory_limit.is_empty() {
        "128Mi"
    } else {
        request.memory_limit.as_str()
    };
    let labels = json!({
        "app": "proxyd-minion",
        "proxyd-agent": request.agent,
        "proxyd-handle": request.handle,
        "proxyd-scope": request.scope,
        "proxyd-minion-type": request.kind,
    });
    Ok(json!({
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": format!("proxyd-minion-{}", request.handle),
            "namespace": request.namespace,
            "labels": labels,
        },
        "spec": {
            "activeDeadlineSeconds": deadline,
            "ttlSecondsAfterFinished": 60,
            "backoffLimit": 0,
            "template": {
                "metadata": { "labels": labels },
                "spec": {
                    "restartPolicy": "Never",
                    "automountServiceAccountToken": false,
                    "securityContext": {
                        "runAsNonRoot": true,
                        "runAsUser": 65534,
                        "fsGroup": 65534,
                        "seccompProfile": { "type": "RuntimeDefault" },
                    },
                    "containers": [{
                        "name": "minion",
                        "image": request.image,
                        "resources": {
                            "requests": { "cpu": "50m", "memory": "64Mi" },
                            "limits": { "cpu": cpu, "memory": memory },
                        },
                        "securityContext": {
                            "allowPrivilegeEscalation": false,
                            "readOnlyRootFilesystem": true,
                            "capabilities": { "drop": ["ALL"] },
                        },
                        "volumeMounts": [{
                            "name": "token",
                            "mountPath": "/run/secrets/minion",
                            "readOnly": true,
                        }],
                    }],
                    "volumes": [{
                        "name": "token",
                        "secret": {
                            "secretName": request.secret_name,
                            "defaultMode": 0o440,
                        },
                    }],
                },
            },
        },
    }))
}
