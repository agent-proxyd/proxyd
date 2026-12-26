use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::error::CoreError;

const MAX_SCOPE_BYTES: usize = 64;
const MAX_PATH_BYTES: usize = 256;
const MAX_CLAIM_VALUE_BYTES: usize = 512;
const MAX_CLAIMS: usize = 8;

/// A path root that proxyd never allows an agent to read.
pub const DENIED_PATH_ROOTS: [&str; 4] = ["auth", "sys", "identity", "cubbyhole"];

/// Check whether a scope name is plain and bounded.
pub fn is_valid_scope(scope: &str) -> bool {
    !scope.is_empty()
        && scope.len() <= MAX_SCOPE_BYTES
        && scope
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Validate a scope name.
pub fn validate_scope(scope: &str) -> Result<(), CoreError> {
    if is_valid_scope(scope) {
        Ok(())
    } else {
        Err(CoreError::InvalidScope)
    }
}

fn plain_path_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/')
}

/// Validate a plain OpenBao secret path.
pub fn validate_secret_path(path: &str) -> Result<(), CoreError> {
    if path.is_empty()
        || path.len() > MAX_PATH_BYTES
        || path.starts_with('/')
        || path.contains("..")
        || !path.bytes().all(plain_path_byte)
    {
        return Err(CoreError::InvalidPath);
    }
    Ok(())
}

/// Check whether a value is a valid Kubernetes label value.
pub fn is_valid_label_value(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    if !first.is_ascii_alphanumeric() || !last.is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// Validate one Kubernetes label value.
pub fn validate_label_value(value: &str) -> Result<(), CoreError> {
    if is_valid_label_value(value) {
        Ok(())
    } else {
        Err(CoreError::Validation(format!(
            "value {value:?} is not a valid Kubernetes label value"
        )))
    }
}

/// Check whether path equals prefix or is below prefix at a slash boundary.
pub fn path_under_prefix(path: &str, prefix: &str) -> bool {
    let prefix = prefix.trim_matches('/');
    if prefix.is_empty() || path.is_empty() {
        return false;
    }
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Check whether path is under a denied root.
pub fn path_denied(path: &str) -> bool {
    DENIED_PATH_ROOTS
        .iter()
        .any(|root| path_under_prefix(path, root))
}

/// Check whether an image reference pins a lowercase sha256 digest.
pub fn is_valid_pinned_image(image: &str) -> bool {
    let Some((repository, digest)) = image.rsplit_once("@sha256:") else {
        return false;
    };
    if repository.is_empty()
        || repository.contains('@')
        || repository
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return false;
    }
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validate one allowed read path prefix.
pub fn validate_allowed_read_path(path: &str) -> Result<(), CoreError> {
    let trimmed = path.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains("..")
        || !trimmed.bytes().all(plain_path_byte)
        || trimmed.len() > MAX_PATH_BYTES
    {
        return Err(CoreError::InvalidAllowedPath(path.to_string()));
    }
    let root = trimmed.trim_end_matches('/');
    if root.is_empty() {
        return Err(CoreError::InvalidAllowedPath(path.to_string()));
    }
    if path_denied(root) {
        return Err(CoreError::DeniedAllowedPath(path.to_string()));
    }
    Ok(())
}

/// Validate caller claims and add the approved path as the path claim.
pub fn validate_claims(
    raw: Option<&Map<String, Value>>,
    path: &str,
) -> Result<BTreeMap<String, String>, CoreError> {
    let mut claims = BTreeMap::new();
    if let Some(raw) = raw {
        if raw.len() > MAX_CLAIMS {
            return Err(CoreError::TooManyClaims);
        }
        for (key, value) in raw {
            if key == "path" {
                continue;
            }
            let Some(value) = value.as_str() else {
                return Err(CoreError::InvalidClaims);
            };
            if value.len() > MAX_CLAIM_VALUE_BYTES {
                return Err(CoreError::InvalidClaims);
            }
            claims.insert(key.clone(), value.to_string());
        }
    }
    if claims.len() >= MAX_CLAIMS {
        return Err(CoreError::TooManyClaims);
    }
    claims.insert("path".to_string(), path.to_string());
    Ok(claims)
}
