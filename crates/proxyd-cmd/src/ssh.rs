//! SSH executor request validation and argument construction.

use std::collections::BTreeMap;

use proxyd_core::{ExecutorConfig, TargetCredential};
use serde_json::Value;

const MAX_SSH_COMMAND_BYTES: usize = 4096;
const MAX_SSH_PRIVATE_KEY_BYTES: usize = 64 * 1024;

/// Validated SSH target from approved claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SshTarget {
    /// Target host name or address.
    pub(crate) host: String,
    /// Target SSH port.
    pub(crate) port: u16,
    /// Target SSH user.
    pub(crate) user: String,
    /// Remote command string.
    pub(crate) command: String,
}

/// Validate SSH claims against executor config.
pub(crate) fn validate_ssh_request(
    config: &ExecutorConfig,
    claims: &BTreeMap<String, String>,
) -> Result<SshTarget, &'static str> {
    let host = claims.get("host").map(String::as_str).unwrap_or("");
    let user = claims.get("user").map(String::as_str).unwrap_or("");
    let command = claims.get("command").map(String::as_str).unwrap_or("");
    if host.is_empty()
        || host.len() > 259
        || host.bytes().any(|byte| {
            byte.is_ascii_control() || matches!(byte, b' ' | b'\\' | b'/' | b'?' | b'#')
        })
        || host.contains('@')
        || host.contains('[')
        || host.contains(']')
    {
        return Err("ssh request is not allowed");
    }
    let host_lower = host.to_ascii_lowercase();
    let Some(allowed) = config
        .allowed_hosts
        .iter()
        .find(|allowed| allowed.eq_ignore_ascii_case(&host_lower))
    else {
        return Err("ssh request is not allowed");
    };
    let (target_host, port) = match allowed.rsplit_once(':') {
        Some((name, port_text)) => {
            let port = port_text
                .parse::<u16>()
                .map_err(|_| "ssh request is not allowed")?;
            (name, port)
        }
        None => (allowed.as_str(), 22),
    };
    if target_host.is_empty() || port == 0 {
        return Err("ssh request is not allowed");
    }
    if !config.allowed_users.iter().any(|allowed| allowed == user) {
        return Err("ssh request is not allowed");
    }
    if command.is_empty() || command.len() > MAX_SSH_COMMAND_BYTES || command.contains('\0') {
        return Err("ssh request is not allowed");
    }
    Ok(SshTarget {
        host: target_host.to_string(),
        port,
        user: user.to_string(),
        command: command.to_string(),
    })
}

/// Build fixed non-interactive SSH arguments for one validated target.
pub(crate) fn ssh_argv(
    config: &ExecutorConfig,
    target: &SshTarget,
    identity_file: &str,
) -> Vec<String> {
    let connect_timeout = config.effective_timeout_seconds().min(5);
    vec![
        "ssh".to_string(),
        "-F".to_string(),
        "/dev/null".to_string(),
        "-T".to_string(),
        "-x".to_string(),
        "-a".to_string(),
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "ClearAllForwardings=yes".to_string(),
        "-o".to_string(),
        "ForwardAgent=no".to_string(),
        "-o".to_string(),
        "ForwardX11=no".to_string(),
        "-o".to_string(),
        "PermitLocalCommand=no".to_string(),
        "-o".to_string(),
        "StrictHostKeyChecking=yes".to_string(),
        "-o".to_string(),
        format!("UserKnownHostsFile={}", config.known_hosts_file),
        "-o".to_string(),
        "GlobalKnownHostsFile=/dev/null".to_string(),
        "-o".to_string(),
        "IdentitiesOnly=yes".to_string(),
        "-o".to_string(),
        "IdentityAgent=none".to_string(),
        "-o".to_string(),
        "PreferredAuthentications=publickey".to_string(),
        "-o".to_string(),
        "PasswordAuthentication=no".to_string(),
        "-o".to_string(),
        "KbdInteractiveAuthentication=no".to_string(),
        "-o".to_string(),
        "NumberOfPasswordPrompts=0".to_string(),
        "-o".to_string(),
        "ControlMaster=no".to_string(),
        "-o".to_string(),
        "ControlPath=none".to_string(),
        "-o".to_string(),
        "ProxyCommand=none".to_string(),
        "-o".to_string(),
        "ProxyJump=none".to_string(),
        "-o".to_string(),
        format!("ConnectTimeout={connect_timeout}"),
        "-p".to_string(),
        target.port.to_string(),
        "-l".to_string(),
        target.user.clone(),
        "-i".to_string(),
        identity_file.to_string(),
        "--".to_string(),
        target.host.clone(),
        target.command.clone(),
    ]
}

/// Extract an SSH private key from a provider credential value.
pub(crate) fn ssh_private_key(credential: &TargetCredential) -> Option<String> {
    let value = credential.expose();
    let key = value
        .pointer("/data/private_key")
        .and_then(Value::as_str)
        .or_else(|| value.get("private_key").and_then(Value::as_str))?;
    if key.is_empty() || key.len() > MAX_SSH_PRIVATE_KEY_BYTES || key.contains('\0') {
        return None;
    }
    Some(key.to_string())
}
