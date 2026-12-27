use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;

use proxyd_core::{
    is_valid_label_value, is_valid_scope, path_denied, path_under_prefix,
    validate_allowed_read_path, validate_label_value, validate_secret_path, ApprovalTierConfig,
    Config, ExecutorConfig, MAX_OUTPUT_BYTES_LIMIT, MAX_TIMEOUT_SECONDS,
};

use crate::error::{AppError, AppResult};

/// Default listener address.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:8471";

/// Check listener TLS settings and plain HTTP restrictions.
pub fn check_listener_tls(cfg: &Config) -> AppResult<()> {
    if cfg.tls_cert_file.is_empty() != cfg.tls_key_file.is_empty() {
        return Err(AppError::Message(
            "tls_cert_file and tls_key_file must be set together".to_string(),
        ));
    }
    if !cfg.client_ca_file.is_empty() && cfg.tls_cert_file.is_empty() {
        return Err(AppError::Message(
            "client_ca_file needs tls_cert_file and tls_key_file".to_string(),
        ));
    }
    if !cfg.tls_cert_file.is_empty() || cfg.allow_plain_http {
        return Ok(());
    }
    let host = listen_host(cfg.effective_listen());
    if host == "localhost"
        || host
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
    {
        return Ok(());
    }
    Err(AppError::Message(
        "plain HTTP on a non-loopback listener needs allow_plain_http true".to_string(),
    ))
}

fn listen_host(listen: &str) -> &str {
    if let Some(rest) = listen.strip_prefix('[') {
        if let Some((host, _)) = rest.split_once(']') {
            return host;
        }
    }
    listen
        .rsplit_once(':')
        .map(|(host, _)| host)
        .unwrap_or(listen)
}

/// Load and validate the config file and its secret file permissions.
pub fn load_config(path: &Path) -> AppResult<Config> {
    check_trusted_file(path)?;
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    check_trusted_dir(parent)?;
    let raw = fs::read(path)?;
    let cfg: Config = serde_json::from_slice(&raw)?;
    for agent in &cfg.agents {
        for secret_path in [&agent.enrollment_token_file, &agent.credential_file] {
            if !secret_path.is_empty() {
                check_secret_file(Path::new(secret_path))?;
            }
        }
    }
    for trusted in [&cfg.tls_cert_file, &cfg.client_ca_file] {
        if !trusted.is_empty() {
            check_trusted_file(Path::new(trusted))?;
        }
    }
    if !cfg.tls_key_file.is_empty() {
        check_secret_file(Path::new(&cfg.tls_key_file))?;
    }
    for token_file in [
        &cfg.approval.notification.ntfy.token_file,
        &cfg.approval.notification.webhook.token_file,
    ] {
        if !token_file.is_empty() {
            check_secret_file(Path::new(token_file))?;
        }
    }
    for executor in cfg.executors.values() {
        if executor.kind == "ssh" && !executor.known_hosts_file.is_empty() {
            check_trusted_file(Path::new(&executor.known_hosts_file))?;
        }
    }
    Ok(cfg)
}

const MAX_TIER_PURPOSE_BYTES: usize = 256;

/// Validate the named approval tiers and the agent tier selection.
pub(crate) fn validate_tiers(cfg: &Config) -> AppResult<()> {
    if cfg.tiers.is_empty() {
        return Err(AppError::Message(
            "config needs at least one approval tier".to_string(),
        ));
    }
    for (name, tier) in &cfg.tiers {
        if !is_valid_label_value(name) {
            return Err(AppError::Message(format!(
                "tier name {name:?} is not a valid label value"
            )));
        }
        validate_tier_purpose(name, tier)?;
        validate_tier_pairing(name, tier)?;
    }
    if cfg.default_tier != cfg.default_tier.trim() {
        return Err(AppError::Message(
            "default_tier must not have leading or trailing whitespace".to_string(),
        ));
    }
    let default_tier = cfg.effective_default_tier();
    if !cfg.tiers.contains_key(default_tier) {
        return Err(AppError::Message(format!(
            "default_tier {default_tier:?} is not a configured tier"
        )));
    }
    for agent in &cfg.agents {
        let raw = agent.approval_tier.as_str();
        if raw.is_empty() {
            continue;
        }
        if raw != raw.trim() || !cfg.tiers.contains_key(raw) {
            return Err(AppError::Message(format!(
                "agent {:?} approval_tier {raw:?} is not a configured tier",
                agent.name
            )));
        }
    }
    Ok(())
}

fn validate_tier_purpose(name: &str, tier: &ApprovalTierConfig) -> AppResult<()> {
    let purpose = tier.purpose.trim();
    if purpose.is_empty() {
        return Err(AppError::Message(format!("tier {name:?} needs a purpose")));
    }
    if purpose.len() > MAX_TIER_PURPOSE_BYTES || purpose.chars().any(char::is_control) {
        return Err(AppError::Message(format!(
            "tier {name:?} purpose is too long or has control characters"
        )));
    }
    Ok(())
}

fn validate_tier_pairing(name: &str, tier: &ApprovalTierConfig) -> AppResult<()> {
    let approval = tier.approval.trim();
    let credential = tier.credential.trim();
    if approval.is_empty() {
        return Err(AppError::Message(format!(
            "tier {name:?} needs an approval provider"
        )));
    }
    match approval {
        "local" => {
            if !credential.is_empty() {
                return Err(AppError::Message(format!(
                    "tier {name:?} uses local approval and must not have a credential provider"
                )));
            }
            if !tier.settings.is_empty() {
                return Err(AppError::Message(format!(
                    "tier {name:?} uses local approval and must not have provider settings"
                )));
            }
        }
        "openbao" => {
            if credential != "openbao" {
                return Err(AppError::Message(format!(
                    "tier {name:?} uses openbao approval and needs the openbao credential provider"
                )));
            }
            for key in tier.settings.keys() {
                if key != "openbao" {
                    return Err(AppError::Message(format!(
                        "tier {name:?} has settings for unknown provider {key:?}"
                    )));
                }
            }
        }
        other => {
            return Err(AppError::Message(format!(
                "tier {name:?} has unknown approval provider {other:?}"
            )));
        }
    }
    Ok(())
}

/// Validate the approval listener and notifier settings.
pub(crate) fn validate_approval(cfg: &Config) -> AppResult<()> {
    use proxyd_core::ApprovalConfig;
    let approval: &ApprovalConfig = &cfg.approval;
    let uses_local = cfg
        .tiers
        .values()
        .any(|tier| tier.approval.trim() == "local");
    let notify = &approval.notification;
    if approval.listen.is_empty() {
        if uses_local {
            return Err(AppError::Message(
                "local approval tiers need approval.listen".to_string(),
            ));
        }
        if !notify.primary.is_empty() {
            return Err(AppError::Message(
                "approval notifications need approval.listen".to_string(),
            ));
        }
        return Ok(());
    }
    if approval.timeout_seconds > 3600 {
        return Err(AppError::Message(
            "approval.timeout_seconds is too large".to_string(),
        ));
    }
    // TODO(proxyd-approval-tls): Add approval listener TLS configuration.
    // Plain HTTP is allowed for now, with allow_plain_http on non-loopback binds.
    if !cfg.allow_plain_http && !is_loopback_listen(&approval.listen) {
        return Err(AppError::Message(
            "plain HTTP approval listener on a non-loopback address needs allow_plain_http true"
                .to_string(),
        ));
    }
    if !approval.public_url.is_empty() {
        validate_public_url(&approval.public_url)?;
    }
    let primary = notify.primary.as_str();
    let fallback = notify.fallback.as_str();
    for (role, name) in [("primary", primary), ("fallback", fallback)] {
        if !matches!(name, "" | "ntfy" | "webhook") {
            return Err(AppError::Message(format!(
                "approval {role} notifier {name:?} is unknown"
            )));
        }
    }
    if primary.is_empty() && !fallback.is_empty() {
        return Err(AppError::Message(
            "approval fallback notifier needs a primary notifier".to_string(),
        ));
    }
    if !fallback.is_empty() && fallback == primary {
        return Err(AppError::Message(
            "approval primary and fallback notifiers must differ".to_string(),
        ));
    }
    if !primary.is_empty() && approval.public_url.is_empty() {
        return Err(AppError::Message(
            "approval notifications need approval.public_url".to_string(),
        ));
    }
    let uses_ntfy = primary == "ntfy" || fallback == "ntfy";
    if uses_ntfy {
        validate_notifier_url(&notify.ntfy.url, "ntfy.url")?;
        if notify.ntfy.topic.is_empty()
            || !notify
                .ntfy
                .topic
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(AppError::Message(
                "ntfy.topic must contain only letters, digits, hyphen, or underscore".to_string(),
            ));
        }
        if notify.ntfy.priority != 0 && !(1..=5).contains(&notify.ntfy.priority) {
            return Err(AppError::Message(
                "ntfy.priority must be from 1 to 5".to_string(),
            ));
        }
    }
    let uses_webhook = primary == "webhook" || fallback == "webhook";
    if uses_webhook {
        validate_notifier_url(&notify.webhook.url, "webhook.url")?;
    }
    Ok(())
}

fn is_loopback_listen(listen: &str) -> bool {
    let host = listen_host(listen);
    host == "localhost"
        || host
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

fn validate_public_url(url: &str) -> AppResult<()> {
    let url = url.trim();
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err(AppError::Message(
            "approval.public_url must start with http:// or https://".to_string(),
        ));
    };
    if !matches!(scheme, "http" | "https") {
        return Err(AppError::Message(
            "approval.public_url must use http or https".to_string(),
        ));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.chars().any(char::is_whitespace)
    {
        return Err(AppError::Message(
            "approval.public_url needs a plain authority".to_string(),
        ));
    }
    if scheme == "http" && !is_loopback_hostport(authority) {
        return Err(AppError::Message(
            "approval.public_url must use https, or http on loopback only".to_string(),
        ));
    }
    Ok(())
}

fn validate_notifier_url(url: &str, field: &str) -> AppResult<()> {
    let url = url.trim();
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err(AppError::Message(format!(
            "{field} must start with http:// or https://"
        )));
    };
    if !matches!(scheme, "http" | "https") {
        return Err(AppError::Message(format!("{field} must use http or https")));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.chars().any(char::is_whitespace)
    {
        return Err(AppError::Message(format!(
            "{field} needs a plain authority"
        )));
    }
    if scheme == "http" && !is_loopback_hostport(authority) {
        return Err(AppError::Message(format!(
            "{field} must use https, or http on loopback only"
        )));
    }
    Ok(())
}

fn is_loopback_hostport(authority: &str) -> bool {
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split_once(']').map(|(host, _)| host).unwrap_or("")
    } else {
        authority
            .rsplit_once(':')
            .map(|(host, _)| host)
            .unwrap_or(authority)
    };
    host == "localhost"
        || host
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

/// Validate the executors section of a config.
pub(crate) fn validate_executors(executors: &BTreeMap<String, ExecutorConfig>) -> AppResult<()> {
    for (scope, executor) in executors {
        if !is_valid_scope(scope) {
            return Err(AppError::Message(format!(
                "executor scope {scope:?} is not a valid scope"
            )));
        }
        if !matches!(executor.kind.as_str(), "curl" | "ssh") {
            return Err(AppError::Message(format!(
                "executor scope {scope:?} has unknown kind {:?}",
                executor.kind
            )));
        }
        if executor.allowed_hosts.is_empty() {
            return Err(AppError::Message(format!(
                "executor scope {scope:?} needs at least one allowed host"
            )));
        }
        for host in &executor.allowed_hosts {
            if !valid_executor_host(host) {
                return Err(AppError::Message(format!(
                    "executor scope {scope:?} has invalid allowed host {host:?}"
                )));
            }
        }
        match executor.kind.as_str() {
            "curl" => {
                if !executor.allowed_users.is_empty()
                    || !executor.known_hosts_file.is_empty()
                    || !executor.credential_path.is_empty()
                {
                    return Err(AppError::Message(format!(
                        "curl executor scope {scope:?} must not set ssh options"
                    )));
                }
            }
            "ssh" => {
                if executor.allow_http {
                    return Err(AppError::Message(format!(
                        "ssh executor scope {scope:?} does not support allow_http"
                    )));
                }
                if executor.allowed_users.is_empty() {
                    return Err(AppError::Message(format!(
                        "ssh executor scope {scope:?} needs at least one allowed user"
                    )));
                }
                for user in &executor.allowed_users {
                    if !valid_ssh_user(user) {
                        return Err(AppError::Message(format!(
                            "ssh executor scope {scope:?} has invalid allowed user {user:?}"
                        )));
                    }
                }
                if executor.known_hosts_file.is_empty()
                    || executor.known_hosts_file.len() > 512
                    || !Path::new(&executor.known_hosts_file).is_absolute()
                    || executor
                        .known_hosts_file
                        .chars()
                        .any(|ch| ch.is_control() || ch.is_whitespace())
                {
                    return Err(AppError::Message(format!(
                        "ssh executor scope {scope:?} needs an absolute known_hosts_file"
                    )));
                }
                if executor.credential_path.is_empty()
                    || validate_secret_path(&executor.credential_path).is_err()
                    || path_denied(&executor.credential_path)
                {
                    return Err(AppError::Message(format!(
                        "ssh executor scope {scope:?} has an invalid credential_path"
                    )));
                }
            }
            _ => {}
        }
        if executor.timeout_seconds > MAX_TIMEOUT_SECONDS as i64 {
            return Err(AppError::Message(format!(
                "executor scope {scope:?} timeout_seconds is too large"
            )));
        }
        if executor.max_stdout_bytes > MAX_OUTPUT_BYTES_LIMIT as i64
            || executor.max_stderr_bytes > MAX_OUTPUT_BYTES_LIMIT as i64
        {
            return Err(AppError::Message(format!(
                "executor scope {scope:?} output limit is too large"
            )));
        }
    }
    Ok(())
}

fn valid_ssh_user(user: &str) -> bool {
    let mut bytes = user.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    user.len() <= 32
        && (first.is_ascii_alphanumeric() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn valid_executor_host(host: &str) -> bool {
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    if let Some(port) = port {
        if port.is_empty() || port.len() > 5 || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return false;
        }
        let Ok(number) = port.parse::<u16>() else {
            return false;
        };
        if number == 0 {
            return false;
        }
    }
    !name.is_empty()
        && name.len() <= 253
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.contains("..")
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'.')
        })
}

/// Validate the agents section of a config.
pub fn validate_agents(cfg: &Config) -> AppResult<()> {
    if cfg.agents.is_empty() {
        return Err(AppError::Message(
            "config needs at least one agent".to_string(),
        ));
    }
    for agent in &cfg.agents {
        if agent.name.is_empty() || agent.enrollment_token_file.is_empty() {
            return Err(AppError::Message(
                "each agent needs name and enrollment_token_file".to_string(),
            ));
        }
        validate_label_value(&agent.name).map_err(|_| {
            AppError::Message(format!(
                "agent name {:?} is not a valid Kubernetes label value",
                agent.name
            ))
        })?;
        let has_bearer = !agent.credential_sha256.is_empty() || !agent.credential_file.is_empty();
        let has_cert = !agent.client_cert_sha256.is_empty();
        if has_bearer == has_cert {
            return Err(AppError::Message(format!(
                "agent {:?} needs either a bearer credential or client_cert_sha256",
                agent.name
            )));
        }
        if has_cert {
            if agent.client_cert_sha256.len() != 64
                || !agent
                    .client_cert_sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(AppError::Message(format!(
                    "agent {:?} client_cert_sha256 is not hex SHA-256",
                    agent.name
                )));
            }
            if cfg.client_ca_file.is_empty() {
                return Err(AppError::Message(format!(
                    "agent {:?} client_cert_sha256 needs client_ca_file",
                    agent.name
                )));
            }
        }
        for (scope, paths) in &agent.allowed_paths {
            if !is_valid_scope(scope) || !agent.allowed_scopes.iter().any(|item| item == scope) {
                return Err(AppError::Message(format!(
                    "agent {:?} allowed_paths names scope {:?} that is not in allowed_scopes",
                    agent.name, scope
                )));
            }
            if let Some(executor) = cfg.executors.get(scope) {
                if !executor.credential_path.is_empty()
                    && paths
                        .iter()
                        .any(|prefix| path_under_prefix(&executor.credential_path, prefix))
                {
                    return Err(AppError::Message(format!(
                        "agent {:?} allowed_paths scope {:?} must not cover executor credential_path",
                        agent.name, scope
                    )));
                }
            }
            for prefix in paths {
                validate_allowed_read_path(prefix).map_err(|err| {
                    AppError::Message(format!("agent {:?} allowed_paths: {err}", agent.name))
                })?;
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn current_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

#[cfg(unix)]
fn current_gid() -> u32 {
    rustix::process::getegid().as_raw()
}

/// Refuse a file that another user can change. The owner must be root or this user.
pub fn check_trusted_file(path: &Path) -> AppResult<()> {
    let info = fs::metadata(path)?;
    if !info.is_file() {
        return Err(AppError::Message(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if info.uid() != 0 && info.uid() != current_uid() {
            return Err(AppError::Message(format!(
                "{} is owned by another user",
                path.display()
            )));
        }
        if info.mode() & 0o022 != 0 {
            return Err(AppError::Message(format!(
                "{} is group or world writable",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Refuse a secret file that another user can read.
pub fn check_secret_file(path: &Path) -> AppResult<()> {
    let info = fs::metadata(path)?;
    if !info.is_file() {
        return Err(AppError::Message(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if info.uid() != 0 && info.uid() != current_uid() {
            return Err(AppError::Message(format!(
                "{} is owned by another user",
                path.display()
            )));
        }
        let perm = info.mode() & 0o777;
        if perm & 0o007 != 0 {
            return Err(AppError::Message(format!(
                "{} is world accessible",
                path.display()
            )));
        }
        if perm & 0o070 != 0 && info.gid() != current_gid() {
            return Err(AppError::Message(format!(
                "{} is accessible to another group",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Refuse a directory that another user can change.
pub fn check_trusted_dir(path: &Path) -> AppResult<()> {
    let info = fs::metadata(path)?;
    if !info.is_dir() {
        return Err(AppError::Message(format!(
            "{} is not a directory",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if info.uid() != 0 && info.uid() != current_uid() {
            return Err(AppError::Message(format!(
                "{} is owned by another user",
                path.display()
            )));
        }
        if info.mode() & 0o022 != 0 {
            return Err(AppError::Message(format!(
                "{} is group or world writable",
                path.display()
            )));
        }
    }
    Ok(())
}
