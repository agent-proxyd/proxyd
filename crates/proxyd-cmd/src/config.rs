use std::fs;
use std::net::IpAddr;
use std::path::Path;

use proxyd_core::{is_valid_scope, validate_allowed_read_path, validate_label_value, Config};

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

/// Validate the OpenBao URL. HTTPS needs a host. HTTP must be loopback IP.
pub fn validate_bao_addr(addr: &str) -> AppResult<()> {
    let Some((scheme, rest)) = addr.split_once("://") else {
        return Err(AppError::Message(format!(
            "bao_addr {addr:?} is not a valid URL"
        )));
    };
    if !matches!(scheme, "https" | "http") {
        return Err(AppError::Message(format!(
            "bao_addr {addr:?} is not a valid URL"
        )));
    }
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.chars().any(char::is_whitespace) || authority.contains('@')
    {
        return Err(AppError::Message(format!(
            "bao_addr {addr:?} is not a valid URL"
        )));
    }
    let host = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((host, _)) = after_bracket.split_once(']') else {
            return Err(AppError::Message(format!(
                "bao_addr {addr:?} is not a valid URL"
            )));
        };
        host
    } else {
        authority
            .rsplit_once(':')
            .map(|(host, _)| host)
            .unwrap_or(authority)
    };
    if host.is_empty() {
        return Err(AppError::Message(format!(
            "bao_addr {addr:?} is not a valid URL"
        )));
    }
    if scheme == "http" {
        let Ok(ip) = host.parse::<IpAddr>() else {
            return Err(AppError::Message(
                "bao_addr must use https, or http on loopback only".to_string(),
            ));
        };
        if !ip.is_loopback() {
            return Err(AppError::Message(
                "bao_addr must use https, or http on loopback only".to_string(),
            ));
        }
    }
    Ok(())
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
    for trusted in [&cfg.ca_cert_file, &cfg.tls_cert_file, &cfg.client_ca_file] {
        if !trusted.is_empty() {
            check_trusted_file(Path::new(trusted))?;
        }
    }
    if !cfg.tls_key_file.is_empty() {
        check_secret_file(Path::new(&cfg.tls_key_file))?;
    }
    Ok(cfg)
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
        for (scope, paths) in &agent.allowed_paths {
            if !is_valid_scope(scope) || !agent.allowed_scopes.iter().any(|item| item == scope) {
                return Err(AppError::Message(format!(
                    "agent {:?} allowed_paths names scope {:?} that is not in allowed_scopes",
                    agent.name, scope
                )));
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
