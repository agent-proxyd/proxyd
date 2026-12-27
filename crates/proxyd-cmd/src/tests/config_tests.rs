use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use proxyd_core::{AgentConfig, Config};

use crate::audit::AuditSink;
use crate::config::load_config;
use crate::server::Server;

use super::support::{hash_hex, openbao_tiers, MemoryAudit};

fn json_str(value: &str) -> String {
    serde_json::to_string(value).unwrap()
}

fn write_perm_config(dir: &Path, extra: &str, token_path: &str) -> PathBuf {
    let raw = format!(
        r#"{{"default_tier":"remote","tiers":{{"remote":{{"purpose":"External policy approval","approval":"openbao","credential":"openbao","settings":{{"openbao":{{"bao_addr":"https://bao.mesh.example:8200"}}}}}}}},"agents":[{{"name":"bot-a","credential_sha256":{},"enrollment_token_file":{},"approval_tier":"remote"}}]{} }}"#,
        json_str(&"ab".repeat(32)),
        json_str(token_path),
        extra
    );
    let path = dir.join("config.json");
    fs::write(&path, raw).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    path
}

fn audit_sink() -> Arc<dyn AuditSink> {
    Arc::new(MemoryAudit::default())
}

fn proxy_cfg(listen: &str) -> Config {
    Config {
        listen: listen.to_string(),
        metrics_listen: String::new(),
        tiers: openbao_tiers("https://bao.mesh.example:8200"),
        default_tier: "remote".to_string(),
        agents: vec![AgentConfig {
            name: "bot-a".to_string(),
            credential_sha256: hash_hex("cred-a"),
            enrollment_token_file: "/tmp/a.token".to_string(),
            allowed_scopes: vec!["read".to_string()],
            ..AgentConfig::default()
        }],
        ..Config::default()
    }
}

#[test]
fn load_config_checks_config_trust_for_non_root() {
    if rustix::process::geteuid().as_raw() == 0 {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let tok = dir.path().join("token");
    fs::write(&tok, "secret").unwrap();
    fs::set_permissions(&tok, fs::Permissions::from_mode(0o600)).unwrap();
    let token_text = tok.to_string_lossy().into_owned();

    let path = write_perm_config(dir.path(), "", &token_text);
    assert!(load_config(&path).is_ok());

    fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
    assert!(load_config(&path).is_err());

    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let loose = dir.path().join("loose");
    fs::create_dir(&loose).unwrap();
    fs::set_permissions(&loose, fs::Permissions::from_mode(0o777)).unwrap();
    let path = write_perm_config(&loose, "", &token_text);
    assert!(load_config(&path).is_err());
}

#[test]
fn config_refuses_world_readable_secret_file() {
    let dir = tempfile::tempdir().unwrap();
    let tok = dir.path().join("token");
    fs::write(&tok, "secret").unwrap();
    fs::set_permissions(&tok, fs::Permissions::from_mode(0o644)).unwrap();
    let token_text = tok.to_string_lossy().into_owned();
    let path = write_perm_config(dir.path(), "", &token_text);
    assert!(load_config(&path).is_err());
    fs::set_permissions(&tok, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(load_config(&path).is_ok());
}

#[test]
fn config_refuses_world_readable_tls_key() {
    let dir = tempfile::tempdir().unwrap();
    let tok = dir.path().join("token");
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    for (path, mode) in [(&tok, 0o600), (&cert, 0o644), (&key, 0o644)] {
        fs::write(path, "x").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }
    let extra = format!(
        r#","tls_cert_file":{},"tls_key_file":{}"#,
        json_str(&cert.to_string_lossy()),
        json_str(&key.to_string_lossy())
    );
    let token_text = tok.to_string_lossy().into_owned();
    let path = write_perm_config(dir.path(), &extra, &token_text);
    assert!(load_config(&path).is_err());
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(load_config(&path).is_ok());
}

type ConfigCase = (&'static str, fn(&mut Config));

#[test]
fn proxy_refuses_partial_tls() {
    let bad: Vec<ConfigCase> = vec![
        ("cert only", |cfg| {
            cfg.tls_cert_file = "cert.pem".to_string()
        }),
        ("key only", |cfg| cfg.tls_key_file = "key.pem".to_string()),
        ("client ca only", |cfg| {
            cfg.client_ca_file = "ca.pem".to_string()
        }),
        ("plain all", |cfg| cfg.listen = "0.0.0.0:8471".to_string()),
        ("plain v6", |cfg| cfg.listen = "[::]:8471".to_string()),
    ];
    for (name, mutate) in bad {
        let mut cfg = proxy_cfg("127.0.0.1:8471");
        mutate(&mut cfg);
        assert!(Server::new(cfg, audit_sink()).is_err(), "{name} accepted");
    }

    let good: Vec<ConfigCase> = vec![
        ("loopback", |_| {}),
        ("explicit plain", |cfg| {
            cfg.listen = "0.0.0.0:8471".to_string();
            cfg.allow_plain_http = true;
        }),
        ("tls any address", |cfg| {
            cfg.listen = "0.0.0.0:8471".to_string();
            cfg.tls_cert_file = "cert.pem".to_string();
            cfg.tls_key_file = "key.pem".to_string();
        }),
        ("mtls", |cfg| {
            cfg.listen = "0.0.0.0:8471".to_string();
            cfg.tls_cert_file = "cert.pem".to_string();
            cfg.tls_key_file = "key.pem".to_string();
            cfg.client_ca_file = "ca.pem".to_string();
        }),
    ];
    for (name, mutate) in good {
        let mut cfg = proxy_cfg("127.0.0.1:8471");
        mutate(&mut cfg);
        assert!(Server::new(cfg, audit_sink()).is_ok(), "{name} refused");
    }
}

#[test]
fn new_server_rejects_invalid_agent_label_name() {
    let mut cfg = proxy_cfg("127.0.0.1:8471");
    cfg.agents[0].name = "bad/name".to_string();
    assert!(Server::new(cfg, audit_sink()).is_err());
}

#[test]
fn duplicate_credentials_rejected() {
    let cfg = Config {
        tiers: openbao_tiers("https://bao.mesh.example:8200"),
        default_tier: "remote".to_string(),
        agents: vec![
            AgentConfig {
                name: "bot-a".to_string(),
                credential_sha256: hash_hex("same"),
                enrollment_token_file: "/tmp/a.token".to_string(),
                ..AgentConfig::default()
            },
            AgentConfig {
                name: "bot-b".to_string(),
                credential_sha256: hash_hex("same"),
                enrollment_token_file: "/tmp/b.token".to_string(),
                ..AgentConfig::default()
            },
        ],
        ..Config::default()
    };
    assert!(Server::new(cfg, audit_sink()).is_err());
}

#[test]
fn new_server_rejects_bad_allowed_paths() {
    let build = |paths: BTreeMap<String, Vec<String>>| Config {
        tiers: openbao_tiers("http://127.0.0.1:1"),
        default_tier: "remote".to_string(),
        agents: vec![AgentConfig {
            name: "bot-a".to_string(),
            credential_sha256: hash_hex("cred-a"),
            enrollment_token_file: "/tmp/a.token".to_string(),
            allowed_scopes: vec!["read".to_string()],
            allowed_paths: paths,
            ..AgentConfig::default()
        }],
        ..Config::default()
    };
    let bad: Vec<BTreeMap<String, Vec<String>>> = vec![
        BTreeMap::from([("read".to_string(), vec!["auth/token".to_string()])]),
        BTreeMap::from([("read".to_string(), vec!["sys/mounts".to_string()])]),
        BTreeMap::from([("read".to_string(), vec!["identity/entity/id/1".to_string()])]),
        BTreeMap::from([("read".to_string(), vec!["cubbyhole/app".to_string()])]),
        BTreeMap::from([("read".to_string(), vec!["/secret/data/app".to_string()])]),
        BTreeMap::from([("read".to_string(), vec!["secret/data/../x".to_string()])]),
        BTreeMap::from([(
            "read".to_string(),
            vec![
                "secret/data/app".to_string(),
                "auth/token/lookup-self".to_string(),
            ],
        )]),
        BTreeMap::from([("other".to_string(), vec!["secret/data/app".to_string()])]),
    ];
    for paths in bad {
        assert!(Server::new(build(paths), audit_sink()).is_err());
    }
    let good = BTreeMap::from([("read".to_string(), vec!["secret/data/app".to_string()])]);
    assert!(Server::new(build(good), audit_sink()).is_ok());
}
