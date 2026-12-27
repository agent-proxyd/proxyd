#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use proxyd_core::{Config, ExecutorConfig};

#[test]
fn config_parses_curl_executor() {
    let raw = r#"{
        "executors": {
            "weather": {
                "kind": "curl",
                "allowed_hosts": ["wttr.in"],
                "timeout_seconds": 15,
                "max_stdout_bytes": 16384,
                "max_stderr_bytes": 4096
            }
        }
    }"#;
    let cfg: Config = serde_json::from_str(raw).unwrap();
    let executor = cfg.executors.get("weather").unwrap();
    assert_eq!(executor.kind, "curl");
    assert_eq!(executor.allowed_hosts, ["wttr.in"]);
    assert_eq!(executor.effective_timeout_seconds(), 15);
    assert_eq!(executor.effective_max_stdout_bytes(), 16384);
    assert_eq!(executor.effective_max_stderr_bytes(), 4096);
}

#[test]
fn executor_defaults_are_bounded() {
    let executor = ExecutorConfig::default();
    assert_eq!(executor.effective_timeout_seconds(), 15);
    assert_eq!(executor.effective_max_stdout_bytes(), 16 * 1024);
    assert_eq!(executor.effective_max_stderr_bytes(), 4 * 1024);

    let overridden = ExecutorConfig {
        timeout_seconds: 30,
        max_stdout_bytes: 2048,
        max_stderr_bytes: 1024,
        ..ExecutorConfig::default()
    };
    assert_eq!(overridden.effective_timeout_seconds(), 30);
    assert_eq!(overridden.effective_max_stdout_bytes(), 2048);
    assert_eq!(overridden.effective_max_stderr_bytes(), 1024);
}

#[test]
fn config_parses_plain_http_executor_with_port() {
    let raw = r#"{
        "executors": {
            "prometheus": {
                "kind": "curl",
                "allowed_hosts": ["10.11.86.232:9090"],
                "allow_http": true,
                "timeout_seconds": 10,
                "max_stdout_bytes": 16384,
                "max_stderr_bytes": 4096
            }
        }
    }"#;
    let cfg: Config = serde_json::from_str(raw).unwrap();
    let executor = cfg.executors.get("prometheus").unwrap();
    assert_eq!(executor.allowed_hosts, ["10.11.86.232:9090"]);
    assert!(executor.allow_http);
    assert!(!ExecutorConfig::default().allow_http);
}

#[test]
fn config_parses_ssh_executor() {
    let raw = r#"{
        "executors": {
            "ssh": {
                "kind": "ssh",
                "allowed_hosts": ["10.26.15.3:2222"],
                "allowed_users": ["brentano"],
                "known_hosts_file": "/etc/proxyd-cmd/known_hosts",
                "credential_path": "secret/ssh/proxyd",
                "timeout_seconds": 30,
                "max_stdout_bytes": 16384,
                "max_stderr_bytes": 4096
            }
        }
    }"#;
    let cfg: Config = serde_json::from_str(raw).unwrap();
    let executor = cfg.executors.get("ssh").unwrap();
    assert_eq!(executor.kind, "ssh");
    assert_eq!(executor.allowed_hosts, ["10.26.15.3:2222"]);
    assert_eq!(executor.allowed_users, ["brentano"]);
    assert_eq!(executor.known_hosts_file, "/etc/proxyd-cmd/known_hosts");
    assert_eq!(executor.credential_path, "secret/ssh/proxyd");
}

#[test]
fn config_rejects_unknown_executor_field() {
    let raw = r#"{
        "executors": {
            "weather": {
                "kind": "curl",
                "allowed_hosts": ["wttr.in"],
                "extra": true
            }
        }
    }"#;
    assert!(serde_json::from_str::<Config>(raw).is_err());
}
