use std::fs;
use std::path::Path;

use proxyd_core::{minion_job_spec, Config, MinionConfig, MinionRequest, MinionType};

use crate::config::DEFAULT_LISTEN;
use crate::serve::timeout_constants;

fn test_catalog() -> MinionConfig {
    let mut catalog = std::collections::BTreeMap::new();
    catalog.insert(
        "kv-read".to_string(),
        MinionType {
            image: format!(
                "registry.example.invalid/minion-kv@sha256:{}",
                "a".repeat(64)
            ),
            deadline_seconds: 60,
            cpu_limit: "100m".to_string(),
            memory_limit: "64Mi".to_string(),
        },
    );
    catalog.insert(
        "ssh".to_string(),
        MinionType {
            image: format!(
                "registry.example.invalid/minion-ssh@sha256:{}",
                "b".repeat(64)
            ),
            deadline_seconds: 300,
            cpu_limit: "250m".to_string(),
            memory_limit: "128Mi".to_string(),
        },
    );
    MinionConfig {
        namespace: "agents".to_string(),
        catalog,
        scope_types: std::collections::BTreeMap::from([
            ("read".to_string(), "kv-read".to_string()),
            ("ssh-prod".to_string(), "ssh".to_string()),
        ]),
    }
}

#[test]
fn scope_maps_to_exactly_one_minion_type() {
    let mut cfg = Config {
        minions: test_catalog(),
        ..Config::default()
    };
    let (kind, minion) = cfg.minion_for_scope("read").unwrap();
    assert_eq!(kind, "kv-read");
    assert!(minion.image.contains("minion-kv@sha256:"));
    assert!(cfg.minion_for_scope("deploy").is_err());
    cfg.minions
        .scope_types
        .insert("bad".to_string(), "shell".to_string());
    assert!(cfg.minion_for_scope("bad").is_err());
    cfg.minions.catalog.insert(
        "kv-read".to_string(),
        MinionType {
            image: "minion-kv:latest".to_string(),
            ..MinionType::default()
        },
    );
    assert!(cfg.minion_for_scope("read").is_err());
}

#[test]
fn invalid_scope_label_rejected() {
    let mut cfg = Config {
        minions: test_catalog(),
        ..Config::default()
    };
    cfg.minions
        .scope_types
        .insert(".bad".to_string(), "kv-read".to_string());
    assert!(cfg.minion_for_scope(".bad").is_err());
    let long = "a".repeat(64);
    cfg.minions
        .scope_types
        .insert(long.clone(), "kv-read".to_string());
    assert!(cfg.minion_for_scope(&long).is_err());
}

#[test]
fn malformed_image_digest_rejected() {
    let mut cfg = Config {
        minions: test_catalog(),
        ..Config::default()
    };
    for bad in [
        "image@sha256:".to_string(),
        "image@sha256:abc".to_string(),
        "image:latest@sha256:abc".to_string(),
        format!("image@sha256:{}", "a".repeat(63)),
        format!("image@sha256:{}", "g".repeat(64)),
        format!("image@sha256:{}", "A".repeat(64)),
        format!("image@sha256:{}@sha256:{}", "a".repeat(64), "b".repeat(64)),
    ] {
        cfg.minions.catalog.insert(
            "kv-read".to_string(),
            MinionType {
                image: bad.clone(),
                ..MinionType::default()
            },
        );
        assert!(cfg.minion_for_scope("read").is_err(), "accepted {bad}");
    }
    let good = format!(
        "registry.example.invalid/minion-kv:latest@sha256:{}",
        "a".repeat(64)
    );
    cfg.minions.catalog.insert(
        "kv-read".to_string(),
        MinionType {
            image: good,
            ..MinionType::default()
        },
    );
    assert!(cfg.minion_for_scope("read").is_ok());
}

#[test]
fn typed_minion_job_spec_has_bounds_and_no_token() {
    let spec = minion_job_spec(&MinionRequest {
        agent: "bot-1".to_string(),
        handle: "abc123".to_string(),
        scope: "ssh-prod".to_string(),
        kind: "ssh".to_string(),
        image: format!(
            "registry.example.invalid/minion-ssh@sha256:{}",
            "b".repeat(64)
        ),
        secret_name: "minion-abc123".to_string(),
        namespace: "agents".to_string(),
        deadline_seconds: 300,
        cpu_limit: "250m".to_string(),
        memory_limit: "128Mi".to_string(),
    })
    .unwrap();
    let text = spec.to_string();
    for want in [
        "\"kind\":\"Job\"",
        "\"activeDeadlineSeconds\":300",
        "\"ttlSecondsAfterFinished\":60",
        "\"backoffLimit\":0",
        "\"automountServiceAccountToken\":false",
        "\"proxyd-agent\":\"bot-1\"",
        "\"proxyd-handle\":\"abc123\"",
        "\"proxyd-minion-type\":\"ssh\"",
        "\"secretName\":\"minion-abc123\"",
        "\"mountPath\":\"/run/secrets/minion\"",
        "\"cpu\":\"250m\"",
        "\"memory\":\"128Mi\"",
        "\"allowPrivilegeEscalation\":false",
        "\"fsGroup\":65534",
        "\"defaultMode\":288",
    ] {
        assert!(text.contains(want), "missing {want} in {text}");
    }
    assert!(!text.contains("client_token"));
}

#[test]
fn invalid_minion_job_labels_rejected() {
    let request = |agent: &str, handle: &str, scope: &str, kind: &str| MinionRequest {
        agent: agent.to_string(),
        handle: handle.to_string(),
        scope: scope.to_string(),
        kind: kind.to_string(),
        image: "registry.example.invalid/minion-ssh@sha256:bbbb".to_string(),
        secret_name: "minion-abc123".to_string(),
        namespace: "agents".to_string(),
        deadline_seconds: 300,
        cpu_limit: "250m".to_string(),
        memory_limit: "128Mi".to_string(),
    };
    for (agent, handle, scope, kind) in [
        ("bad/name", "abc123", "read", "kv-read"),
        ("bot-1", "", "read", "kv-read"),
        ("bot-1", "abc123", ".bad", "kv-read"),
        ("bot-1", "abc123", "read", "bad type"),
        (&"a".repeat(64), "abc123", "read", "kv-read"),
    ] {
        assert!(minion_job_spec(&request(agent, handle, scope, kind)).is_err());
    }
    assert!(minion_job_spec(&request("bot-1", "abc123", "ssh-prod", "ssh")).is_ok());
}

#[test]
fn minion_template_uses_readable_secret() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/k3s/minion/job-template.yaml");
    let text = fs::read_to_string(path).unwrap();
    assert!(text.contains("fsGroup: 65534"));
    assert!(text.contains("defaultMode: 0o440"));
}

#[test]
fn http_server_has_timeouts_and_default_listen() {
    let (read_header, read, write, idle) = timeout_constants();
    assert!(read_header > std::time::Duration::ZERO);
    assert!(read > std::time::Duration::ZERO);
    assert!(write > std::time::Duration::ZERO);
    assert!(idle > std::time::Duration::ZERO);
    assert!(read >= std::time::Duration::from_secs(30));
    assert!(write >= std::time::Duration::from_secs(30));
    assert_eq!(DEFAULT_LISTEN, "127.0.0.1:8471");
    assert_eq!(Config::default().effective_listen(), DEFAULT_LISTEN);
}
