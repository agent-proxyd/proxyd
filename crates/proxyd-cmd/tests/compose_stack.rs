#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;

use serde_json::Value;
use sha2::{Digest, Sha256};

const TEST_TOKEN: &str = "proxyd-compose-test-token";

fn deploy_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../deploy/compose")
}

fn hash_hex(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    hex::encode(digest)
}

#[test]
fn compose_stack_files_match_the_contract() {
    let dir = deploy_dir();
    let compose = fs::read_to_string(dir.join("compose.yaml")).unwrap();
    for want in [
        "name: proxyd-compose",
        "proxyd-cmd:",
        "proxyd-auditor:",
        "127.0.0.1:",
        "/healthz",
        "/bin/curl",
        "depends_on:",
        "service_healthy",
        "condition: service_healthy",
        "./config/proxyd-cmd-config.json:/etc/proxyd-cmd/config.json:ro",
        "./config/bot-compose.token:/run/secrets/proxyd-cmd/bot-compose.token:ro",
        "read_only: true",
        "cap_drop:",
        "no-new-privileges:true",
    ] {
        assert!(compose.contains(want), "compose.yaml missing {want}");
    }
    let auditor = compose
        .split("  proxyd-auditor:")
        .nth(1)
        .and_then(|rest| rest.split("  proxyd-cmd:").next())
        .unwrap();
    let cmd = compose.split("  proxyd-cmd:").nth(1).unwrap();
    for service in [auditor, cmd] {
        assert!(
            service.contains("127.0.0.1:"),
            "service lacks loopback port"
        );
        assert!(service.contains("/healthz"), "service lacks health check");
    }
    assert!(
        !compose.contains("\"0.0.0.0:"),
        "host port must bind to loopback"
    );
    assert_eq!(
        compose.matches("\"127.0.0.1:").count(),
        4,
        "all four host ports must bind to loopback"
    );

    let config_path = dir.join("config/proxyd-cmd-config.json");
    let config: Value = serde_json::from_str(&fs::read_to_string(config_path).unwrap()).unwrap();
    assert_eq!(config["listen"], "0.0.0.0:8471");
    assert_eq!(config["metrics_listen"], "0.0.0.0:9091");
    assert_eq!(config["allow_plain_http"], true);
    assert!(config.get("providers").is_none());
    assert_eq!(config["default_tier"], "remote");
    assert_eq!(config["tiers"]["remote"]["approval"], "openbao");
    assert_eq!(config["tiers"]["remote"]["credential"], "openbao");
    assert!(!config["tiers"]["remote"]["purpose"]
        .as_str()
        .unwrap()
        .is_empty());
    assert_eq!(
        config["tiers"]["remote"]["settings"]["openbao"]["bao_addr"],
        "http://proxyd-auditor:8080"
    );
    assert_eq!(
        config["tiers"]["remote"]["settings"]["openbao"]["allow_http"],
        true
    );
    let agent = &config["agents"][0];
    assert_eq!(agent["name"], "bot-compose");
    assert_eq!(agent["approval_tier"], "remote");
    assert_eq!(agent["credential_sha256"], hash_hex(TEST_TOKEN));
    assert_eq!(
        agent["enrollment_token_file"],
        "/run/secrets/proxyd-cmd/bot-compose.token"
    );
    assert_eq!(agent["allowed_paths"]["read"][0], "secret/data/app");

    let token = fs::read_to_string(dir.join("config/bot-compose.token")).unwrap();
    assert_eq!(
        token.trim(),
        "proxyd-compose-enrollment-token",
        "token file must be a fake test placeholder"
    );

    let readme = fs::read_to_string(dir.join("README.md")).unwrap();
    for want in [
        TEST_TOKEN,
        "chmod 600",
        "PROXYD_UID",
        "PROXYD_GID",
        "docker compose -f deploy/compose/compose.yaml up -d",
        "docker compose -f deploy/compose/compose.yaml down",
        "smoke.sh",
        "/requests",
        "/metrics",
    ] {
        assert!(readme.contains(want), "README.md missing {want}");
    }

    let smoke = fs::read_to_string(dir.join("smoke.sh")).unwrap();
    for want in [
        "request_approval",
        "poll_approval",
        "read_secret",
        "secret/data/app",
        "/requests",
        "/metrics",
    ] {
        assert!(smoke.contains(want), "smoke.sh missing {want}");
    }

    let flake =
        fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../flake.nix"))
            .unwrap();
    let cmd_image = flake
        .split("proxyd-cmd-image = pkgs.dockerTools.buildLayeredImage {")
        .nth(1)
        .and_then(|rest| rest.split("proxyd-auditor-image =").next())
        .unwrap();
    assert!(
        cmd_image.contains("pkgs.curl"),
        "cmd image must include curl"
    );
    assert!(
        cmd_image.contains("pkgs.openssh"),
        "cmd image must include openssh"
    );
    assert!(
        cmd_image.contains("pkgs.dockerTools.fakeNss"),
        "cmd image must include a nobody passwd entry"
    );
    let auditor_image = flake
        .split("proxyd-auditor-image = pkgs.dockerTools.buildLayeredImage {")
        .nth(1)
        .and_then(|rest| rest.split("devShells.default").next())
        .unwrap();
    assert!(
        auditor_image.contains("pkgs.curl"),
        "auditor image must include curl"
    );
    assert!(
        auditor_image.contains("pkgs.openssh"),
        "auditor image must include openssh"
    );
    assert!(
        auditor_image.contains("pkgs.dockerTools.fakeNss"),
        "auditor image must include a nobody passwd entry"
    );
    assert!(flake.contains("nativeCheckInputs"));
    assert_eq!(
        flake.matches("\"9091/tcp\" = { };").count(),
        2,
        "both images must expose the metrics port"
    );
}
